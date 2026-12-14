package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/api/controlhttp"
	"github.com/ai-builder/controller/internal/api/storagehttp"
	"github.com/ai-builder/controller/internal/buildinfo"
	"github.com/ai-builder/controller/internal/capabilities/messaging"
	"github.com/ai-builder/controller/internal/capabilities/resources"
	"github.com/ai-builder/controller/internal/capabilities/tables"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control"
	"github.com/ai-builder/controller/internal/control/fleet"
	"github.com/ai-builder/controller/internal/control/identity"
	"github.com/ai-builder/controller/internal/control/remote"
	"github.com/ai-builder/controller/internal/control/schema"
	"github.com/ai-builder/controller/internal/control/sessions"
	"github.com/ai-builder/controller/internal/control/workspaces"
	"github.com/ai-builder/controller/internal/crypto"
	"github.com/ai-builder/controller/internal/kernel"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type App struct {
	caseWake        chan struct{}
	caseStore       *kernel.Store
	resources       *resources.Store
	memoryReference memoryReference
	driveReference  driveReference
	readDrive       driveRead
	tableStore      *tables.Store
	messageStore    *messaging.Store
	publicOrigin    string
	handler         http.Handler
	lock            *pgutil.SchemaLock
	state, data     *pgxpool.Pool
	control         *control.Service
	remote          *remote.Broker
	shutdown        []func()
	cancel          context.CancelFunc
	workers         sync.WaitGroup
	closeOnce       sync.Once
}

func New(ctx context.Context, c Config) (*App, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	if c.Now == nil {
		c.Now = func() time.Time { return time.Now().UTC() }
	}
	if c.ElasticsearchURL == "" {
		c.DisableTables = true
	}
	app := &App{}
	if err := app.open(ctx, c); err != nil {
		app.Close()
		return nil, err
	}
	return app, nil
}

func (a *App) open(ctx context.Context, c Config) error {
	a.publicOrigin = c.PublicOrigin
	if !c.DisableStorage {
		dir := c.StorageDirectory
		if dir == "" {
			dir = "storage"
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		probe, err := os.CreateTemp(dir, ".aib-write-check-*")
		if err != nil {
			return err
		}
		if err := errors.Join(probe.Close(), os.Remove(probe.Name())); err != nil {
			return err
		}
	}
	var err error
	a.state, err = pgutil.OpenPool(ctx, c.PostgresDSN, 16, 4)
	if err != nil {
		return err
	}
	a.shutdown = append(a.shutdown, a.state.Close)
	a.data, err = pgutil.OpenPool(ctx, c.PostgresDSN, 48, 2)
	if err != nil {
		return err
	}
	a.shutdown = append(a.shutdown, a.data.Close)
	a.lock, err = pgutil.AcquireSchemaLock(ctx, a.state)
	if err != nil {
		return err
	}
	a.shutdown = append(a.shutdown, a.lock.Close)
	if err = schema.Migrate(ctx, a.state, kernel.MigrateTx); err != nil {
		return fmt.Errorf("migrate control plane: %w", err)
	}
	if err = api.InitIdempotency(ctx, a.state); err != nil {
		return err
	}
	keyring, err := crypto.OpenMasterKeyring(ctx, a.state, c.AdminToken, c.PreviousAdminToken, c.Now())
	if err != nil {
		return err
	}
	receipts, err := keyring.DomainAEAD("ai-builder-idempotency-v1:")
	if err != nil {
		return err
	}
	fleetKey, err := keyring.DomainAEAD("fleet-operations-v1")
	if err != nil {
		return err
	}
	archiveKey := receipts
	relayRepo := remote.New(a.state)
	a.remote, err = remote.StartBroker(ctx, relayRepo, c.Now())
	if err != nil {
		return err
	}
	a.shutdown = append(a.shutdown, a.remote.Close)
	a.control = control.New(a.state, identity.New(a.state), fleet.New(a.state, a.data, fleetKey), sessions.New(a.state, archiveKey), workspaces.New(a.state), a.remote, c.Now)
	a.shutdown = append(a.shutdown, a.control.Stream.Close)
	h := controlhttp.New(controlhttp.Config{Control: a.control, Mutation: api.Mutation{Pool: a.state, Cipher: receipts}, AdminToken: c.AdminToken, KnowledgeDisabled: c.DisableKnowledge, PublicOrigin: c.PublicOrigin, Origins: c.AllowedOrigins, AllowInsecure: c.AllowInsecureHTTP, Now: c.Now})
	h.Remote = controlhttp.NewRemote(relayRepo, a.remote)
	reg := api.Registrar{Mux: http.NewServeMux()}
	h.SynchronizeRelease = func(ctx context.Context, input fleet.ReleaseSource, settings identity.NodeUpdateSettings, authorize func(context.Context, pgx.Tx) error) (fleet.Release, error) {
		return a.syncNodeRelease(ctx, c, input, settings, authorize)
	}
	h.RuntimeDevices = a.runtimeDevices
	h.MessageReferences = a.resolveMessageReferences
	h.PrefetchReferences = a.prefetchReferences
	h.GitCredential = a.runtimeGitCredential
	h.WorkspaceCredentials = a.workspaceCredentials
	workerCtx, cancel := context.WithCancel(context.Background())
	a.cancel = cancel
	if err := a.modules(ctx, workerCtx, c, keyring, h, reg); err != nil {
		return err
	}
	h.Register(reg)
	for _, path := range []string{"/healthz", "/api/v1/healthz"} {
		reg.HandleHTTP("GET "+path, func(w http.ResponseWriter, _ *http.Request) {
			health(w, false)
		})
	}
	reg.HandleHTTP("/", func(w http.ResponseWriter, _ *http.Request) {
		api.WriteError(w, contract.NewProblem(404, "NOT_FOUND", "The requested resource does not exist."))
	})
	a.handler = api.Transport{AllowedOrigin: h.AllowsOrigin, Classify: classify, AllowQueryCredential: controlhttp.AllowQueryCredentials}.Wrap(reg.Mux)
	if err := a.control.RecoverInstances(ctx, "", c.Now()); err != nil {
		return err
	}
	a.start(workerCtx, 5*time.Second, func(ctx context.Context) error {
		if err := a.control.RecoverInstances(ctx, "", c.Now()); err != nil {
			return err
		}
		return relayRepo.Prune(ctx, c.Now())
	})
	a.start(workerCtx, time.Second, func(ctx context.Context) error {
		ids, err := a.control.Sessions.ReadyInboxSessions(ctx, 32)
		if err != nil {
			return err
		}
		var failures error
		for _, id := range ids {
			changes, err := a.deliverInbox(ctx, h, id, c.Now())
			if err != nil {
				failures = errors.Join(failures, err)
				continue
			}
			a.control.Publish(changes)
		}
		return failures
	})
	a.start(workerCtx, time.Second, func(ctx context.Context) error { return a.reconcileKubernetes(ctx, c, h) })
	a.start(workerCtx, time.Second, func(ctx context.Context) error { return a.control.RestoreClusterWorkspaces(ctx, c.Now()) })
	a.start(workerCtx, time.Second, func(ctx context.Context) error { return a.dispatchClusterSessions(ctx, c.Now()) })
	a.start(workerCtx, time.Second, func(ctx context.Context) error { return a.reconcileConfigurations(ctx, c, h.ResourceSnapshot) })
	a.start(workerCtx, time.Second, func(ctx context.Context) error { return a.reconcileAccountFailures(ctx, c) })

	a.start(workerCtx, time.Minute, func(ctx context.Context) error { return a.checkNodeReleases(ctx, c) })
	if c.DisableMessaging {
		a.start(workerCtx, time.Minute, func(ctx context.Context) error {
			_, err := a.state.Exec(ctx, "DELETE FROM aib_cp_session_message_outbox")
			return err
		})
	} else {
		a.start(workerCtx, 2*time.Second, func(context.Context) error {
			a.messageStore.OutboxDirty.Store(true)
			a.messageStore.SignalOutbox()
			return nil
		})
	}
	return nil
}

func classify(r *http.Request) api.PathPolicy {
	p := r.URL.Path
	policy := storagehttp.PathPolicy(r)
	policy.Gateway = policy.Gateway || p == "/api/v1/mcp/memory" || p == "/mcp/memory"
	policy.Stream = policy.Stream || p == "/api/v1/stream" || strings.HasSuffix(p, "/remote-relay") || strings.HasSuffix(p, "/stream")
	return policy
}

func (a *App) start(ctx context.Context, period time.Duration, run func(context.Context) error) {
	a.workers.Add(1)
	go func() {
		defer a.workers.Done()
		t := time.NewTicker(period)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := run(ctx); err != nil && ctx.Err() == nil {
					slog.Error("Controller worker failed", "error", err)
				}
			}
		}
	}()
}

func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if a.lock.Lost() {
		if r.URL.Path == "/healthz" || r.URL.Path == "/api/v1/healthz" {
			health(w, true)
			return
		}
		api.WriteError(w, contract.NewProblem(503, "DATA_STORE_UNCONFIGURED", "The PostgreSQL schema lock was lost."))
		return
	}
	a.handler.ServeHTTP(w, r)
	if r.Method == http.MethodPost && (strings.Contains(r.URL.Path, "/cases") || strings.HasSuffix(r.URL.Path, "/case-delegations")) {
		a.wakeCases()
	}
}

func (a *App) Fatal() <-chan error { return a.lock.Fatal() }

func (a *App) Close() {
	a.closeOnce.Do(func() {
		if a.cancel != nil {
			a.cancel()
		}
		a.workers.Wait()
		for i := len(a.shutdown) - 1; i >= 0; i-- {
			a.shutdown[i]()
		}
	})
}

func health(w http.ResponseWriter, unhealthy bool) {
	status := 200
	data := map[string]any{"status": "ok", "product": "ai-builder-agent-platform", "version": "1", "buildVersion": buildinfo.BuildVersion, "channel": buildinfo.BuildChannel}
	if unhealthy {
		status = 503
		data["status"] = "unhealthy"
		data["reason"] = "control_plane_lock_lost"
	}
	if buildinfo.BuildCommit != "" {
		data["commit"] = buildinfo.BuildCommit
	}
	if buildinfo.BuildTime != "" {
		data["buildTime"] = buildinfo.BuildTime
	}
	api.WriteJSON(w, status, data)
}
