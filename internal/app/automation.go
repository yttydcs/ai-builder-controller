package app

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/api/controlhttp"
	"github.com/ai-builder/controller/internal/api/kernelhttp"
	"github.com/ai-builder/controller/internal/api/scriptshttp"
	"github.com/ai-builder/controller/internal/capabilities/scripts"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control/fleet"
	"github.com/ai-builder/controller/internal/control/sessions"
	"github.com/ai-builder/controller/internal/crypto"
	"github.com/ai-builder/controller/internal/kernel"

	"github.com/jackc/pgx/v5"
)

func (a *App) automation(ctx, workers context.Context, c Config, keyring *crypto.MasterKeyring, h *controlhttp.Handler, r api.Registrar) error {
	cipher, err := keyring.DomainAEAD("ai-builder-idempotency-v1:")
	if err != nil {
		return err
	}
	wakeKind := func(kind, id string) {
		a.control.Publish(contract.CommittedChanges{{Kind: kind, ID: contract.EntityID(id)}})
	}
	sc, err := scripts.Open(a.data, c.Now, scripts.Control{Seal: sealWith(cipher), Unseal: openWith(cipher), SigningKey: c.AdminToken, Decode: api.DecodeJSON,
		Activity:        func(run scripts.ScriptRun, kind, message string, attention bool) { wakeKind("script_run", run.ID) },
		MemberSuspended: func(scripts.ScriptCanceledRuns) {}, DemandChanged: func() {}, RunFinished: a.wakeCases,
	})
	if err != nil {
		return err
	}
	a.shutdown = append(a.shutdown, sc.Close)
	a.caseWake = make(chan struct{}, 1)
	p := &casePorts{app: a, cfg: c, scripts: sc}
	k := &kernel.Store{Pool: a.state, Clock: c.Now, Access: p, Assets: p, Delegation: p, Handoff: p, Inventory: p, Routes: p, Notifications: p, Fleet: p, Accounts: p, Sessions: p, Scripts: p, Git: caseGit{p}, MergeBack: p, Metrics: p}
	p.store = k
	a.caseStore = k
	h.ProjectTemplates = &projectTemplateService{app: a, cfg: c}
	kernelhttp.Register(r, kernelhttp.Handler{Store: k, Mutation: api.Mutation{Pool: a.state, Cipher: cipher}, Authorize: func(req *http.Request) (kernel.Actor, error) { return p.actor(req, h) }})
	ext := scriptNode{a, h, sc, c}
	h.NodeExtensions = ext
	runtime := ext.runtime()
	scriptshttp.Register(r, scriptshttp.Control{
		Dispatch: func(req *http.Request, input scripts.Request) (int, any, error) {
			actor, t, err := modulePAT(req, h, "scripts")
			if err != nil {
				return 0, nil, err
			}
			roles, err := a.roles(req.Context(), actor.Principal.UserID)
			if err != nil {
				return 0, nil, err
			}
			user := actor.Principal.UserID
			allowed := func(scope, owner, project string) (string, error) {
				role := roleFor(user, actor.SiteAdmin, roles, scope, owner, project)
				if role == "" || !tokenScope(actor, t, scope, project) {
					return "", messagingDenied()
				}
				return role, nil
			}
			out := scripts.Actor{UserID: user, Scopes: t.Scopes, Write: !actor.PAT || t.Mode == "write", Delete: !actor.PAT || t.AllowDelete, Access: allowed,
				Edit: func(d scripts.ScriptDetail) bool {
					role, err := allowed(d.Scope, d.OwnerID, d.ProjectID)
					return err == nil && role != "viewer"
				},
				MachineAllowed: func(d scripts.ScriptDetail, id string) bool { return runtime.MachineAllowed(d, user, id) },
				FailureSource: func(_ context.Context, _ pgx.Tx, d scripts.ScriptDetail) error {
					if d.OnFailureSourceID != "" {
						return unavailable()
					}
					return nil
				},
				Activity: func(contract.ResourceActivity) {},
			}
			return sc.Dispatch(req.Context(), out, input, api.EntityReplayLedger("scripts.run"))
		},
		Payload: func(req *http.Request) (any, error) {
			node, err := h.Node(req)
			if err != nil {
				return nil, err
			}
			return sc.ScriptPayload(req.Context(), runtime, node.MachineID, node.InstanceID, req.PathValue("runId"))
		},
		Events: func(req *http.Request, event scripts.NodeEvent) error {
			node, nodeErr := h.Node(req)
			var p *contract.Problem
			if nodeErr != nil && (!errors.As(nodeErr, &p) || p.Code != "INSTANCE_CHANGED") {
				return nodeErr
			}
			if nodeErr != nil || event.InstanceID != node.InstanceID {
				run, err := scripts.LoadRun(req.Context(), a.data, req.PathValue("runId"), false)
				if err != nil {
					return err
				}
				if run.WorkerMachineID != req.PathValue("id") {
					return messagingDenied()
				}
				return nodeErr
			}
			return sc.ApplyScriptEvent(req.Context(), runtime, node.MachineID, req.PathValue("runId"), event)
		},
	})
	if err := sc.RestoreScriptReservations(ctx); err != nil {
		return err
	}
	if err := a.messaging(c, h, r, sc, k, sealWith(cipher), openWith(cipher)); err != nil {
		return err
	}
	sc.StartScriptScheduler(func(ctx context.Context) error { return sc.AdvanceScripts(ctx, runtime) })
	a.start(workers, time.Second, p.wakeRoutes)
	a.start(workers, 2*time.Second, p.observe)
	a.start(workers, 2*time.Minute, func(ctx context.Context) error { return a.reapCaseWorktrees(ctx, c.Now()) })
	a.workers.Add(1)
	go func() {
		defer a.workers.Done()
		k.Run(workers, a.caseWake, func(err error) { slog.Error("Case scheduler", "error", err) })
	}()
	return nil
}

func messagingDenied() error {
	return contract.NewProblem(403, "FORBIDDEN", "The current account cannot access this scope.")
}

func roleFor(user string, admin bool, roles map[string]string, scope, owner, project string) string {
	switch scope {
	case "system":
		if admin && project == "" {
			return "admin"
		}
	case "personal":
		if user != "" && user == owner && project == "" {
			return "owner"
		}
	case "project":
		return roles[project]
	}
	return ""
}

type scriptNode struct {
	app   *App
	h     *controlhttp.Handler
	store *scripts.Store
	cfg   Config
}

func (s scriptNode) Commands(ctx context.Context, node fleet.Node) ([]sessions.Command, error) {
	rows, err := s.store.ScriptCommands(ctx, node.MachineID, node.InstanceID)
	out := make([]sessions.Command, 0, len(rows))
	for _, c := range rows {
		out = append(out, sessions.Command{ID: c.ID, MachineID: c.MachineID, Type: c.Type, Payload: c.Payload, CreatedAt: c.CreatedAt})
	}
	return out, err
}
func (s scriptNode) Result(ctx context.Context, node fleet.Node, id string, raw []byte) (bool, error) {
	run, ok := scripts.ScriptCommandRunID(id)
	if !ok {
		return false, nil
	}
	value, err := scripts.LoadRun(ctx, s.app.data, run, false)
	if err != nil {
		return true, err
	}
	if value.WorkerMachineID != node.MachineID {
		return true, messagingDenied()
	}
	if value.Instance != node.InstanceID {
		return true, nil
	}
	_, _, err = s.store.ScriptCommandResult(ctx, node.MachineID, run, id, raw)
	return true, err
}
func (s scriptNode) runtime() scripts.Runtime {
	a, now := s.app, s.cfg.Now
	ctx := context.Background()
	return scripts.Runtime{
		Authorized: func(run scripts.ScriptRun) bool {
			if _, err := a.control.Identity.User(ctx, run.TriggeredByUser); err != nil {
				return false
			}
			return a.scopeAccess(ctx, run.TriggeredByUser, run.ProjectID, true) == nil
		},
		MachineAllowed: func(d scripts.ScriptDetail, user, id string) bool {
			m, err := a.control.Fleet.Machine(ctx, user, id, now())
			return err == nil && !m.Revoked && m.OwnerID == user && m.ScriptExecution
		},
		ExecutorState: func(_, worker, instance string) (bool, bool) {
			var active string
			var revoked bool
			if err := a.state.QueryRow(ctx, `SELECT instance_id,revoked FROM aib_cp_machines WHERE id=$1`, worker).Scan(&active, &revoked); err != nil {
				return true, false
			}
			lost := revoked || instance != active
			return lost, lost
		},
		Pick: func(d scripts.ScriptDetail, run scripts.ScriptRun, _ bool) (*scripts.Executor, *scripts.Executor) {
			machines, err := a.control.Fleet.List(ctx, run.TriggeredByUser, now())
			if err != nil {
				return nil, nil
			}
			for _, m := range machines {
				if m.Online && m.OwnerID == run.TriggeredByUser && (run.RequestedMachine == "" || run.RequestedMachine == m.ID) && m.ScriptExecution && (d.MachineID == "" || m.ID == d.MachineID) {
					e := &scripts.Executor{ID: m.ID, Name: m.Name, Instance: m.InstanceID}
					return e, e
				}
			}
			return nil, nil
		},
		Touch: func(id string, _ time.Time) {
			a.control.Publish(contract.CommittedChanges{{Kind: "machine", ID: contract.EntityID(id), MachineID: contract.EntityID(id)}})
		},
		// The script runtime calls this hook for every terminal report, including exit 0.
		Failure: func(ctx context.Context, tx pgx.Tx, run scripts.ScriptRun, _, _ string) error {
			if run.TriggeredByKind != "case" {
				return nil
			}
			return a.caseStore.ScriptFinishedTx(ctx, tx, run.ID)
		},
		Workspace: func(d scripts.ScriptDetail, run scripts.ScriptRun, machine string) (scripts.Workspace, bool) {
			// Inline fleet scripts use the Node's private run directory. Case worktrees
			// are resolved from the trusted execution binding by ScriptPayload.
			if d.ExecMode == "inline" || run.TriggeredByKind == "case" {
				return scripts.Workspace{}, true
			}
			records, err := a.control.Workspaces.List(ctx, run.TriggeredByUser, run.ProjectID)
			if err != nil || run.ProjectID == "" {
				return scripts.Workspace{}, false
			}
			for _, w := range records {
				if w.ProjectID == run.ProjectID && w.MachineID == machine && w.Status == "ready" && !w.NeedsRebuild {
					return scripts.Workspace{Cwd: w.Path}, true
				}
			}
			return scripts.Workspace{}, false
		},
		Endpoint:       func(string) string { return strings.TrimRight(s.cfg.PublicOrigin, "/") },
		GitCredentials: func(string, string, map[string]any) error { return nil },
	}
}
