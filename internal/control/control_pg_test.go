package control_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control/fleet"
	"github.com/ai-builder/controller/internal/control/identity"
	"github.com/ai-builder/controller/internal/control/remote"
	"github.com/ai-builder/controller/internal/control/schema"
	"github.com/ai-builder/controller/internal/control/workspaces"
	"github.com/ai-builder/controller/internal/testkit"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var now = time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC)

const password = "a sufficiently long test password"

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func status(t *testing.T, err error, code string) {
	t.Helper()
	var problem *contract.Problem
	if !errors.As(err, &problem) || string(problem.Code) != code {
		t.Fatalf("got %v, want code %s", err, code)
	}
}

func poolFor(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool, err := pgxpool.New(t.Context(), testkit.Postgres(t))
	must(t, err)
	t.Cleanup(pool.Close)
	return pool
}

func fresh(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool := poolFor(t)
	must(t, schema.Migrate(t.Context(), pool))
	return pool
}

func pgValue[T any](t *testing.T, pool *pgxpool.Pool, sql string, args ...any) T {
	t.Helper()
	var value T
	must(t, pool.QueryRow(t.Context(), sql, args...).Scan(&value))
	return value
}

func exec(t *testing.T, pool *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	_, err := pool.Exec(t.Context(), sql, args...)
	must(t, err)
}

func TestControlSchemaPG(t *testing.T) {
	t.Run("empty and simultaneous migration", func(t *testing.T) {
		pool := poolFor(t)
		errs := make(chan error, 4)
		for range 4 {
			go func() { errs <- schema.Migrate(t.Context(), pool) }()
		}
		for range 4 {
			must(t, <-errs)
		}
		versions := pgValue[[]int](t, pool, "SELECT array_agg(version ORDER BY version) FROM aib_cp_schema_migrations")
		if !slices.Equal(versions, []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}) {
			t.Fatalf("versions %v", versions)
		}
		settings, err := identity.New(pool).Settings(t.Context())
		must(t, err)
		if settings.Version != 1 || !settings.NodeUpdate.RequireIdle || settings.NodeUpdate.CheckIntervalMinutes != 30 {
			t.Fatalf("settings %#v", settings)
		}
	})
	t.Run("postgres upgrade preserves records", func(t *testing.T) {
		pool := poolFor(t)
		raw, err := os.ReadFile("testdata/pg-before-row-migration.sql")
		must(t, err)
		exec(t, pool, string(raw))
		must(t, schema.Migrate(t.Context(), pool))
		must(t, schema.Migrate(t.Context(), pool))
		ctx := t.Context()
		accounts := identity.New(pool)
		id, err := accounts.BootstrapUserID(ctx)
		must(t, err)
		if !pgValue[bool](t, pool, "SELECT is_site_admin FROM aib_cp_users WHERE id=$1", id) {
			t.Fatal("v1 bootstrap user lost site admin privileges")
		}
		cookie, err := accounts.Authenticate(ctx, "cookie-secret-for-old-data", "", now)
		must(t, err)
		pat, err := accounts.Authenticate(ctx, "amem_fixture-secret-for-old-data", "files", now)
		must(t, err)
		if id != "first" || cookie.UserID != id || pat.UserID != id {
			t.Fatal("credential ownership lost")
		}
		cfg, err := accounts.Settings(ctx)
		must(t, err)
		project, err := accounts.Project(ctx, cookie, "p", now)
		must(t, err)
		devices, err := accounts.DeviceBindings(ctx, cookie, "p", now)
		must(t, err)
		if cfg.Version != 5 || cfg.NodeUpdate.Channel != "beta" || project.MyRole != identity.Owner ||
			len(devices) != 1 || devices[0].Mode != "ask" {
			t.Fatal("settings, membership or binding lost")
		}
		w, err := workspaces.New(pool).Get(ctx, "w", allowWorkspace)
		must(t, err)
		if w.Version != 1 || !w.NeedsRebuild || w.PendingCommandID != "cmd" || !w.IsPersonal || !w.IsDefault {
			t.Fatalf("workspace %#v", w)
		}
		hash := sha256.Sum256([]byte("workspace-location:location"))
		materialized, err := workspaces.New(pool).Get(ctx, "ws_"+hex.EncodeToString(hash[:16]), allowWorkspace)
		must(t, err)
		if materialized.Path != "D:\\repo\\base" || materialized.ProjectID != "p" || materialized.SourceLocationID != "location" {
			t.Fatalf("materialized workspace %#v", materialized)
		}
		node := workspaces.Node{MachineID: "m", InstanceID: "instance"}
		queue, err := workspaces.New(pool).Pending(ctx, node, 10)
		must(t, err)
		if len(queue) != 1 || queue[0].ID != "cmd" {
			t.Fatalf("queue %#v", queue)
		}
		if pgValue[int](t, pool, `SELECT last_seq FROM aib_cp_sessions WHERE id='s'`) != 4 ||
			pgValue[int](t, pool, `SELECT ord FROM aib_cp_commands WHERE id='cmd'`) != 4 ||
			pgValue[int](t, pool, `SELECT used_count FROM aib_cp_invitations WHERE id='invite'`) != 1 ||
			pgValue[int](t, pool, `SELECT epoch FROM aib_cp_resident_agents WHERE id='resident'`) != 2 ||
			pgValue[int](t, pool, `SELECT catalog_seq FROM aib_cp_meta`) != 12 ||
			pgValue[string](t, pool, `SELECT owner_id FROM aib_cp_operations WHERE id='op'`) != "first" {
			t.Fatal("typed projections lost stored PG values")
		}
		relay := remote.New(pool)
		s, err := relay.Settings(ctx, id, "device")
		must(t, err)
		if s.Version != 2 || s.ExecutorMachineID != "m" {
			t.Fatalf("remote settings %#v", s)
		}
		_, err = relay.Session(ctx, id, "r", now)
		status(t, err, "REMOTE_SESSION_DELETED")
		op, err := relay.Operation(ctx, id, "o", now)
		must(t, err)
		if op.Kind != "scale" || op.Snapshot.RelayGeneration != "old" {
			t.Fatalf("operation %#v", op)
		}
		fleetRepo := fleetFor(t, pool)
		catalog, err := fleetRepo.Catalog(ctx, "m", "h")
		must(t, err)
		binding, err := fleetRepo.Binding(ctx, "first", "m", "h", "default")
		must(t, err)
		policy, err := fleetRepo.ConfigurationPolicy(ctx, "first", "configuration")
		must(t, err)
		target, err := fleetRepo.SyncState(ctx, "first", fleet.SyncKey{Domain: fleet.ConfigurationSync, MachineID: "m", HarnessID: "h",
			Purpose: "configuration", ResourceID: "configuration"})
		must(t, err)
		if catalog.Generation != 2 || catalog.BaseSeq != 11 || binding.AccountVersion != 9 || policy.Version != 6 ||
			target.DesiredVersion != 4 || target.AppliedVersion != 3 ||
			pgValue[int64](t, pool, `SELECT nextval('aib_cp_catalog_observation_seq')`) != 13 ||
			!pgValue[bool](t, pool, `SELECT retired_at IS NOT NULL FROM aib_cp_machine_instances WHERE machine_id='m' AND instance_id='old-instance'`) {
			t.Fatal("fleet upgrade lost catalog, binding, policy or deployment state")
		}
		if pgValue[int](t, pool, `SELECT count(*) FROM information_schema.columns
            WHERE table_schema=current_schema() AND table_name='aib_cp_meta'
            AND column_name IN ('remote_state','bootstrap_user_id','system_settings')`) != 0 {
			t.Fatal("old aggregate columns survived migration")
		}
	})
}

func TestControlIdentityBootstrapAndInvitationRace(t *testing.T) {
	pool := fresh(t)
	ctx := t.Context()
	r := identity.New(pool)
	type result struct {
		user identity.User
		err  error
	}
	results := make(chan result, 5)
	start := make(chan struct{})
	for i := range 5 {
		go func() {
			<-start
			email := []string{"First", "second", "third", "fourth", "fifth"}[i] + "@example.test"
			user, err := r.Bootstrap(ctx, identity.AccountInput{Email: email, Name: "Admin", Password: password}, now)
			results <- result{user, err}
		}()
	}
	close(start)
	var first identity.User
	winners := 0
	for range 5 {
		res := <-results
		if res.err == nil {
			first = res.user
			winners++
		} else {
			status(t, res.err, "ALREADY_INITIALIZED")
		}
	}
	if winners != 1 || first.Email == "" || !first.IsSiteAdmin || pgValue[int](t, pool, "SELECT count(*) FROM aib_cp_users") != 1 {
		t.Fatalf("bootstrap winners=%d user=%#v", winners, first)
	}
	_, cookie, err := r.Login(ctx, first.Email, password, now, now.Add(time.Hour))
	must(t, err)
	actor, err := r.Authenticate(ctx, cookie, "", now)
	must(t, err)
	project, err := r.CreateProject(ctx, actor, identity.ProjectConfig{Name: "limited"}, now)
	must(t, err)
	invite, token, err := r.IssueInvitation(ctx, actor, identity.Invitation{ProjectID: project.ID, Role: identity.Editor, MaxUses: 1}, now)
	must(t, err)
	start = make(chan struct{})
	for _, email := range []string{"first-candidate@example.test", "second-candidate@example.test"} {
		go func() {
			<-start
			u, err := r.Register(ctx, identity.AccountInput{Email: email, Name: "Invitee", Password: password}, token, now)
			results <- result{u, err}
		}()
	}
	close(start)
	winners = 0
	for range 2 {
		res := <-results
		if res.err == nil {
			winners++
		} else {
			status(t, res.err, "INVITATION_INVALID")
		}
	}
	if winners != 1 || pgValue[int](t, pool, "SELECT count(*) FROM aib_cp_users") != 2 ||
		pgValue[int](t, pool, "SELECT count(*) FROM aib_cp_project_members WHERE project_id=$1", project.ID) != 2 ||
		pgValue[int](t, pool, "SELECT used_count FROM aib_cp_invitations WHERE id=$1", invite.ID) != 1 {
		t.Fatalf("invitation winners=%d or partial registration", winners)
	}
	_, err = r.Register(ctx, identity.AccountInput{Email: " " + first.Email + " ", Name: "Duplicate", Password: password}, token, now)
	status(t, err, "EMAIL_IN_USE")
	settings, err := r.Settings(ctx)
	must(t, err)
	errs := make(chan error, 2)
	for range 2 {
		go func() {
			_, err := r.UpdateSettings(ctx, actor, settings.Version, settings.NodeUpdate, now)
			errs <- err
		}()
	}
	a, b := <-errs, <-errs
	if a != nil {
		a, b = b, a
	}
	must(t, a)
	status(t, b, "VERSION_CONFLICT")
}

func account(t *testing.T, r *identity.Repository, email string) (identity.User, identity.Principal, string) {
	t.Helper()
	u, err := r.Bootstrap(t.Context(), identity.AccountInput{Email: email, Name: "Owner", Password: password}, now)
	must(t, err)
	_, secret, err := r.Login(t.Context(), u.Email, password, now, now.Add(time.Hour))
	must(t, err)
	p, err := r.Authenticate(t.Context(), secret, "", now)
	must(t, err)
	return u, p, secret
}

func TestControlIdentityRevocationAndProjectIsolation(t *testing.T) {
	pool := fresh(t)
	ctx := t.Context()
	r := identity.New(pool)
	owner, p, cookie := account(t, r, "owner@example.test")
	first, err := r.CreateProject(ctx, p, identity.ProjectConfig{Name: "first"}, now)
	must(t, err)
	second, err := r.CreateProject(ctx, p, identity.ProjectConfig{Name: "second"}, now)
	must(t, err)
	_, token, err := r.IssueInvitation(ctx, p, identity.Invitation{ProjectID: first.ID, Role: identity.Editor}, now)
	must(t, err)
	user, err := r.Register(ctx, identity.AccountInput{Email: "editor@example.test", Name: "Editor", Password: password}, token, now)
	must(t, err)
	_, secret, err := r.Login(ctx, user.Email, password, now, now.Add(time.Hour))
	must(t, err)
	editor, err := r.Authenticate(ctx, secret, "", now)
	must(t, err)
	machine(t, pool, "shared", user.ID, "node-instance")
	exec(t, pool, `INSERT INTO aib_cp_locations(id,project_id,machine_id,record)
        VALUES ('permitted-location',$1,'shared','{}')`, first.ID)
	exec(t, pool, `INSERT INTO aib_cp_project_bindings(project_id,device_id,mode,owner_id,record)
        VALUES ($1,'permitted-device','allow',$2,'{}')`, first.ID, user.ID)
	rollback := errors.New("session cancellation failed")
	err = r.RemoveMember(ctx, p, first.ID, user.ID, now, func(_ context.Context, _ pgx.Tx, _ identity.MemberRemoval) error { return rollback })
	if !errors.Is(err, rollback) {
		t.Fatalf("removal rollback: %v", err)
	}
	_, err = r.Project(ctx, editor, first.ID, now)
	must(t, err)
	if pgValue[int](t, pool, `SELECT count(*) FROM aib_cp_project_bindings WHERE project_id=$1`, first.ID) != 1 {
		t.Fatal("failed revocation deleted device binding")
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	holdErr := make(chan error, 1)
	go func() {
		holdErr <- r.WithProjectWrite(ctx, editor, first.ID, identity.Editor, now, func(tx pgx.Tx) error {
			close(entered)
			<-release
			_, err := tx.Exec(ctx, `UPDATE aib_cp_projects SET record=record || '{"description":"committed"}'::jsonb WHERE id=$1`, first.ID)
			return err
		})
	}()
	select {
	case <-entered:
	case err := <-holdErr:
		t.Fatalf("enter high-risk write: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("high-risk write did not reach project lock")
	}
	kicked := make(chan error, 1)
	go func() {
		kicked <- r.RemoveMember(ctx, p, first.ID, user.ID, now, func(_ context.Context, _ pgx.Tx, removal identity.MemberRemoval) error {
			if removal.ProjectID != first.ID || removal.UserID != user.ID || len(removal.Machines) != 1 || removal.Machines[0] != "shared" ||
				len(removal.Devices) != 1 || removal.Devices[0] != "permitted-device" {
				t.Errorf("revocation scope %#v", removal)
			}
			return nil
		})
	}()
	deadline, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	must(t, r.UpdateProject(deadline, p, second.ID, identity.ProjectConfig{Name: "independent"}, now))
	select {
	case err := <-kicked:
		t.Fatalf("membership removal ran before the protected write committed: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	unblock()
	must(t, <-holdErr)
	must(t, <-kicked)
	err = r.WithProjectWrite(ctx, editor, first.ID, identity.Editor, now, func(pgx.Tx) error {
		t.Error("revoked member entered the write transaction")
		return nil
	})
	status(t, err, "NOT_FOUND")
	must(t, r.RenewCookie(ctx, p, now, now.Add(2*time.Hour)))
	_, err = r.Authenticate(ctx, cookie, "", now.Add(90*time.Minute))
	must(t, err)
	pat, patSecret, err := r.IssuePAT(ctx, p, identity.PAT{Name: "Files", Mode: "write", Scopes: []string{"files"}, ProjectIDs: []string{first.ID}}, now)
	must(t, err)
	pp, err := r.Authenticate(ctx, patSecret, "files", now)
	must(t, err)
	must(t, pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		return r.AuthorizeAsset(ctx, tx, pp, identity.Asset{ID: "asset", OwnerID: owner.ID, ProjectID: first.ID}, identity.WriteAsset, now)
	}))
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		return r.AuthorizeAsset(ctx, tx, pp, identity.Asset{ID: "asset", OwnerID: owner.ID, ProjectID: second.ID}, identity.ReadAsset, now)
	})
	status(t, err, "FORBIDDEN")
	revoked, err := r.RevokePAT(ctx, p, pat.ID, now)
	must(t, err)
	if revoked.ID != pat.ID || revoked.RevokedAt == nil || !revoked.RevokedAt.Equal(now) {
		t.Fatalf("unexpected revoked PAT: %#v", revoked)
	}
	_, err = r.Authenticate(ctx, patSecret, "files", now)
	status(t, err, "UNAUTHORIZED")
	must(t, r.RevokeCookie(ctx, p))
	_, err = r.Authenticate(ctx, cookie, "", now)
	status(t, err, "UNAUTHORIZED")
}

func allowWorkspace(context.Context, pgx.Tx, workspaces.Scope, bool) error { return nil }

func machine(t *testing.T, pool *pgxpool.Pool, id, owner, instance string) {
	t.Helper()
	exec(t, pool, `INSERT INTO aib_cp_machines(id,owner_id,instance_id,record)
        VALUES($1,$2,$3,'{"machine":{"os":"linux"}}')`, id, owner, instance)
}
