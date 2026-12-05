package agentplatform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"mime"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/robfig/cron/v3"
)

var scriptCronParser = cron.NewParser(cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow)
var scriptEnvName = regexp.MustCompile("^[A-Za-z_][A-Za-z0-9_]*$")
var scriptCommitSHA = regexp.MustCompile("^[a-f0-9]{40}([a-f0-9]{24})?$")

type scriptEnvInput struct {
	Name     string  `json:"name"`
	Value    *string `json:"value,omitempty"`
	IsSecret bool    `json:"isSecret"`
	HasValue bool    `json:"hasValue,omitempty"`
}

type scriptInput struct {
	Scope             string                `json:"scope,omitempty"`
	ProjectID         string                `json:"projectId,omitempty"`
	Name              *string               `json:"name,omitempty"`
	Description       *string               `json:"description,omitempty"`
	Runtime           *string               `json:"runtime,omitempty"`
	ExecMode          *string               `json:"execMode,omitempty"`
	Code              *string               `json:"code,omitempty"`
	RepoBranch        *string               `json:"repoBranch,omitempty"`
	MachineID         *string               `json:"machineId,omitempty"`
	ConcurrencyPolicy *string               `json:"concurrencyPolicy,omitempty"`
	MaxParallel       *int                  `json:"maxParallel,omitempty"`
	TimeoutSeconds    *int                  `json:"timeoutSeconds,omitempty"`
	EnvVars           *[]scriptEnvInput     `json:"envVars,omitempty"`
	Milestones        *[]ScriptMilestoneDef `json:"milestones,omitempty"`
	CronEnabled       *bool                 `json:"cronEnabled,omitempty"`
	CronExpr          *string               `json:"cronExpr,omitempty"`
	CronTZ            *string               `json:"cronTz,omitempty"`
	OnFailureSourceID *string               `json:"onFailureSourceId,omitempty"`
	ExpectedVersion   *int64                `json:"expectedVersion,omitempty"`
}

type scriptRunInput struct {
	Input     json.RawMessage `json:"input,omitempty"`
	Branch    string          `json:"branch,omitempty"`
	MachineID string          `json:"machineId,omitempty"`
}

func validScriptID(id, prefix string) bool {
	return strings.HasPrefix(id, prefix) && len(id) > len(prefix) && safeID(id)
}

func validScriptBranch(branch string) bool {
	if branch == "" {
		return true
	}
	if len(branch) > 256 || !label(branch, 256) || branch == "@" || strings.HasPrefix(branch, "-") ||
		strings.ContainsAny(branch, " ~^:?*[\\") || strings.Contains(branch, "..") ||
		strings.Contains(branch, "@{") || strings.HasSuffix(branch, ".") {
		return false
	}
	for _, part := range strings.Split(branch, "/") {
		if part == "" || strings.HasPrefix(part, ".") || strings.HasSuffix(part, ".lock") {
			return false
		}
	}
	return true
}

func nextScriptFire(expr, zone string, now time.Time) (time.Time, error) {
	if len(strings.Fields(expr)) != 5 || strings.Contains(expr, "=") {
		return time.Time{}, invalid("cronExpr must have five fields.")
	}
	location, err := time.LoadLocation(zone)
	if err != nil || zone == "" || zone == "Local" {
		return time.Time{}, invalid("cronTz must name an IANA time zone.")
	}
	schedule, err := scriptCronParser.Parse(expr)
	if err != nil {
		return time.Time{}, invalid("Invalid five-field cron expression.")
	}
	next := schedule.Next(now.In(location)).UTC()
	if next.IsZero() {
		return time.Time{}, invalid("The cron expression has no upcoming occurrence.")
	}
	return next, nil
}

func assignScriptField[T any](current *T, input *T) {
	if input != nil {
		*current = *input
	}
}

func (s *Server) scriptEnvironment(owner string, existing []scriptEnv, entries []scriptEnvInput) ([]scriptEnv, error) {
	result := make([]scriptEnv, 0, len(entries))
	old := make(map[string]scriptEnv, len(existing))
	for _, env := range existing {
		old[env.Name] = env
	}
	seen := map[string]bool{}
	for _, entry := range entries {
		key := strings.ToUpper(entry.Name)
		if !scriptEnvName.MatchString(entry.Name) || strings.HasPrefix(key, "AIB_") || strings.HasPrefix(key, "AI_BUILDER_") || seen[key] {
			return nil, invalid("Use distinct environment names and reserve AIB_ and AI_BUILDER_ names for the runtime.")
		}
		seen[key] = true
		if entry.Value != nil && strings.ContainsRune(*entry.Value, 0) {
			return nil, invalid("Environment values cannot contain NUL.")
		}
		item := scriptEnv{Name: entry.Name, IsSecret: entry.IsSecret, Value: entry.Value}
		if entry.IsSecret {
			item.Value = nil
			if entry.Value != nil && *entry.Value != "" {
				sealed, err := s.store.seal([]byte(*entry.Value))
				if err != nil {
					return nil, err
				}
				item.SecretValueSealed, item.SecretOwner = sealed, owner
			} else if entry.Value == nil {
				prior := old[entry.Name]
				item.SecretValueSealed, item.SecretOwner = prior.SecretValueSealed, prior.SecretOwner
			}
			if item.SecretOwner == "" {
				item.SecretOwner = owner
			}
		}
		result = append(result, item)
	}
	return result, nil
}

func publicScript(d ScriptDetail) ScriptDetail {
	d.EnvVars = slices.Clone(d.EnvVars)
	for i := range d.EnvVars {
		env := &d.EnvVars[i]
		if env.IsSecret {
			env.HasValue = len(env.SecretValueSealed) > 0
			env.Value = nil
		}
		env.SecretValueSealed, env.SecretOwner = nil, ""
	}
	return d
}

func (s *Server) saveScript(ctx context.Context, st *state, a moduleIdentity, id string, in scriptInput) (int, any, error) {
	tx, err := s.scripts.pg.Begin(ctx)
	if err != nil {
		return 0, nil, err
	}
	defer tx.Rollback(ctx)
	now := s.now().UTC()
	create := id == ""
	d := ScriptDetail{OwnerID: a.userID, ProjectID: in.ProjectID, AuthorizedBy: a.userID, ExecMode: "inline", ConcurrencyPolicy: "queue",
		MaxParallel: 4, TimeoutSeconds: 300, EnvVars: []scriptEnv{}, Milestones: []ScriptMilestoneDef{}, CronTZ: "Asia/Shanghai", Version: 1, CreatedAt: now}
	if create {
		d.Scope, err = validateTableScope(in.Scope, in.ProjectID)
		if err != nil {
			return 0, nil, err
		}
		d.ID, err = newID("scr_")
		if err != nil {
			return 0, nil, err
		}
	} else {
		d, err = loadScript(ctx, tx, id, true)
		if err != nil {
			return 0, nil, err
		}
		if in.Scope != "" && in.Scope != d.Scope || in.ProjectID != "" && in.ProjectID != d.ProjectID {
			return 0, nil, invalid("A script cannot move between scopes.")
		}
		if in.ExpectedVersion != nil && *in.ExpectedVersion != d.Version {
			return 0, nil, problem(409, "SCRIPT_CHANGED", "Reload the script before editing it.")
		}
		d.Version++
	}
	role := a.scriptRole(st, d.OwnerID, d.ProjectID)
	if role == "" && !create {
		return 0, nil, missing()
	}
	if !a.canWrite() || !editable(role) {
		return 0, nil, scriptForbidden()
	}
	executionEdit := create || in.Runtime != nil || in.ExecMode != nil || in.Code != nil || in.MachineID != nil || in.EnvVars != nil ||
		in.RepoBranch != nil || in.TimeoutSeconds != nil || in.ConcurrencyPolicy != nil || in.MaxParallel != nil
	scheduleEdit := in.CronEnabled != nil || in.CronExpr != nil || in.CronTZ != nil || in.OnFailureSourceID != nil
	if !create && (executionEdit || scheduleEdit) && !a.canEditScriptExecution(st, d) {
		return 0, nil, scriptForbidden()
	}
	assignScriptField(&d.Name, in.Name)
	assignScriptField(&d.Description, in.Description)
	assignScriptField(&d.Runtime, in.Runtime)
	assignScriptField(&d.ExecMode, in.ExecMode)
	assignScriptField(&d.Code, in.Code)
	assignScriptField(&d.RepoBranch, in.RepoBranch)
	assignScriptField(&d.MachineID, in.MachineID)
	assignScriptField(&d.ConcurrencyPolicy, in.ConcurrencyPolicy)
	assignScriptField(&d.MaxParallel, in.MaxParallel)
	assignScriptField(&d.TimeoutSeconds, in.TimeoutSeconds)
	assignScriptField(&d.CronEnabled, in.CronEnabled)
	assignScriptField(&d.CronExpr, in.CronExpr)
	assignScriptField(&d.CronTZ, in.CronTZ)
	assignScriptField(&d.OnFailureSourceID, in.OnFailureSourceID)
	if in.Milestones != nil {
		if err := validateScriptMilestones(*in.Milestones); err != nil {
			return 0, nil, err
		}
		d.Milestones = *in.Milestones
	}
	if in.EnvVars != nil {
		d.EnvVars, err = s.scriptEnvironment(a.userID, d.EnvVars, *in.EnvVars)
		if err != nil {
			return 0, nil, err
		}
	}
	if (executionEdit || scheduleEdit) && !a.canEditScriptExecution(st, d) {
		return 0, nil, scriptForbidden()
	}
	d.Name = strings.TrimSpace(d.Name)
	if !label(d.Name, 160) || !bounded(d.Description, 4000) || strings.TrimSpace(d.Code) == "" ||
		!utf8.ValidString(d.Code) || strings.ContainsRune(d.Code, 0) || len(d.Code) > 512<<10 {
		return 0, nil, invalid("Provide a name and nonempty UTF-8 script source of at most 512 KiB.")
	}
	if d.Runtime != "python" && d.Runtime != "node" && d.Runtime != "shell" || d.ExecMode != "inline" && d.ExecMode != "repo" {
		return 0, nil, invalid("Choose python, node or shell and inline or repo execution.")
	}
	if d.ExecMode == "repo" && d.ProjectID == "" || d.ExecMode != "repo" && d.RepoBranch != "" || !validScriptBranch(d.RepoBranch) {
		return 0, nil, invalid("Repo execution requires a project and an optional valid branch.")
	}
	if d.ConcurrencyPolicy != "queue" && d.ConcurrencyPolicy != "parallel" && d.ConcurrencyPolicy != "cancel_previous" ||
		d.MaxParallel < 1 || d.MaxParallel > math.MaxInt32 || d.TimeoutSeconds < 1 || d.TimeoutSeconds > 86400 {
		return 0, nil, invalid("Choose queue, parallel or cancel_previous, a positive maxParallel and timeoutSeconds between 1 and 86400.")
	}
	if in.OnFailureSourceID != nil && d.OnFailureSourceID != "" && !validScriptID(d.OnFailureSourceID, "evsrc_") {
		return 0, nil, invalid("Use a valid onFailureSourceId.")
	}
	if in.OnFailureSourceID != nil && d.OnFailureSourceID != "" && s.messages != nil {
		if !allowsModule(a.allowedScopes(), "messages") {
			return 0, nil, runtimeModuleDenied()
		}
		src, err := loadEventSource(ctx, tx, d.OnFailureSourceID)
		if err != nil {
			return 0, nil, err
		}
		if src.ProjectID != d.ProjectID || !editable(a.scriptRole(st, src.OwnerID, src.ProjectID)) {
			return 0, nil, messageForbidden()
		}
	}
	if d.MachineID != "" && !scriptMachineAllowed(st, d, a.userID, d.MachineID) {
		return 0, nil, invalid("Select a machine in the script's scope.")
	}
	if executionEdit || scheduleEdit {
		d.AuthorizedBy = a.userID
		d.allowedScopes = intersectModuleScopes(d.allowedScopes, a.allowedScopes())
	}
	if d.CronExpr != "" || d.CronEnabled {
		next, err := nextScriptFire(d.CronExpr, d.CronTZ, now)
		if err != nil {
			return 0, nil, err
		}
		if d.CronEnabled && (scheduleEdit || d.NextFireAt == nil) {
			d.NextFireAt = &next
		}
	} else if loc, err := time.LoadLocation(d.CronTZ); err != nil || loc == time.Local {
		return 0, nil, invalid("cronTz must name an IANA time zone.")
	}
	if !d.CronEnabled {
		d.NextFireAt = nil
	}
	d.UpdatedAt = now
	_, err = tx.Exec(ctx, `INSERT INTO aib_scripts (`+scriptFields+`)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26)
		ON CONFLICT(id) DO UPDATE SET name=excluded.name,description=excluded.description,runtime=excluded.runtime,
		exec_mode=excluded.exec_mode,code=excluded.code,repo_branch=excluded.repo_branch,machine_id=excluded.machine_id,
		concurrency_policy=excluded.concurrency_policy,max_parallel=excluded.max_parallel,timeout_seconds=excluded.timeout_seconds,
		env_vars=excluded.env_vars,cron_enabled=excluded.cron_enabled,cron_expr=excluded.cron_expr,cron_tz=excluded.cron_tz,
		next_fire_at=excluded.next_fire_at,authorized_by=excluded.authorized_by,on_failure_source_id=excluded.on_failure_source_id,
		version=excluded.version,updated_at=excluded.updated_at,allowed_scopes=excluded.allowed_scopes,milestones=excluded.milestones`,
		d.ID, d.Scope, d.ProjectID, d.OwnerID, d.Name, d.Description, d.Runtime, d.ExecMode, d.Code, d.RepoBranch, d.MachineID,
		d.ConcurrencyPolicy, d.MaxParallel, d.TimeoutSeconds, d.EnvVars, d.CronEnabled, d.CronExpr, d.CronTZ, d.NextFireAt, d.AuthorizedBy,
		d.OnFailureSourceID, d.Version, d.CreatedAt, d.UpdatedAt, d.allowedScopes, d.Milestones)
	if err != nil {
		return 0, nil, err
	}
	if err = tx.Commit(ctx); err != nil {
		return 0, nil, err
	}
	s.scripts.signal()
	status, action := 200, "updated"
	if create {
		status, action = 201, "created"
	}
	s.emitSessionResourceActivity(a.session, sessionResourceActivity{"script", action, d.ID, d.Name, d.Scope, d.ProjectID,
		map[string]any{"runtime": d.Runtime, "version": d.Version, "milestones": d.Milestones}})
	return status, map[string]any{"script": publicScript(d)}, nil
}

func (s *Server) scriptRoutes() {
	routes := map[string]string{
		"GET /api/v1/scripts": "list", "POST /api/v1/scripts": "create", "GET /api/v1/scripts/{id}": "show",
		"POST /api/v1/scripts/{id}": "edit", "POST /api/v1/scripts/{id}/delete": "delete",
		"POST /api/v1/scripts/{id}/run": "run", "GET /api/v1/scripts/{id}/runs": "script-runs",
		"GET /api/v1/script-runs": "runs", "GET /api/v1/script-runs/{runId}": "status",
		"POST /api/v1/script-runs/{runId}/progress": "progress",
		"GET /api/v1/script-runs/{runId}/logs":      "logs", "POST /api/v1/script-runs/{runId}/cancel": "cancel",
	}
	for route, action := range routes {
		s.mux.HandleFunc(route, func(w http.ResponseWriter, r *http.Request) { s.scriptHTTP(w, r, action) })
	}
	s.mux.HandleFunc("GET /api/v1/machines/{id}/script-runs/{runId}/payload", s.scriptPayloadHTTP)
	s.mux.HandleFunc("POST /api/v1/machines/{id}/script-runs/{runId}/events", s.scriptEventsHTTP)
}

func (s *Server) scriptHTTP(w http.ResponseWriter, r *http.Request, action string) {
	if s.scripts == nil {
		writeError(w, scriptsUnconfigured())
		return
	}
	var raw []byte
	if r.Method == "POST" {
		var err error
		raw, err = s.readScriptBody(w, r)
		if err != nil {
			writeError(w, err)
			return
		}
	}
	status, result, err := func() (int, any, error) {
		s.store.mu.Lock()
		defer s.store.mu.Unlock()
		st := &s.store.state
		if action == "progress" {
			return s.updateScriptProgress(r.Context(), st, r, r.PathValue("runId"), raw)
		}
		a, err := s.scopedModuleIdentity(st, r, "scripts")
		if err != nil {
			return 0, nil, err
		}
		return s.dispatchScriptHTTP(r, st, a, raw, action)
	}()
	if err != nil {
		writeError(w, scriptDBError(err))
		return
	}
	writeJSON(w, status, result)
}

func (s *Server) readScriptBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	if content := r.Header.Get("Content-Type"); content != "" {
		media, _, err := mime.ParseMediaType(content)
		if err != nil || media != "application/json" {
			return nil, problem(415, "UNSUPPORTED_MEDIA_TYPE", "Send an application/json request body.")
		}
	}
	raw, err := s.readMemoryBody(w, r, 1<<20)
	if len(raw) == 0 && err == nil {
		raw = []byte("{}")
	}
	return raw, err
}

func (s *Server) dispatchScriptHTTP(r *http.Request, st *state, a moduleIdentity, raw []byte, action string) (int, any, error) {
	ctx := r.Context()
	db := s.scripts.pg
	query := r.URL.Query()
	id, runID := r.PathValue("id"), r.PathValue("runId")
	if id != "" && !validScriptID(id, "scr_") || runID != "" && !validScriptID(runID, "srun_") {
		return 0, nil, missing()
	}
	if action == "create" || action == "edit" {
		var input scriptInput
		if err := decodeBody(raw, &input); err != nil {
			return 0, nil, err
		}
		return s.saveScript(ctx, st, a, id, input)
	}
	if action == "list" || action == "runs" {
		project := query.Get("projectId")
		_, err := validateTableScope(query.Get("scope"), project)
		if err != nil {
			return 0, nil, err
		}
		if a.scriptRole(st, a.userID, project) == "" {
			return 0, nil, missing()
		}
		if action == "runs" {
			runs, err := s.listScriptRuns(ctx, db, r, "project_id=$2 AND ($2<>'' OR owner_id=$3)", project, a.userID)
			return 200, map[string]any{"runs": runs}, err
		}
		// The list projection carries metadata, with source and environment only on show.
		fields := strings.Replace(strings.Replace(scriptFields, ",code,", ",'',", 1), ",env_vars,", ",'[]'::jsonb,", 1)
		rows, err := db.Query(ctx, "SELECT "+fields+" FROM aib_scripts WHERE project_id=$1 AND ($1<>'' OR owner_id=$2) ORDER BY updated_at DESC,id", project, a.userID)
		if err != nil {
			return 0, nil, err
		}
		items, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (ScriptDetail, error) { return scanScript(r) })
		return 200, map[string]any{"scripts": items}, err
	}
	if runID != "" {
		run, err := loadScriptRun(ctx, db, runID, false)
		if err != nil {
			return 0, nil, err
		}
		role := a.scriptRole(st, run.ownerID, run.ProjectID)
		if role == "" {
			return 0, nil, missing()
		}
		switch action {
		case "status":
			return 200, map[string]any{"run": run}, nil
		case "cancel":
			if !a.canWrite() || !editable(role) || !manageable(role) && a.userID != run.TriggeredByUser {
				return 0, nil, scriptForbidden()
			}
			var input struct{}
			if err := decodeBody(raw, &input); err != nil {
				return 0, nil, err
			}
			var canceled scriptCanceledRuns
			err = s.cancelScripts(ctx, db, &canceled, "id=$2", "canceled", run.ID)
			if err == nil {
				canceled.emit(s)
				run, err = loadScriptRun(ctx, db, run.ID, false)
				s.scripts.signal()
			}
			return 200, map[string]any{"run": run}, err
		case "logs":
			return s.scriptLogs(ctx, r, run)
		}
	}
	d, err := loadScript(ctx, db, id, false)
	if err != nil {
		return 0, nil, err
	}
	role := a.scriptRole(st, d.OwnerID, d.ProjectID)
	if role == "" {
		return 0, nil, missing()
	}
	switch action {
	case "show":
		return 200, map[string]any{"script": publicScript(d), "permissions": map[string]bool{
			"canEdit": a.canEditScriptExecution(st, d), "canRun": editable(role) && a.canWrite(),
		}}, nil
	case "script-runs":
		runs, err := s.listScriptRuns(ctx, db, r, "script_id=$2", id)
		return 200, map[string]any{"runs": runs}, err
	case "delete":
		if !a.canEditScriptExecution(st, d) || a.token != nil && !a.token.AllowDelete {
			return 0, nil, scriptForbidden()
		}
		var input struct{}
		if err := decodeBody(raw, &input); err != nil {
			return 0, nil, err
		}
		var canceled scriptCanceledRuns
		err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
			if err := s.cancelScripts(ctx, tx, &canceled, "script_id=$2", "canceled", id); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, "DELETE FROM aib_scripts WHERE id=$1", id)
			return err
		})
		if err == nil {
			canceled.emit(s)
			s.emitSessionResourceActivity(a.session, sessionResourceActivity{"script", "deleted", d.ID, d.Name, d.Scope, d.ProjectID, map[string]any{"runtime": d.Runtime}})
			s.scripts.signal()
		}
		return 200, map[string]bool{"ok": true}, err
	case "run":
		if !a.canWrite() || !editable(role) {
			return 0, nil, scriptForbidden()
		}
		var input scriptRunInput
		if err := decodeBody(raw, &input); err != nil {
			return 0, nil, err
		}
		if input.Branch != "" && d.ExecMode != "repo" || !validScriptBranch(input.Branch) || len(input.Input) > 256<<10 {
			return 0, nil, invalid("Use a valid repo branch and input JSON of at most 256 KiB.")
		}
		if (input.Branch != "" || input.MachineID != "") && !a.canEditScriptExecution(st, d) {
			return 0, nil, scriptForbidden()
		}
		if input.MachineID != "" && !scriptMachineAllowed(st, d, a.userID, input.MachineID) {
			return 0, nil, invalid("Select a machine in the script's scope.")
		}
		runKind := "manual"
		if a.credentialKey != "" || r.Header.Get("X-AIBuilder-Client") == "cli" {
			runKind = "cli"
		}
		origin := scriptRunOrigin{user: a.userID, kind: runKind, scopes: a.allowedScopes()}
		if a.run != nil {
			origin.hop = a.run.HopCount + 1
			origin.triggerEvent, origin.rootEvent = a.run.TriggerEventID, a.run.RootEventID
		} else if a.session != nil {
			origin.sessionID = a.session.Session.ID
			origin.hop = a.session.AutoHopCount + 1
			origin.triggerEvent, origin.rootEvent = a.session.AutoRootEventID, a.session.AutoRootEventID
		}
		if origin.hop >= maxAutoHops {
			return 0, nil, conflict("Script automation hop limit reached.")
		}
		var run ScriptRun
		var canceled scriptCanceledRuns
		err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
			var err error
			run, err = s.enqueueScript(ctx, tx, d, input, origin, r.Header.Get("Idempotency-Key"), digest(raw), &canceled)
			return err
		})
		if err == nil {
			canceled.emit(s)
			if run.enqueued && a.session != nil {
				s.emitScriptRunActivityNamed(run, d.Name, d.Runtime, true)
			}
			s.scripts.signal()
		}
		return 201, map[string]any{"run": run}, err
	}
	return 0, nil, missing()
}

func (s *Server) listScriptRuns(ctx context.Context, db tableDB, r *http.Request, where string, args ...any) ([]ScriptRun, error) {
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 200 {
			return nil, invalid("Use a run limit between 1 and 200.")
		}
		limit = n
	}
	// History listings omit the input and execution snapshot.
	rows, err := db.Query(ctx, "SELECT "+scriptRunMetadataFields+" FROM aib_script_runs WHERE "+where+" ORDER BY created_at DESC,enqueue_seq DESC LIMIT $1", append([]any{limit}, args...)...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (ScriptRun, error) { return scanScriptRun(r) })
}

func (s *Server) scriptLogs(ctx context.Context, r *http.Request, run ScriptRun) (int, any, error) {
	after := 0
	if raw := r.URL.Query().Get("afterSeq"); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 32)
		if err != nil || n < 0 {
			return 0, nil, invalid("afterSeq must be nonnegative.")
		}
		after = int(n)
	}
	rows, err := s.scripts.pg.Query(ctx, "SELECT seq,stream,chunk,created_at FROM aib_script_run_logs WHERE run_id=$1 AND seq>$2 ORDER BY seq LIMIT 256", run.ID, after)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	chunks := []ScriptLogChunk{}
	size := 0
	for rows.Next() {
		var c ScriptLogChunk
		if err = rows.Scan(&c.Seq, &c.Stream, &c.Chunk, &c.CreatedAt); err != nil {
			return 0, nil, err
		}
		if size+len(c.Chunk) > 96<<10 && len(chunks) > 0 {
			break
		}
		size += len(c.Chunk)
		after = c.Seq
		chunks = append(chunks, c)
	}
	run.InputPayload = nil
	return 200, map[string]any{"run": run, "chunks": chunks, "nextSeq": after}, rows.Err()
}

type scriptRunOrigin struct {
	user, kind, triggerEvent, rootEvent, sessionID string
	hop                                            int
	scopes                                         []string
}

func (s *Server) enqueueScript(ctx context.Context, tx pgx.Tx, d ScriptDetail, in scriptRunInput, origin scriptRunOrigin, key, hash string, canceled *scriptCanceledRuns) (ScriptRun, error) {
	scopes := intersectModuleScopes(d.allowedScopes, origin.scopes)
	var id string
	if key != "" {
		if !validUUID(key) {
			return ScriptRun{}, invalid("Idempotency-Key must be a stable UUID.")
		}
		id = "srun_" + digest([]byte(d.ID + "\x00" + origin.user + "\x00" + key))[:32]
		old, err := loadScriptRun(ctx, tx, id, false)
		if err == nil {
			if old.requestHash != hash || (old.allowedScopes == nil) != (scopes == nil) || !slices.Equal(old.allowedScopes, scopes) {
				return ScriptRun{}, problem(409, "IDEMPOTENCY_CONFLICT", "This key was used for a different run request.")
			}
			return old, nil
		}
		var api *apiError
		if !errors.As(err, &api) || api.status != 404 {
			return ScriptRun{}, err
		}
	} else {
		var err error
		id, err = newID("srun_")
		if err != nil {
			return ScriptRun{}, err
		}
	}
	if d.ConcurrencyPolicy == "cancel_previous" {
		if err := s.cancelScripts(ctx, tx, canceled, "script_id=$2", "canceled", d.ID); err != nil {
			return ScriptRun{}, err
		}
	}
	now := s.now().UTC()
	branch := in.Branch
	if branch == "" {
		branch = d.RepoBranch
	}
	machine := in.MachineID
	if machine == "" {
		machine = d.MachineID
	}
	authority := d.AuthorizedBy
	if origin.kind == "cron" {
		authority = origin.user
	}
	r := ScriptRun{ID: id, ScriptID: d.ID, ScriptVersion: d.Version, ProjectID: d.ProjectID, TriggeredByKind: origin.kind, TriggeredByUser: origin.user,
		HopCount: origin.hop, TriggerEventID: origin.triggerEvent, RootEventID: origin.rootEvent, allowedScopes: scopes, Status: "queued", InputPayload: in.Input, CreatedAt: now, ownerID: d.OwnerID, authorizedBy: authority, branch: branch, requestedMachine: machine,
		TriggeredBySessionID: origin.sessionID, enqueued: true}
	if len(d.Milestones) > 0 {
		r.Progress = initialScriptProgress(d.Milestones, now)
	}
	_, err := tx.Exec(ctx, `INSERT INTO aib_script_runs (id,script_id,script_version,project_id,triggered_by_kind,triggered_by_user,hop_count,
		status,input_payload,created_at,owner_id,authorized_by,definition,requested_machine,branch,request_hash,trigger_event_id,root_event_id,allowed_scopes,progress,triggered_by_session_id)
		VALUES($1,$2,$3,$4,$5,$6,$7,'queued',$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)`,
		id, d.ID, d.Version, d.ProjectID, origin.kind, origin.user, origin.hop, in.Input, now, d.OwnerID, authority, d, machine, branch, hash, origin.triggerEvent, origin.rootEvent, scopes, r.Progress, r.TriggeredBySessionID)
	return r, err
}

type scriptCanceledRun struct {
	run           ScriptRun
	name, runtime string
}

type scriptCanceledRuns []scriptCanceledRun

func (runs scriptCanceledRuns) emit(s *Server) {
	for _, row := range runs {
		s.emitScriptRunActivityNamed(row.run, row.name, row.runtime, false)
	}
}

func (s *Server) cancelScripts(ctx context.Context, db tableDB, canceled *scriptCanceledRuns, where, reason string, args ...any) error {
	rows, err := db.Query(ctx, fmt.Sprintf(`WITH matched AS (
		SELECT id,
			CASE WHEN status='queued' AND triggered_by_session_id<>'' THEN definition->>'name' END AS name,
			CASE WHEN status='queued' AND triggered_by_session_id<>'' THEN definition->>'runtime' END AS runtime
		FROM aib_script_runs WHERE status IN ('queued','starting','running') AND (%s) FOR UPDATE
	), changed AS (
		UPDATE aib_script_runs r SET status=CASE WHEN r.status='queued' THEN 'canceled' ELSE 'canceling' END,
			finished_at=CASE WHEN r.status='queued' THEN $1 ELSE r.finished_at END,
			definition=CASE WHEN r.status='queued' THEN NULL ELSE r.definition END, cancel_reason=$%d
		FROM matched m WHERE r.id=m.id
		RETURNING r.id,r.script_id,r.project_id,r.status,r.progress,r.triggered_by_session_id,m.name,m.runtime
	)
	SELECT * FROM changed WHERE status='canceled' AND triggered_by_session_id<>''`, where, len(args)+2),
		append(append([]any{s.now().UTC()}, args...), reason)...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var r ScriptRun
		var name, runtime string
		if err := rows.Scan(&r.ID, &r.ScriptID, &r.ProjectID, &r.Status, &r.Progress, &r.TriggeredBySessionID, &name, &runtime); err != nil {
			return err
		}
		if canceled != nil {
			*canceled = append(*canceled, scriptCanceledRun{r, name, runtime})
		}
	}
	return rows.Err()
}
