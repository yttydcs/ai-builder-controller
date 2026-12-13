package scripts

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"
	"unicode/utf8"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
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

type Input struct {
	CasePurpose       *string               `json:"casePurpose,omitempty"`
	CaseMetrics       *[]string             `json:"caseMetrics,omitempty"`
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

type RunInput struct {
	Input     json.RawMessage `json:"input,omitempty"`
	Branch    string          `json:"branch,omitempty"`
	MachineID string          `json:"machineId,omitempty"`
}

func ValidScriptID(id, prefix string) bool {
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

func AssignScriptField[T any](current *T, input *T) {
	if input != nil {
		*current = *input
	}
}

func (s *Store) scriptEnvironment(owner string, existing []Env, entries []scriptEnvInput) ([]Env, error) {
	result := make([]Env, 0, len(entries))
	old := make(map[string]Env, len(existing))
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
		item := Env{Name: entry.Name, IsSecret: entry.IsSecret, Value: entry.Value}
		if entry.IsSecret {
			item.Value = nil
			if entry.Value != nil && *entry.Value != "" {
				// Reuse identical secret ciphertext so a fresh nonce cannot bump the version.
				prior := old[entry.Name]
				if prior.SecretOwner == owner && len(prior.SecretValueSealed) > 0 {
					value, err := s.control.Unseal(prior.SecretValueSealed)
					if err != nil {
						return nil, err
					}
					if subtle.ConstantTimeCompare(value, []byte(*entry.Value)) == 1 {
						result = append(result, prior)
						continue
					}
				}
				sealed, err := s.control.Seal([]byte(*entry.Value))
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

func (s *Store) saveScript(ctx context.Context, a Actor, id string, in Input) (int, any, error) {
	tx, err := s.pg.Begin(ctx)
	if err != nil {
		return 0, nil, err
	}
	defer tx.Rollback(ctx)
	now := s.now().UTC()
	create := id == ""
	d := ScriptDetail{OwnerID: a.UserID, ProjectID: in.ProjectID, AuthorizedBy: a.UserID, ExecMode: "inline", ConcurrencyPolicy: "queue",
		MaxParallel: 4, TimeoutSeconds: 300, CaseMetrics: []string{}, EnvVars: []Env{}, Milestones: []ScriptMilestoneDef{}, CronTZ: "Asia/Shanghai", Version: 1, CreatedAt: now}
	if create {
		d.Scope, err = messageScope(in.Scope, in.ProjectID)
		if err != nil {
			return 0, nil, err
		}
		d.ID, err = newID("scr_")
		if err != nil {
			return 0, nil, err
		}
	} else {
		d, err = Load(ctx, tx, id, true)
		if err != nil {
			return 0, nil, err
		}
	}
	role, err := a.Access(d.Scope, d.OwnerID, d.ProjectID)
	if err != nil && (!create || d.Scope == "system") {
		return 0, nil, err
	}
	if !a.Write || !editable(role) {
		return 0, nil, scriptForbidden()
	}
	if !create {
		if in.Scope != "" && in.Scope != d.Scope || in.ProjectID != "" && in.ProjectID != d.ProjectID {
			return 0, nil, invalid("A script cannot move between scopes.")
		}
		if in.ExpectedVersion != nil && *in.ExpectedVersion != d.Version {
			return 0, nil, problem(409, "SCRIPT_CHANGED", "Reload the script before editing it.")
		}
	}
	prior := d
	executionEdit := create || in.CasePurpose != nil || in.CaseMetrics != nil || in.Runtime != nil || in.ExecMode != nil || in.Code != nil || in.MachineID != nil || in.EnvVars != nil ||
		in.RepoBranch != nil || in.TimeoutSeconds != nil || in.ConcurrencyPolicy != nil || in.MaxParallel != nil
	scheduleEdit := in.CronEnabled != nil || in.CronExpr != nil || in.CronTZ != nil || in.OnFailureSourceID != nil
	if !create && (executionEdit || scheduleEdit) && !a.Edit(d) {
		return 0, nil, scriptForbidden()
	}
	AssignScriptField(&d.CasePurpose, in.CasePurpose)
	if !slices.Contains([]string{"", "read_only", "isolated_write", "scoped_write"}, d.CasePurpose) {
		return 0, nil, invalid("Invalid casePurpose.")
	}
	if in.CaseMetrics != nil {
		d.CaseMetrics = *in.CaseMetrics
		if len(d.CaseMetrics) > 32 {
			return 0, nil, invalid("At most 32 caseMetrics are allowed.")
		}
		for i, name := range d.CaseMetrics {
			if !safeID(name) || slices.Contains(d.CaseMetrics[:i], name) {
				return 0, nil, invalid("Use distinct valid metric IDs.")
			}
		}
	}
	AssignScriptField(&d.Name, in.Name)
	AssignScriptField(&d.Description, in.Description)
	AssignScriptField(&d.Runtime, in.Runtime)
	AssignScriptField(&d.ExecMode, in.ExecMode)
	AssignScriptField(&d.Code, in.Code)
	AssignScriptField(&d.RepoBranch, in.RepoBranch)
	AssignScriptField(&d.MachineID, in.MachineID)
	AssignScriptField(&d.ConcurrencyPolicy, in.ConcurrencyPolicy)
	AssignScriptField(&d.MaxParallel, in.MaxParallel)
	AssignScriptField(&d.TimeoutSeconds, in.TimeoutSeconds)
	AssignScriptField(&d.CronEnabled, in.CronEnabled)
	AssignScriptField(&d.CronExpr, in.CronExpr)
	AssignScriptField(&d.CronTZ, in.CronTZ)
	AssignScriptField(&d.OnFailureSourceID, in.OnFailureSourceID)
	if in.Milestones != nil {
		if err := validateScriptMilestones(*in.Milestones); err != nil {
			return 0, nil, err
		}
		d.Milestones = *in.Milestones
	}
	if in.EnvVars != nil {
		d.EnvVars, err = s.scriptEnvironment(a.UserID, d.EnvVars, *in.EnvVars)
		if err != nil {
			return 0, nil, err
		}
	}
	if (executionEdit || scheduleEdit) && !a.Edit(d) {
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
	if in.OnFailureSourceID != nil && d.OnFailureSourceID != "" && !ValidScriptID(d.OnFailureSourceID, "evsrc_") {
		return 0, nil, invalid("Use a valid onFailureSourceId.")
	}
	if in.OnFailureSourceID != nil && d.OnFailureSourceID != "" {
		if err := a.FailureSource(ctx, tx, d); err != nil {
			return 0, nil, err
		}
	}
	if d.MachineID != "" && !a.MachineAllowed(d, d.MachineID) {
		return 0, nil, invalid("Select a machine in the script's scope.")
	}
	if executionEdit || scheduleEdit {
		d.AuthorizedBy = a.UserID
		d.allowedScopes = contract.IntersectModuleScopes(d.allowedScopes, a.Scopes)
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
	changed := create || prior.Runtime != d.Runtime || prior.ExecMode != d.ExecMode || prior.Code != d.Code ||
		prior.RepoBranch != d.RepoBranch || prior.MachineID != d.MachineID || prior.ConcurrencyPolicy != d.ConcurrencyPolicy ||
		prior.TimeoutSeconds != d.TimeoutSeconds || !reflect.DeepEqual(prior.EnvVars, d.EnvVars) ||
		prior.CasePurpose != d.CasePurpose || !slices.Equal(prior.CaseMetrics, d.CaseMetrics)
	if changed && !create {
		d.Version++
	}
	d.UpdatedAt = now
	_, err = tx.Exec(ctx, `INSERT INTO aib_scripts (`+scriptFields+`)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28)
		ON CONFLICT(id) DO UPDATE SET name=excluded.name,description=excluded.description,runtime=excluded.runtime,
		exec_mode=excluded.exec_mode,code=excluded.code,repo_branch=excluded.repo_branch,machine_id=excluded.machine_id,
		concurrency_policy=excluded.concurrency_policy,max_parallel=excluded.max_parallel,timeout_seconds=excluded.timeout_seconds,
		env_vars=excluded.env_vars,cron_enabled=excluded.cron_enabled,cron_expr=excluded.cron_expr,cron_tz=excluded.cron_tz,
		next_fire_at=excluded.next_fire_at,authorized_by=excluded.authorized_by,on_failure_source_id=excluded.on_failure_source_id,
		version=excluded.version,updated_at=excluded.updated_at,allowed_scopes=excluded.allowed_scopes,milestones=excluded.milestones,case_purpose=excluded.case_purpose,case_metrics=excluded.case_metrics`,
		d.ID, d.Scope, d.ProjectID, d.OwnerID, d.Name, d.Description, d.Runtime, d.ExecMode, d.Code, d.RepoBranch, d.MachineID,
		d.ConcurrencyPolicy, d.MaxParallel, d.TimeoutSeconds, d.EnvVars, d.CronEnabled, d.CronExpr, d.CronTZ, d.NextFireAt, d.AuthorizedBy,
		d.OnFailureSourceID, d.Version, d.CreatedAt, d.UpdatedAt, d.allowedScopes, d.Milestones, d.CasePurpose, d.CaseMetrics)
	if err == nil && changed {
		_, err = tx.Exec(ctx, `INSERT INTO aib_script_versions(script_id,version,runtime,exec_mode,code,repo_branch,machine_id,concurrency_policy,timeout_seconds,env_vars,case_purpose,case_metrics,authorized_by,created_at)
 SELECT id,version,runtime,exec_mode,code,repo_branch,machine_id,concurrency_policy,timeout_seconds,env_vars,case_purpose,case_metrics,authorized_by,updated_at FROM aib_scripts WHERE id=$1`, d.ID)
	}
	if err != nil {
		return 0, nil, err
	}
	if err = tx.Commit(ctx); err != nil {
		return 0, nil, err
	}
	s.Signal()
	status, action := 200, "updated"
	if create {
		status, action = 201, "created"
	}
	a.Activity(contract.ResourceActivity{Kind: "script", Action: action, ID: d.ID, Title: d.Name, Scope: d.Scope, ProjectID: d.ProjectID, Meta: map[string]any{"runtime": d.Runtime, "version": d.Version, "milestones": d.Milestones}})
	return status, map[string]any{"script": publicScript(d)}, nil
}

func (s *Store) Dispatch(ctx context.Context, a Actor, req Request, ledger ReplayLedger) (int, any, error) {
	db := s.pg
	query, id, runID, raw, action, key := req.Query, req.ID, req.RunID, req.Body, req.Action, req.IdempotencyKey
	if id != "" && !ValidScriptID(id, "scr_") || runID != "" && !ValidScriptID(runID, "srun_") {
		return 0, nil, missing()
	}
	if action == "create" || action == "edit" {
		var input Input
		if err := s.control.Decode(raw, &input); err != nil {
			return 0, nil, err
		}
		return s.saveScript(ctx, a, id, input)
	}
	if action == "list" || action == "runs" {
		project := query.Get("projectId")
		scope, err := messageScope(query.Get("scope"), project)
		if err != nil {
			return 0, nil, err
		}
		if _, err := a.Access(scope, a.UserID, project); err != nil {
			return 0, nil, err
		}
		if action == "runs" {
			runs, err := s.listScriptRuns(ctx, db, query, "project_id=$2 AND ($3<>'personal' OR owner_id=$4) AND scope=$3", project, scope, a.UserID)
			return 200, map[string]any{"runs": runs}, err
		}
		// The list projection carries metadata, with source and environment only on show.
		fields := strings.Replace(strings.Replace(scriptFields, ",code,", ",'',", 1), ",env_vars,", ",'[]'::jsonb,", 1)
		rows, err := db.Query(ctx, "SELECT "+fields+" FROM aib_scripts WHERE scope=$1 AND project_id=$2 AND ($1<>'personal' OR owner_id=$3) ORDER BY updated_at DESC,id", scope, project, a.UserID)
		if err != nil {
			return 0, nil, err
		}
		items, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (ScriptDetail, error) { return scanScript(r) })
		return 200, map[string]any{"scripts": items}, err
	}
	if runID != "" {
		run, err := LoadRun(ctx, db, runID, false)
		if err != nil {
			return 0, nil, err
		}
		role, err := a.Access(run.Scope, run.OwnerID, run.ProjectID)
		if err != nil {
			return 0, nil, err
		}
		switch action {
		case "status":
			return 200, map[string]any{"run": run}, nil
		case "cancel":
			if !a.Write || !editable(role) || !manageable(role) && a.UserID != run.TriggeredByUser {
				return 0, nil, scriptForbidden()
			}
			var input struct{}
			if err := s.control.Decode(raw, &input); err != nil {
				return 0, nil, err
			}
			var canceled ScriptCanceledRuns
			err = s.CancelScripts(ctx, db, &canceled, "id=$2", "canceled", run.ID)
			if err == nil {
				canceled.Emit(s.control.Activity)
				run, err = LoadRun(ctx, db, run.ID, false)
				s.Signal()
			}
			return 200, map[string]any{"run": run}, err
		case "logs":
			return s.scriptLogs(ctx, query, run)
		}
	}
	d, err := Load(ctx, db, id, false)
	if err != nil {
		return 0, nil, err
	}
	role, err := a.Access(d.Scope, d.OwnerID, d.ProjectID)
	if err != nil {
		return 0, nil, err
	}
	switch action {
	case "show":
		return 200, map[string]any{"script": publicScript(d), "permissions": map[string]bool{
			"canEdit": a.Edit(d), "canRun": editable(role) && a.Write,
		}}, nil
	case "script-runs":
		runs, err := s.listScriptRuns(ctx, db, query, "script_id=$2", id)
		return 200, map[string]any{"runs": runs}, err
	case "delete":
		if !a.Edit(d) || !a.Delete {
			return 0, nil, scriptForbidden()
		}
		var input struct{}
		if err := s.control.Decode(raw, &input); err != nil {
			return 0, nil, err
		}
		var canceled ScriptCanceledRuns
		err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
			if err := s.CancelScripts(ctx, tx, &canceled, "script_id=$2", "canceled", id); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, "DELETE FROM aib_scripts WHERE id=$1", id)
			return err
		})
		if err == nil {
			canceled.Emit(s.control.Activity)
			a.Activity(contract.ResourceActivity{Kind: "script", Action: "deleted", ID: d.ID, Title: d.Name, Scope: d.Scope, ProjectID: d.ProjectID, Meta: map[string]any{"runtime": d.Runtime}})
			s.Signal()
		}
		return 200, map[string]bool{"ok": true}, err
	case "run":
		if !a.Write || !editable(role) {
			return 0, nil, scriptForbidden()
		}
		var input RunInput
		if err := s.control.Decode(raw, &input); err != nil {
			return 0, nil, err
		}
		if input.Branch != "" && d.ExecMode != "repo" || !validScriptBranch(input.Branch) || len(input.Input) > 256<<10 {
			return 0, nil, invalid("Use a valid repo branch and input JSON of at most 256 KiB.")
		}
		if (input.Branch != "" || input.MachineID != "") && !a.Edit(d) {
			return 0, nil, scriptForbidden()
		}
		if input.MachineID != "" && !a.MachineAllowed(d, input.MachineID) {
			return 0, nil, invalid("Select a machine in the script's scope.")
		}
		runKind := "manual"
		if a.Automated || req.CLI {
			runKind = "cli"
		}
		origin := Origin{User: a.UserID, Kind: runKind, Scopes: a.Scopes}
		origin.Hop, origin.TriggerEvent, origin.RootEvent, origin.SessionID = a.Origin.Hop, a.Origin.TriggerEvent, a.Origin.RootEvent, a.Origin.SessionID
		if origin.Hop >= maxAutomationHops {
			return 0, nil, conflict("Script automation hop limit reached.")
		}
		if key != "" && !req.ValidKey {
			return 0, nil, invalid("Idempotency-Key must be a stable UUID.")
		}
		var run ScriptRun
		var canceled ScriptCanceledRuns
		err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
			// Serialize the receipt and run against the script row, including with
			// retries handled by a different request.
			current, err := Load(ctx, tx, d.ID, true)
			if err != nil {
				return err
			}
			if current.Version != d.Version {
				return problem(409, "SCRIPT_CHANGED", "Reload the script before running it.")
			}
			now := s.now().UTC()
			scopeJSON, err := json.Marshal(contract.IntersectModuleScopes(d.allowedScopes, origin.Scopes))
			if err != nil {
				return err
			}
			sum := sha256.Sum256(append(append(scopeJSON, 0), raw...))
			hash := hex.EncodeToString(sum[:])
			if key != "" {
				prior, err := ledger.Lookup(ctx, tx, d.ID, a.UserID, key, hash, now)
				if err != nil {
					return err
				}
				if prior != nil {
					run, err = LoadRun(ctx, tx, *prior, false)
					return err
				}
			}
			run, err = s.EnqueueScript(ctx, tx, d, input, origin, &canceled)
			if err != nil || key == "" {
				return err
			}
			return ledger.Record(ctx, tx, d.ID, a.UserID, key, hash, run.ID, now)
		})
		if err == nil {
			canceled.Emit(s.control.Activity)
			if run.enqueued && origin.SessionID != "" {
				s.control.Activity(run, d.Name, d.Runtime, true)
			}
			s.Signal()
		}
		return 201, map[string]any{"run": run}, err
	}
	return 0, nil, missing()
}

func (s *Store) listScriptRuns(ctx context.Context, db pgutil.DB, query url.Values, where string, args ...any) ([]ScriptRun, error) {
	limit := 50
	if raw := query.Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 200 {
			return nil, invalid("Use a run limit between 1 and 200.")
		}
		limit = n
	}
	// History listings omit the input and execution snapshot.
	rows, err := db.Query(ctx, "SELECT "+runMetadataFields+" FROM aib_script_runs WHERE "+where+" ORDER BY created_at DESC,enqueue_seq DESC LIMIT $1", append([]any{limit}, args...)...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (ScriptRun, error) { return scanRun(r) })
}

func (s *Store) scriptLogs(ctx context.Context, query url.Values, run ScriptRun) (int, any, error) {
	after := 0
	if raw := query.Get("afterSeq"); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 32)
		if err != nil || n < 0 {
			return 0, nil, invalid("afterSeq must be nonnegative.")
		}
		after = int(n)
	}
	rows, err := s.pg.Query(ctx, "SELECT seq,stream,chunk,created_at FROM aib_script_run_logs WHERE run_id=$1 AND seq>$2 ORDER BY seq LIMIT 256", run.ID, after)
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

const scriptRunBulkPredicate = `(queue_priority<0 OR triggered_by_kind IN ('batch','bulk'))`

type Origin struct {
	caseRunID                                      string
	Bulk                                           bool
	User, Kind, TriggerEvent, RootEvent, SessionID string
	Hop                                            int
	Scopes                                         []string
}

func (s *Store) EnqueueScript(ctx context.Context, tx pgx.Tx, d ScriptDetail, in RunInput, origin Origin, canceled *ScriptCanceledRuns) (ScriptRun, error) {
	scopes := contract.IntersectModuleScopes(d.allowedScopes, origin.Scopes)
	id := origin.caseRunID
	var err error
	if id == "" {
		id, err = newID("srun_")
	}
	if err != nil {
		return ScriptRun{}, err
	}
	bulk := origin.Bulk || origin.Kind == "batch" || origin.Kind == "bulk"
	if d.ConcurrencyPolicy == "cancel_previous" {
		where := "script_id=$2"
		if bulk {
			where += " AND " + scriptRunBulkPredicate
		}
		if err := s.CancelScripts(ctx, tx, canceled, where, "canceled", d.ID); err != nil {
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
	if origin.Kind == "cron" {
		authority = origin.User
	}
	r := ScriptRun{ID: id, ScriptID: d.ID, ScriptVersion: d.Version, Scope: d.Scope, ProjectID: d.ProjectID, TriggeredByKind: origin.Kind, TriggeredByUser: origin.User,
		HopCount: origin.Hop, TriggerEventID: origin.TriggerEvent, RootEventID: origin.RootEvent, AllowedScopes: scopes, Status: "queued", InputPayload: in.Input, CreatedAt: now, OwnerID: d.OwnerID, AuthorizedBy: authority, branch: branch, RequestedMachine: machine,
		TriggeredBySessionID: origin.SessionID, enqueued: true}
	if len(d.Milestones) > 0 {
		r.Progress = initialScriptProgress(d.Milestones, now)
	}
	priority := 0
	if bulk {
		priority = -1
	}
	_, err = tx.Exec(ctx, `INSERT INTO aib_script_runs (id,script_id,script_version,project_id,triggered_by_kind,triggered_by_user,hop_count,
		status,input_payload,created_at,owner_id,authorized_by,definition,requested_machine,branch,trigger_event_id,root_event_id,allowed_scopes,progress,triggered_by_session_id,queue_priority,scope)
		VALUES($1,$2,$3,$4,$5,$6,$7,'queued',$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21)`,
		id, d.ID, d.Version, d.ProjectID, origin.Kind, origin.User, origin.Hop, in.Input, now, d.OwnerID, authority, d, machine, branch, origin.TriggerEvent, origin.RootEvent, scopes, r.Progress, r.TriggeredBySessionID, priority, r.Scope)
	return r, err
}

type scriptCanceledRun struct {
	run           ScriptRun
	name, runtime string
}

type ScriptCanceledRuns []scriptCanceledRun

func (runs ScriptCanceledRuns) Emit(activity Activity) {
	for _, row := range runs {
		activity(row.run, row.name, row.runtime, false)
	}
}

func (s *Store) CancelScripts(ctx context.Context, db pgutil.DB, canceled *ScriptCanceledRuns, where, reason string, args ...any) error {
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

func (s *Store) RecentStdout(ctx context.Context, id string, maxChunks, maxChars int) (string, error) {
	var evidence string
	err := s.pg.QueryRow(ctx, `SELECT coalesce(string_agg(chunk,'' ORDER BY seq),'') FROM (
SELECT seq,left(chunk,$3) AS chunk FROM aib_script_run_logs WHERE run_id=$1 AND stream='stdout' ORDER BY seq DESC LIMIT $2) recent`, id, maxChunks, maxChars).Scan(&evidence)
	return evidence, err
}
