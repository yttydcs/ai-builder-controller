package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/ai-builder/controller/internal/api/controlhttp"
	"github.com/ai-builder/controller/internal/api/kernelhttp"
	"github.com/ai-builder/controller/internal/capabilities/scripts"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control/fleet"
	"github.com/ai-builder/controller/internal/control/sessions"
	"github.com/ai-builder/controller/internal/kernel"

	"github.com/jackc/pgx/v5"
)

type casePorts struct {
	app     *App
	cfg     Config
	scripts *scripts.Store
	store   *kernel.Store
}

func (a *App) caseModule(ctx context.Context, s sessions.Session, module string, write bool) error {
	if s.CaseExecution == nil {
		return nil
	}
	return pgx.BeginFunc(ctx, a.state, func(tx pgx.Tx) error {
		c, e := kernel.Load(ctx, tx, s.CaseID, false)
		if e != nil {
			return e
		}
		if c.Execution == nil || c.Execution.ExternalID != s.ID || c.Execution.Attempt != s.CaseExecution.Attempt || c.Execution.LeaseEpoch != s.CaseExecution.LeaseEpoch {
			return messagingDenied()
		}
		return a.caseStore.RuntimeAccessTx(ctx, tx, kernel.Actor{Runtime: true, Scope: c.Scope, UserID: s.OwnerID, SessionID: s.ID, Execution: c.Execution}, module, write, nil)
	})
}
func projectID(s kernel.ScopeRef) string {
	if s.Scope == "project" {
		return s.ID
	}
	return ""
}
func (p *casePorts) actor(r *http.Request, h *controlhttp.Handler) (kernel.Actor, error) {
	var a kernel.Actor
	if !kernelhttp.RuntimeRoute(r.Pattern) {
		u, e := h.Actor(r, "")
		if e != nil {
			return a, e
		}
		if u.PAT {
			return a, messagingDenied()
		}
		return kernel.Actor{UserID: u.Principal.UserID, Via: "web"}, nil
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(r.Header.Values("Authorization")) != 1 {
		return a, messagingDenied()
	}
	ctx := r.Context()
	err := pgx.BeginFunc(ctx, p.app.state, func(tx pgx.Tx) error {
		repo := p.app.control.Sessions
		s, e := repo.RuntimeTx(ctx, tx, token, false)
		if e != nil {
			return e
		}
		switch {
		case strings.Contains(r.Pattern, "/my/"):
			s, e = repo.RuntimeScopeTx(ctx, tx, token, "project_delegate", false)
			if e == nil {
				e = residentGrant(ctx, tx, s.ID, s.OwnerID, "project_delegate", false)
			}
			a.ProjectDelegate = true
			a.Resident = true
		case strings.Contains(r.Pattern, "/automation/"):
			s, e = repo.RuntimeScopeTx(ctx, tx, token, "automation_config", false)
			if e == nil && s.ResidentID != "" {
				e = residentGrant(ctx, tx, s.ID, s.OwnerID, "automation_config", false)
			}
			a.AutomationConfig = true
		case strings.HasSuffix(r.Pattern, "/cases/protocols"):
		case s.CaseExecution == nil && s.AutomationScopes != nil && !slices.Contains(*s.AutomationScopes, "sessions"):
			// Interactive configuration sessions retain ordinary Case reads and handoff.
			if s.ResidentID != "" || !slices.Equal(*s.AutomationScopes, []string{"automation_config"}) {
				return messagingDenied()
			}
		}
		if e != nil {
			return e
		}
		a.UserID = s.OwnerID
		a.SessionID = s.ID
		a.Runtime = true
		a.Via = "runtime"
		a.Scope = kernel.ScopeRef{Scope: "personal", ID: s.OwnerID}
		if s.ProjectID != "" {
			a.Scope = kernel.ScopeRef{Scope: "project", ID: s.ProjectID}
		} else if s.ResidentScope == "system" && !strings.HasSuffix(r.Pattern, "/cases/protocols") {
			a.Scope = kernel.ScopeRef{Scope: "system"}
		}
		if a.AutomationConfig {
			switch s.AutomationTargetScope {
			case "global":
				a.Scope = kernel.ScopeRef{Scope: "system"}
			case "personal":
				a.Scope = kernel.ScopeRef{Scope: "personal", ID: s.OwnerID}
			}
		}
		if x := s.CaseExecution; x != nil {
			c, e := kernel.Load(ctx, tx, x.CaseID, false)
			if e != nil {
				return e
			}
			if c.Execution == nil || c.Execution.ExternalID != s.ID || c.Execution.LeaseEpoch != x.LeaseEpoch || c.Execution.NodeID != x.NodeID || c.Execution.Attempt != x.Attempt || c.RunAs != s.OwnerID || !c.Dispatched || c.LeaseUntil == nil || !p.cfg.Now().Before(*c.LeaseUntil) {
				return contract.NewProblem(409, "CASE_LEASE_STALE", "Case lease expired")
			}
			a.Execution = c.Execution
			a.Scope = c.Scope
		}
		return nil
	})
	return a, err
}
func (p *casePorts) AuthorizeTx(ctx context.Context, tx pgx.Tx, a kernel.Actor, s kernel.ScopeRef, op string) error {
	if s.Scope == "project" && op != "read" && op != "publish" {
		return p.app.control.Identity.AuthorizeProjectWriteTx(ctx, tx, a.UserID, s.ID)
	}
	var ok bool
	switch s.Scope {
	case "personal":
		ok = s.ID == a.UserID
	case "system":
		if err := tx.QueryRow(ctx, "select exists(select 1 from aib_cp_users where id=$1 and is_site_admin)", a.UserID).Scan(&ok); err != nil {
			return err
		}
	case "project":
		if op == "publish" {
			if err := p.app.control.Identity.AuthorizeProjectWriteTx(ctx, tx, a.UserID, s.ID); err != nil {
				return err
			}
		}
		var role string
		err := tx.QueryRow(ctx, "select role from aib_cp_project_members where user_id=$1 and project_id=$2", a.UserID, s.ID).Scan(&role)
		if errors.Is(err, pgx.ErrNoRows) {
			return contract.NewProblem(404, "NOT_FOUND", "Project not found")
		}
		if err != nil {
			return err
		}
		ok = op != "publish" || role == "owner"
	}
	if !ok {
		return messagingDenied()
	}
	return nil
}
func (p *casePorts) AuthorizeEventTx(ctx context.Context, tx pgx.Tx, c kernel.Case, e kernel.AppendEvent) error {
	user := e.Actor.ID
	switch e.Actor.Kind {
	case "session":
		if e.Type == "case.merged_back" {
			var owner, project string
			var archived bool
			var exec json.RawMessage
			err := tx.QueryRow(ctx, `SELECT owner_id,project_id,archived_at IS NOT NULL,meta#>'{session,caseExecution}' FROM aib_cp_sessions WHERE id=$1`, user).Scan(&owner, &project, &archived, &exec)
			if err != nil || archived || len(exec) > 0 && string(exec) != "null" {
				return messagingDenied()
			}
			if c.Scope.Scope == "project" && project != c.Scope.ID || c.Scope.Scope == "personal" && (project != "" || owner != c.Scope.ID) {
				return messagingDenied()
			}
			user = owner
			break
		}
		if c.Execution == nil || c.Execution.ExternalID != user {
			return messagingDenied()
		}
		user = c.RunAs
	case "route":
		if e.Type == "case.blocked" && e.Actor.ID == c.Origin.RouteTargetID {
			return nil
		}
		user = c.RunAs
	case "git", "node":
		user = c.RunAs
	case "user", "handoff":
	default:
		return messagingDenied()
	}
	return p.AuthorizeTx(ctx, tx, kernel.Actor{UserID: user}, c.Scope, "write")
}
func (p *casePorts) ListProjects(ctx context.Context, a kernel.PersonalPrincipal, q string) ([]kernel.VisibleProject, error) {
	list, err := p.app.control.Identity.ListProjects(ctx, a.UserID, q)
	out := make([]kernel.VisibleProject, 0, len(list))
	for _, v := range list {
		out = append(out, kernel.VisibleProject{ProjectID: v.ProjectID, Name: v.Name, Writable: v.Writable})
	}
	return out, err
}
func residentGrant(ctx context.Context, tx pgx.Tx, session, user, grant string, lock bool) error {
	q := `select 1 from aib_cp_resident_agents where active_session_id=$1 and owner_id=$2 and record->>'enabled'='true' and record->'automationScopes' ? $3
 and ($3<>'project_delegate' or record->>'scope'='personal' and record->>'roleKind'='router' and coalesce(record->>'parentAgentId','')='')`
	if lock {
		q += " for share"
	}
	var one int
	e := tx.QueryRow(ctx, q, session, user, grant).Scan(&one)
	if errors.Is(e, pgx.ErrNoRows) {
		return messagingDenied()
	}
	return e
}
func (p *casePorts) AuthorizeProjectWriteTx(ctx context.Context, tx pgx.Tx, a kernel.PersonalPrincipal, id string) error {
	if a.Runtime {
		if e := residentGrant(ctx, tx, a.SessionID, a.UserID, "project_delegate", true); e != nil {
			return e
		}
	}
	return p.app.control.Identity.AuthorizeProjectWriteTx(ctx, tx, a.UserID, id)
}
func (p *casePorts) ProjectCaseInputTx(ctx context.Context, tx pgx.Tx, a kernel.PersonalPrincipal, in kernel.DelegateInput) (kernel.CreateCase, error) {
	return kernel.CreateCase{Scope: kernel.ScopeRef{Scope: "project", ID: in.ProjectID}, ProtocolID: in.ProtocolID, WorkspaceID: in.WorkspaceID}, nil
}
func pinnedAsset() error {
	return contract.NewProblem(422, "PINNED_ASSET_UNAVAILABLE", "The pinned asset is unavailable in this scope.")
}
func (p *casePorts) WorkspaceTx(ctx context.Context, tx pgx.Tx, a kernel.Actor, s kernel.ScopeRef, id string) (string, error) {
	var repo string
	e := tx.QueryRow(ctx, `select id from aib_cp_workspaces where id=$1 and project_id=$2 and ($2<>'' or owner_id=$3) and not deleted and not needs_rebuild and status='ready'`, id, projectID(s), a.UserID).Scan(&repo)
	if errors.Is(e, pgx.ErrNoRows) {
		e = contract.NewProblem(422, "PINNED_ASSET_UNAVAILABLE", "Workspace "+id+" is missing, unauthorized or not ready.")
	}
	return repo, e
}
func (p *casePorts) SourceTx(ctx context.Context, tx pgx.Tx, a kernel.Actor, s kernel.ScopeRef, id, w string) (kernel.HandoffSource, error) {
	var b kernel.HandoffSource
	e := tx.QueryRow(ctx, `select coalesce(workspace_id,''),coalesce(meta#>>'{session,caseBaseCommit}',''),coalesce(meta#>>'{session,worktreeBranch}',''),coalesce(meta#>>'{session,autoApprove}','false')='true'
 from aib_cp_sessions where id=$1 and owner_id=$2 and project_id=$3 and archived_at is null for update`, id, a.UserID, projectID(s)).Scan(&b.WorkspaceID, &b.BaseCommit, &b.Branch, &b.AutoApprove)
	if errors.Is(e, pgx.ErrNoRows) {
		return b, contract.NewProblem(422, "PINNED_ASSET_UNAVAILABLE", "Choose an unarchived session you own in this scope.")
	}
	if e != nil {
		return b, e
	}
	if b.WorkspaceID == "" {
		b.WorkspaceID = w
	} else if w != "" && w != b.WorkspaceID {
		return b, contract.NewProblem(422, "WORKSPACE_MISMATCH", "The workspace must match the source session.")
	}
	if b.WorkspaceID != "" {
		b.Repo, e = p.WorkspaceTx(ctx, tx, a, s, b.WorkspaceID)
	}
	return b, e
}
func (p *casePorts) PendingProposalTx(ctx context.Context, tx pgx.Tx, a kernel.Actor, session, id string) error {
	var one int
	err := tx.QueryRow(ctx, `select 1 from aib_cp_sessions where id=$1 and owner_id=$2 and archived_at is null for update`, session, a.UserID).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) {
		return messagingDenied()
	}
	if err != nil {
		return err
	}
	var pending, resolved bool
	err = tx.QueryRow(ctx, `select exists(select from aib_cp_session_events where session_id=$1 and event_id=$2 and event_json#>>'{data,kind}'='case_handoff_proposal'),
 exists(select from aib_cp_session_events where session_id=$1 and event_id='resolved_'||$2)`, session, id).Scan(&pending, &resolved)
	if err != nil {
		return err
	}
	if !pending {
		return contract.NewProblem(404, "NOT_FOUND", "Proposal not found in this session.")
	}
	if resolved {
		return contract.NewProblem(409, "PROPOSAL_RESOLVED", "Proposal already resolved.")
	}
	return nil
}
func (p *casePorts) NoticeTx(ctx context.Context, tx pgx.Tx, session, event, text string, data map[string]any) error {
	changes, err := p.app.control.Sessions.RecordNoticeTx(ctx, tx, session, event, text, data, p.cfg.Now())
	if err == nil {
		p.publish(ctx, changes)
	}
	return err
}
func (p *casePorts) RegularBlob(ctx context.Context, tx pgx.Tx, a kernel.Actor, s kernel.ScopeRef, in kernel.RepoImport) ([]byte, error) {
	return nil, contract.NewProblem(422, "PINNED_ASSET_UNAVAILABLE", "Node does not provide read-only Git blob access. Supply inline JSON.")
}
func (p *casePorts) ResourceTx(ctx context.Context, tx pgx.Tx, a kernel.Actor, s kernel.ScopeRef, key string) (string, error) {
	return s.Scope + ":" + s.ID + ":" + key, nil
}
func (p *casePorts) ScriptTx(ctx context.Context, tx pgx.Tx, a kernel.Actor, s kernel.ScopeRef, r kernel.Ref, labels []string) (kernel.ScriptInfo, error) {
	var info kernel.ScriptInfo
	var policy string
	e := tx.QueryRow(ctx, `select x.case_purpose,x.machine_id,x.exec_mode,x.runtime,x.concurrency_policy from aib_script_versions x join aib_scripts d on d.id=x.script_id
 where d.id=$1 and x.version=$2 and d.scope=$3 and d.project_id=$4 and ($3<>'personal' or d.owner_id=$5)`, r.ID, r.Version, s.Scope, projectID(s), a.UserID).Scan(&info.Purpose, &info.MachineID, &info.ExecMode, &info.Runtime, &policy)
	if errors.Is(e, pgx.ErrNoRows) {
		return info, contract.NewProblem(422, "PINNED_ASSET_UNAVAILABLE", "Script "+r.ID+" version missing or outside this scope.")
	}
	if e != nil {
		return info, e
	}
	if info.Purpose == "" {
		return info, contract.NewProblem(422, "PINNED_ASSET_UNAVAILABLE", "Set casePurpose on script "+r.ID+" to enable Case execution.")
	}
	if policy == "cancel_previous" {
		return info, contract.NewProblem(422, "PINNED_ASSET_UNAVAILABLE", "Case scripts require queue or parallel concurrency.")
	}
	if info.MachineID != "" {
		machines, err := fleet.PlacementInventoryTx(ctx, tx, fleet.PlacementQuery{Scope: s.Scope, RunAs: a.UserID, ProjectID: projectID(s), MachineID: info.MachineID}, p.cfg.Now())
		if err != nil {
			return info, err
		}
		if len(machines) == 0 || !machines[0].ScriptExecution || machines[0].CaseExecutionVersion < 1 || !machines[0].MatchesLabels(labels) {
			return info, contract.NewProblem(422, "PINNED_ASSET_UNAVAILABLE", "Script machine "+info.MachineID+" is outside scope, lacks Case execution or does not match machineLabels.")
		}
	}
	return info, nil
}
func (p *casePorts) CheckProfileTx(ctx context.Context, tx pgx.Tx, a kernel.Actor, s kernel.ScopeRef, v kernel.Settings) error {
	if len(v.Skills)+len(v.MCP) > 0 {
		return contract.NewProblem(422, "PINNED_ASSET_UNAVAILABLE", "Agent Case does not support skills or MCP. Remove these references.")
	}
	for _, pref := range v.Preferences {
		if pref.AccountPoolID == "" {
			continue
		}
		var ok bool
		if err := tx.QueryRow(ctx, "select exists(select 1 from aib_res_account_pools where id=$1 and (record->>'ownerId'=$2 or exists(select from aib_cp_projects p where p.id=$3 and p.record#>>ARRAY['accountPoolIds',aib_res_account_pools.record->>'provider']=$1)))", pref.AccountPoolID, a.UserID, projectID(s)).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return contract.NewProblem(422, "PINNED_ASSET_UNAVAILABLE", "Account pool "+pref.AccountPoolID+" is missing or not authorized for this user or project.")
		}
	}
	return nil
}
