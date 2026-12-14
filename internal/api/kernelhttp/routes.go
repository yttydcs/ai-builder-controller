package kernelhttp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/contract"
	k "github.com/ai-builder/controller/internal/kernel"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

type Authorize func(*http.Request) (k.Actor, error)
type Handler struct {
	Store     *k.Store
	Mutation  api.Mutation
	Authorize Authorize
}

func RuntimeRoute(pattern string) bool { return strings.Contains(pattern, " /api/v1/runtime/") }

var routes = map[string]string{
	"GET /runtime/cases/protocols": "protocols",
	"GET /cases":                   "cases", "GET /cases/{id}": "detail", "GET /cases/{id}/events": "events",
	"POST /sessions/{id}/case-proposals/{proposalId}/dismiss": "dismiss",
	"POST /cases": "create", "POST /cases/handoff": "handoff", "POST /cases/{id}/children": "child",
	"POST /cases/{id}/decide": "decide", "POST /cases/{id}/retry": "retry", "POST /cases/{id}/cancel": "cancel", "POST /cases/{id}/takeover": "takeover", "POST /cases/{id}/merge-back": "merge_back",
	"POST /runtime/cases/{id}/report": "report",
	"GET /automation/discover":        "discover", "POST /automation/validate": "validate", "POST /automation/dry-run": "dry", "POST /automation/apply": "apply", "POST /automation/rollback": "rollback",
	"GET /automation/drafts": "drafts", "GET /automation/drafts/{id}": "draft", "POST /automation/drafts/{id}/decision": "decision", "GET /automation/releases": "releases",
	"GET /my/projects": "projects", "POST /my/case-delegations": "delegate", "GET /my/case-inbox": "inbox", "POST /my/case-inbox/{id}/read": "read",
}

func Register(reg api.Registrar, h Handler) {
	for path, op := range routes {
		method, url, _ := strings.Cut(path, " ")
		policy := api.BodyPolicy{}
		if method == "POST" {
			policy = api.AutomationJSON
		}
		serve := func(w http.ResponseWriter, r *http.Request, raw []byte) {
			if op == "merge_back" {
				_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(70 * time.Second))
			}
			status, v, e := h.dispatch(r, op, raw)
			if e != nil {
				var p *contract.Problem
				if !errors.As(e, &p) {
					e = contract.NewProblem(503, "KERNEL_STORE_UNAVAILABLE", "Kernel datastore unavailable")
				}
				api.WriteError(w, e)
				return
			}
			api.WriteJSON(w, status, v)
		}
		reg.Handle(method+" /api/v1"+url, policy, serve)
		switch op {
		case "cases", "detail", "events", "handoff", "child", "merge_back", "discover", "validate", "dry", "apply", "projects", "delegate":
			reg.Handle(method+" /api/v1/runtime"+url, policy, serve)
		}
	}
}

type dismiss struct{}
type create struct {
	Scope       k.ScopeRef            `json:"scope,omitempty"`
	ProtocolID  string                `json:"protocolId"`
	Title       string                `json:"title"`
	Objective   string                `json:"objective"`
	WorkspaceID string                `json:"workspaceId,omitempty"`
	SessionID   string                `json:"sessionId,omitempty"`
	Overrides   map[string]k.Override `json:"overrides,omitempty"`
}
type child struct {
	ChildKey   string                `json:"childKey"`
	ProtocolID string                `json:"protocolId"`
	Title      string                `json:"title"`
	Objective  string                `json:"objective"`
	DependsOn  []string              `json:"dependsOn"`
	Overrides  map[string]k.Override `json:"overrides,omitempty"`
}
type read struct {
	Seq int64 `json:"seq"`
}

func invalid(msg string) error { return contract.NewProblem(400, "INVALID_ARGUMENT", msg) }

func denied() error {
	return contract.NewProblem(403, "FORBIDDEN", "Action not available to this principal")
}

func scope(a k.Actor, r k.ScopeRef) k.ScopeRef {
	if a.Runtime && r.Scope == "" {
		return a.Scope
	}
	if r.Scope == "personal" && r.ID == "" {
		r.ID = a.UserID
	}
	return r
}

func (h Handler) dispatch(r *http.Request, op string, b []byte) (int, any, error) {
	a, e := h.Authorize(r)
	if e != nil {
		return 0, nil, e
	}
	if a.Runtime != RuntimeRoute(r.Pattern) {
		return 0, nil, denied()
	}
	if a.Runtime {
		if strings.Contains(r.Pattern, "/automation/") && !a.AutomationConfig || strings.Contains(r.Pattern, "/my/") && (!a.Resident || !a.ProjectDelegate || a.Execution != nil || a.Scope.Scope != "personal") || a.Scope.Scope == "system" && op == "cases" {
			return 0, nil, denied()
		}
	}
	ctx := r.Context()
	s := h.Store
	q := r.URL.Query()
	id := r.PathValue("id")
	ref := scope(a, k.ScopeRef{Scope: q.Get("scope"), ID: q.Get("scopeId")})
	if r.Method == "GET" {
		limit := 50
		if op == "protocols" {
			ref = a.Scope
		}
		allLevels := q.Get("allLevels") == "true"
		if allLevels && op == "cases" {
			limit = 200
		}
		var after int64
		if q.Has("limit") {
			limit, e = strconv.Atoi(q.Get("limit"))
			if e != nil || limit < 1 || limit > 200 {
				return 0, nil, invalid("Invalid limit")
			}
		}
		if q.Has("afterSeq") {
			after, e = strconv.ParseInt(q.Get("afterSeq"), 10, 64)
			if e != nil || after < 0 || after > 9007199254740991 {
				return 0, nil, invalid("Invalid afterSeq")
			}
		}
		if op == "projects" {
			v, e := s.Delegation.ListProjects(ctx, k.PersonalPrincipal{Actor: a}, q.Get("query"))
			return 200, map[string]any{"items": v}, e
		}
		if op == "discover" {
			v, e := s.Discover(ctx, a, k.DiscoverInput{Scope: ref, Kind: q.Get("kind"), Cursor: q.Get("cursor"), Limit: limit})
			return 200, v, e
		}
		v, e := s.Query(ctx, a, k.Query{AllLevels: allLevels, Scope: ref, Kind: op, ID: id, Cursor: q.Get("cursor"), Status: q.Get("status"), ParentCaseID: q.Get("parentCaseId"), Limit: limit, AfterSeq: after})
		return 200, v, e
	}
	var input any
	switch op {
	case "validate", "apply":
		input = &k.DraftInput{}
	case "dry":
		input = &k.DryRunInput{}
	case "decision":
		input = &k.DraftDecision{}
	case "rollback":
		input = &k.RollbackInput{}
	case "child":
		input = &child{}
	case "dismiss":
		input = &dismiss{}
	case "handoff":
		input = &k.HandoffRequest{}
	case "create":
		input = &create{}
	case "report":
		input = &k.Claim{}
	case "decide":
		input = &k.DecisionInput{}
	case "cancel", "retry":
		input = &k.Reason{}
	case "takeover":
		input = &struct{}{}
	case "merge_back":
		input = &k.MergeBackInput{}
		if len(bytes.TrimSpace(b)) == 0 {
			b = []byte("{}")
		}
	case "delegate":
		input = &k.DelegateInput{}
	case "read":
		input = &read{}
	}
	if e = k.Decode(b, input); e != nil {
		var p *contract.Problem
		if op == "validate" && errors.As(e, &p) && p.Status == 422 {
			return 200, k.Validation{Issues: []k.Issue{{Path: "changes", Code: string(p.Code), Message: p.Message}}}, nil
		}
		return 0, nil, e
	}
	permission := "write"
	switch x := input.(type) {
	case *k.DraftInput:
		ref = scope(a, x.Scope)
		x.Scope = ref
		if op == "validate" {
			v, e := s.ValidateDraft(ctx, a, *x)
			return 200, v, e
		}
		permission = "config"
	case *k.DryRunInput:
		ref = scope(a, x.Scope)
		v, e := s.DryRun(ctx, a, ref, *x)
		return 200, v, e
	case *k.RollbackInput:
		ref = scope(a, x.Scope)
		x.Scope = ref
		permission = "publish"
	case *k.DraftDecision:
		if x.DraftID != "" {
			return 0, nil, invalid("Use the draft URL")
		}
		x.DraftID = id
		permission = "publish"
	case *k.HandoffRequest:
		ref = scope(a, x.Scope)
		x.Scope = ref
		if a.Runtime {
			if a.Execution != nil {
				return 0, nil, denied()
			}
			if x.SessionID != "" || x.ProposalID != "" {
				return 0, nil, invalid("Runtime handoff uses its own session and cannot approve proposals")
			}
			x.SessionID = a.SessionID
		}
	case *create:
		ref = scope(a, x.Scope)
		if a.Runtime && a.Execution != nil {
			return 0, nil, denied()
		}
		if x.SessionID != "" {
			return 0, nil, invalid("Invalid source session")
		}
	case *k.Claim:
		if a.Execution == nil || id != "current" && id != a.Execution.CaseID {
			return 0, nil, denied()
		}
		id = a.Execution.CaseID
	case *k.DecisionInput:
		permission = "decision"
	case *k.MergeBackInput:
		if a.Runtime && a.Execution != nil {
			return 0, nil, denied()
		}
		if x.Strategy != "" && x.Strategy != "ff" && x.Strategy != "merge" {
			return 0, nil, invalid("Use ff or merge as the merge strategy.")
		}
		if s.MergeBack == nil {
			return 0, nil, contract.NewProblem(503, "KERNEL_STORE_UNAVAILABLE", "Case merge-back is unavailable")
		}
	case *read:
		permission = "read"
	}
	key := r.Header.Get("Idempotency-Key")
	principal := k.PersonalPrincipal{Actor: a, OriginKey: key}
	auth := func(ctx context.Context, tx pgx.Tx) error {
		if op == "dismiss" {
			var owner bool
			if err := tx.QueryRow(ctx, "select exists(select from aib_cp_sessions where id=$1 and owner_id=$2 and archived_at is null)", id, a.UserID).Scan(&owner); err != nil {
				return err
			}
			if !owner {
				return denied()
			}
			return nil
		}
		if op == "read" {
			var own bool
			if err := tx.QueryRow(ctx, "select exists(select from aib_case_inbox where case_id=$1 and user_id=$2)", id, a.UserID).Scan(&own); err != nil {
				return err
			}
			if !own {
				return contract.NewProblem(404, "NOT_FOUND", "Inbox entry not found")
			}
		}
		if op == "delegate" {
			return s.Delegation.AuthorizeProjectWriteTx(ctx, tx, principal, input.(*k.DelegateInput).ProjectID)
		}
		if op == "decision" {
			v, e := k.DraftScopeTx(ctx, tx, id)
			if e != nil {
				return e
			}
			ref = v
		} else if id != "" {
			c, e := k.Load(ctx, tx, id, false)
			if e != nil {
				return e
			}
			ref = c.Scope
		}
		return s.AuthorizeTx(ctx, tx, a, ref, permission)
	}
	response, e := h.Mutation.Execute(ctx, r, a.UserID+"|"+a.SessionID, b, time.Now().UTC(), auth, func(ctx context.Context) (int, any, error) {
		tx := pgutil.CurrentTransaction(ctx, s.Pool)
		if tx == nil {
			return 0, nil, errors.New("Kernel and Mutation must share a pool")
		}
		switch x := input.(type) {
		case *k.DraftInput:
			v, e := s.ApplyTx(ctx, tx, a, *x)
			return 202, v, e
		case *k.DraftDecision:
			v, e := s.DecideDraftTx(ctx, tx, a, *x)
			return 200, v, e
		case *k.RollbackInput:
			v, e := s.RollbackTx(ctx, tx, a, *x)
			return 200, v, e
		case *k.DelegateInput:
			v, e := s.DelegateTx(ctx, tx, principal, *x)
			return 201, v, e
		case *read:
			e := s.ReadInboxTx(ctx, tx, a, id, x.Seq)
			return 200, map[string]any{"caseId": id}, e
		case *create:
			cmd := k.CreateCase{Actor: a, Scope: ref, Title: x.Title, Objective: x.Objective, ProtocolID: x.ProtocolID, WorkspaceID: x.WorkspaceID, Overrides: x.Overrides}
			c, e := s.CreateTx(ctx, tx, cmd)
			return 201, c.CaseCard, e
		case *k.HandoffRequest:
			return s.HandoffTx(ctx, tx, a, *x)
		case *dismiss:
			proposal := r.PathValue("proposalId")
			err := s.DismissProposalTx(ctx, tx, a, id, proposal)
			return 200, map[string]any{"ok": true, "proposalId": proposal, "status": "dismissed"}, err
		case *child:
			c, e := s.CreateTx(ctx, tx, k.CreateCase{Actor: a, Scope: ref, Title: x.Title, Objective: x.Objective, ProtocolID: x.ProtocolID, ParentCaseID: id, ChildKey: x.ChildKey, DependsOn: x.DependsOn, Overrides: x.Overrides})
			return 201, c.CaseCard, e
		case *k.MergeBackInput:
			v, e := s.MergeBack.StartMergeBackTx(ctx, tx, a, id, *x)
			return 200, v, e
		}
		var out k.AppendResult
		if op == "decide" {
			out, e = s.RecordDecisionTx(ctx, tx, a, id, *input.(*k.DecisionInput), key)
		} else {
			cmd := k.AppendEvent{CaseID: id, IdempotencyKey: "user:" + a.UserID + ":" + key, Actor: k.ActorRef{Kind: "user", ID: a.UserID}, Payload: input}
			switch op {
			case "report":
				cmd.Type = "case.claim_recorded"
				cmd.Execution = a.Execution
				cmd.Actor = k.ActorRef{Kind: "session", ID: a.SessionID}
			case "takeover":
				cmd.Type = "case.blocked"
				cmd.Payload = k.Reason{Reason: "human_takeover"}
			case "cancel":
				cmd.Type = "case.canceled"
			case "retry":
				cmd.Type = "case.retry_requested"
			}
			out, e = s.AppendTx(ctx, tx, cmd)
		}
		if e != nil {
			return 0, nil, e
		}
		result := map[string]any{"caseId": id, "seq": out.Event.Seq}
		if op == "report" {
			return 202, result, nil
		}
		result["status"] = out.Case.Status
		if op == "takeover" {
			result["workspaceId"] = out.Case.WorkspaceID
			result["branch"] = out.Case.IntegrationBranch
			result["candidate"] = out.Case.Candidate
		}
		return 200, result, nil
	})
	if e == nil && op == "merge_back" {
		var dispatch k.MergeBackDispatch
		if err := json.Unmarshal(response.Body, &dispatch); err != nil {
			return 0, nil, err
		}
		if dispatch.Result != nil {
			return 200, dispatch.Result, nil
		}
		v, err := s.MergeBack.FinishMergeBack(ctx, a, id, dispatch.CommandID)
		return 200, v, err
	}
	return response.Status, response.Body, e
}
