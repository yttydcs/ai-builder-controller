package agentplatform

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	caseListRoute           = "GET /api/v1/cases"
	caseDetailRoute         = "GET /api/v1/cases/{id}"
	caseDryRunRoute         = "POST /api/v1/cases/dry-run"
	caseHandoffRoute        = "POST /api/v1/cases/handoff"
	caseDecideRoute         = "POST /api/v1/cases/{id}/decide"
	caseTakeoverRoute       = "POST /api/v1/cases/{id}/takeover"
	runtimeCaseListRoute    = "GET /api/v1/runtime/cases"
	runtimeCaseDetailRoute  = "GET /api/v1/runtime/cases/{id}"
	runtimeCaseHandoffRoute = "POST /api/v1/runtime/cases/handoff"
	runtimeCaseReportRoute  = "POST /api/v1/runtime/cases/{id}/report"
)

func runtimeCaseRoute(pattern string) bool {
	switch pattern {
	case runtimeCaseListRoute, runtimeCaseDetailRoute, runtimeCaseHandoffRoute, runtimeCaseReportRoute:
		return true
	}
	return false
}

func (s *Server) caseRoutes() {
	for _, pattern := range []string{caseListRoute, caseDetailRoute, caseDryRunRoute, caseHandoffRoute, caseDecideRoute, caseTakeoverRoute,
		runtimeCaseListRoute, runtimeCaseDetailRoute, runtimeCaseHandoffRoute, runtimeCaseReportRoute} {
		s.mux.HandleFunc(pattern, s.caseHTTP)
	}
}

type caseIdentity struct {
	user     string
	admin    bool
	projects map[string]string
	source   *sessionRecord
}

func (a caseIdentity) access(scope, project, owner string, write bool) error {
	if a.source != nil && (sessionMessageScope(a.source) != scope || a.source.Session.ProjectID != project) {
		return missing()
	}
	switch scope {
	case "system":
		if !a.admin {
			return siteAdminRequired()
		}
	case "personal":
		if a.user != owner {
			return missing()
		}
	case "project":
		role := a.projects[project]
		if role == "" {
			return missing()
		}
		if write && !editable(role) {
			return problem(403, "PROJECT_READ_ONLY", "Editing cases requires project write access.")
		}
	default:
		return invalid("Invalid case scope.")
	}
	return nil
}

func (s *Server) caseIdentity(r *http.Request) (caseIdentity, error) {
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	st := &s.store.state
	role := "admin"
	if runtimeCaseRoute(r.Pattern) {
		role = "runtime"
	}
	if err := s.authorize(st, r, role); err != nil {
		return caseIdentity{}, err
	}
	a := caseIdentity{user: actor(r).UserID}
	if role == "runtime" {
		if err := s.authorizeRuntimeRequest(st, r); err != nil {
			return a, err
		}
		copy := *runtimeSource(st, r)
		a.source = &copy
	} else if err := s.authorizeUserRequest(st, r, nil, r.Pattern); err != nil {
		return a, err
	}
	a.admin = isSiteAdmin(st, a.user)
	a.projects = tableProjectRoles(st, a.user)
	return a, nil
}

func (s *Server) caseHTTP(w http.ResponseWriter, r *http.Request) {
	if s.messages == nil {
		writeError(w, caseStoreUnconfigured())
		return
	}
	raw, err := s.readScriptBody(w, r)
	if err != nil {
		writeError(w, err)
		return
	}
	var code int
	var data any
	if r.Pattern == runtimeCaseReportRoute {
		code, data, err = s.reportCase(r, raw)
	} else {
		code, data, err = s.authorizedCaseAPI(r, raw)
	}
	if err != nil {
		writeError(w, messageDBError(err))
		return
	}
	writeJSON(w, code, data)
}

func (s *Server) authorizedCaseAPI(r *http.Request, raw []byte) (int, any, error) {
	if r.Method == http.MethodPost && r.Pattern != caseDryRunRoute {
		s.authFence.Lock()
		defer s.authFence.Unlock()
	} else {
		s.authFence.RLock()
		defer s.authFence.RUnlock()
	}
	a, err := s.caseIdentity(r)
	if err != nil {
		return 0, nil, err
	}
	return s.dispatchCaseAPI(r, a, raw)
}

func (s *Server) dispatchCaseAPI(r *http.Request, a caseIdentity, raw []byte) (int, any, error) {
	switch r.Pattern {
	case caseDryRunRoute:
		return s.dryRunCases(r.Context(), a, raw)
	case caseListRoute, runtimeCaseListRoute:
		return s.listCases(r, a)
	case caseHandoffRoute, runtimeCaseHandoffRoute:
		return s.handoffCase(r, a, raw)
	}
	id := r.PathValue("id")
	if !safeID(id) || !strings.HasPrefix(id, "case_") {
		return 0, nil, missing()
	}
	ctx := r.Context()
	c, err := loadCase(ctx, s.messages.pg, id, false)
	if err != nil {
		return 0, nil, err
	}
	if err = a.access(c.Scope, c.ProjectID, c.OwnerID, r.Method == http.MethodPost); err != nil {
		return 0, nil, err
	}
	switch r.Pattern {
	case caseDetailRoute, runtimeCaseDetailRoute:
		return s.caseDetail(ctx, c)
	case caseDecideRoute:
		return s.decideCase(ctx, a, c, raw)
	case caseTakeoverRoute:
		return s.takeoverCase(r, a, c, raw)
	}
	return 0, nil, missing()
}

func (s *Server) listCases(r *http.Request, a caseIdentity) (int, any, error) {
	query := r.URL.Query()
	scope, project := query.Get("scope"), query.Get("projectId")
	if project != "" || scope != "" && scope != "project" {
		var err error
		scope, err = messageScope(scope, project)
		if err != nil {
			return 0, nil, err
		}
		if err = a.access(scope, project, a.user, false); err != nil {
			return 0, nil, err
		}
	}
	allowSystem, allowPersonal := a.admin, true
	if a.source != nil {
		sourceScope := sessionMessageScope(a.source)
		if scope != "" && scope != sourceScope {
			return 0, nil, missing()
		}
		scope, project = sourceScope, a.source.Session.ProjectID
		allowSystem, allowPersonal = scope == "system" && a.admin, scope == "personal"
	}
	projects := sortedKeys(a.projects)
	if projects == nil {
		projects = []string{}
	}
	limit := 100
	if val := query.Get("limit"); val != "" {
		var err error
		limit, err = strconv.Atoi(val)
		if err != nil || limit < 1 || limit > 200 {
			return 0, nil, invalid("limit must be between 1 and 200.")
		}
	}
	status, agent, origin := query.Get("status"), query.Get("agentId"), query.Get("originSessionId")
	switch status {
	case "", "open", "ready", "running", "verifying", "observing", "awaiting_accept", "waiting_human", "paused", "closed":
	default:
		return 0, nil, invalid("Unsupported case status.")
	}
	rows, err := s.messages.pg.Query(r.Context(), `SELECT `+caseFields+` FROM aib_cases c
WHERE (($1 AND scope='system') OR ($2 AND scope='personal' AND owner_id=$3) OR (scope='project' AND project_id=ANY($4)))
AND ($5='' OR scope=$5) AND ($6='' OR project_id=$6) AND ($7='' OR agent_id=$7)
AND ($8='' OR status=$8) AND ($9='' OR (origin_kind IN ('session','frontdesk') AND origin_ref=$9)
OR EXISTS(SELECT 1 FROM aib_case_links l WHERE l.case_id=c.id AND l.kind='session' AND l.ref=$9))
ORDER BY updated_at DESC,id DESC LIMIT $10`, allowSystem, allowPersonal, a.user, projects, scope, project, agent, status, origin, limit)
	if err != nil {
		return 0, nil, err
	}
	items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Case, error) { return scanCase(row) })
	return 200, map[string]any{"cases": emptySlice(items)}, err
}

func emptySlice[T any](items []T) []T {
	if items == nil {
		return []T{}
	}
	return items
}

func (s *Server) caseDetail(ctx context.Context, c Case) (int, any, error) {
	rows, err := s.messages.pg.Query(ctx, `SELECT kind,ref,scope,project_id,owner_id,case_id,created_at
FROM aib_case_links WHERE case_id=$1
UNION ALL
SELECT 'session',origin_ref,scope,project_id,owner_id,id,created_at FROM aib_cases
WHERE id=$1 AND origin_kind IN ('session','frontdesk') AND NOT EXISTS
(SELECT 1 FROM aib_case_links WHERE case_id=$1 AND kind='session' AND ref=aib_cases.origin_ref)
ORDER BY created_at,kind,ref`, c.ID)
	if err != nil {
		return 0, nil, err
	}
	links, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (l CaseLink, err error) {
		err = row.Scan(&l.Kind, &l.Ref, &l.Scope, &l.ProjectID, &l.OwnerID, &l.CaseID, &l.CreatedAt)
		return
	})
	if err != nil {
		return 0, nil, err
	}
	// Budget the complete detail response, retaining the newest full events.
	// Leave room for metadata from older events below the CLI's 8 MiB limit.
	timeline := []PlatformEvent{}
	detail := map[string]any{"case": c, "links": emptySlice(links), "timeline": timeline}
	envelope, err := json.Marshal(detail)
	if err != nil {
		return 0, nil, err
	}
	remaining := (6 << 20) - len(envelope)
	rows, err = s.messages.pg.Query(ctx, "SELECT "+eventFields+" FROM (SELECT "+eventFields+
		" FROM aib_events WHERE subject_kind='case' AND subject_id=$1 ORDER BY created_at,id LIMIT 200) AS timeline ORDER BY created_at DESC,id DESC", c.ID)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		event, err := scanPlatformEvent(rows)
		if err != nil {
			return 0, nil, err
		}
		if remaining >= 0 {
			encoded, err := json.Marshal(event)
			if err != nil {
				return 0, nil, err
			}
			remaining -= len(encoded) + 1
		}
		if remaining < 0 {
			event.Summary, _ = truncateUTF8Bytes(event.Summary, 512)
			event.Payload = json.RawMessage(`{"payloadTruncated":true}`)
		}
		timeline = append(timeline, event)
	}
	if err := rows.Err(); err != nil {
		return 0, nil, err
	}
	slices.Reverse(timeline)
	detail["timeline"] = timeline
	return 200, detail, nil
}

type caseHandoffInput struct {
	SessionID               string   `json:"sessionId"`
	UpToSequence            int64    `json:"upToSequence"`
	AgentID                 string   `json:"agentId"`
	Protocol                string   `json:"protocol"`
	Title                   string   `json:"title"`
	Objective               string   `json:"objective"`
	GateCommand             string   `json:"gateCommand"`
	JudgePaths              []string `json:"judgePaths"`
	ReviewerHarnessID       string   `json:"reviewerHarnessId"`
	AutonomyLevel           string   `json:"autonomyLevel"`
	RequireContractApproval bool     `json:"requireContractApproval"`
}

func (s *Server) handoffCase(r *http.Request, a caseIdentity, raw []byte) (int, any, error) {
	var in caseHandoffInput
	if err := decodeBody(raw, &in); err != nil {
		return 0, nil, err
	}
	if a.source != nil {
		if in.SessionID != "" && in.SessionID != a.source.Session.ID {
			return 0, nil, messageForbidden()
		}
		in.SessionID = a.source.Session.ID
	}
	in.Title = strings.TrimSpace(in.Title)
	if !label(in.Title, 256) || !safeID(in.SessionID) || in.UpToSequence < 0 {
		return 0, nil, invalid("Provide a sessionId, title and a non-negative upToSequence.")
	}
	c, err := s.prepareCaseHandoff(r, a, in)
	if err != nil {
		return 0, nil, err
	}
	if key := r.Header.Get("Idempotency-Key"); key != "" {
		if !validUUID(key) {
			return 0, nil, invalid("Idempotency-Key must be a UUID.")
		}
		c.ID = "case_" + digest([]byte(a.user + "\x00" + in.SessionID + "\x00" + key))[:32]
	}
	c.ActiveKey = "session:" + c.ID
	now := s.now().UTC()
	err = pgx.BeginFunc(r.Context(), s.messages.pg, func(tx pgx.Tx) error {
		if r.Header.Get("Idempotency-Key") != "" {
			old, err := loadCase(r.Context(), tx, c.ID, false)
			if err == nil {
				if old.pin.HandoffHash != c.pin.HandoffHash {
					return problem(409, "IDEMPOTENCY_CONFLICT", "This key was used for a different handoff.")
				}
				c = old
				return nil
			}
			var api *apiError
			if !errors.As(err, &api) || api.status != 404 {
				return err
			}
		}
		if err := s.pinCaseJudge(r.Context(), tx, &c); err != nil {
			return err
		}
		if err := insertCase(r.Context(), tx, c); err != nil {
			return err
		}
		if err := linkCaseSession(r.Context(), tx, c, in.SessionID, now); err != nil {
			return err
		}
		return appendCaseEvent(r.Context(), tx, c, "handoff", c.Summary, a.user, "", map[string]any{"sessionId": in.SessionID, "upToSequence": c.OriginSequence}, now)
	})
	if err != nil {
		return 0, nil, err
	}
	if err = s.caseSessionNotice(r.Context(), c, "case_handoff"); err != nil {
		return 0, nil, err
	}
	s.messages.signalCases()
	return 201, map[string]any{"case": c}, nil
}

func (s *Server) prepareCaseHandoff(r *http.Request, a caseIdentity, in caseHandoffInput) (Case, error) {
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	st := &s.store.state
	rec := st.Sessions[in.SessionID]
	if rec == nil {
		return Case{}, missing()
	}
	scope := sessionMessageScope(rec)
	if systemSession(st, rec.Session) {
		scope = "system"
	}
	if err := a.access(scope, rec.Session.ProjectID, rec.Session.OwnerID, true); err != nil {
		return Case{}, err
	}
	if rec.Session.OwnerID != a.user {
		share, err := s.sessionRequestShare(st, r, rec.Session)
		if err != nil {
			return Case{}, err
		}
		if share == nil || !share.Share.writable() {
			return Case{}, messageForbidden()
		}
	}
	if err := s.ensureCaseSessionEventsLoaded(r.Context(), in.SessionID); err != nil {
		return Case{}, err
	}
	rec = st.Sessions[in.SessionID]
	if rec == nil {
		return Case{}, missing()
	}
	upTo := in.UpToSequence
	if upTo == 0 && len(rec.Events) > 0 {
		upTo = rec.Events[len(rec.Events)-1].Sequence
	}
	if upTo > 0 && !slices.ContainsFunc(rec.Events, func(ev Event) bool { return ev.Sequence == upTo }) {
		return Case{}, invalid("upToSequence does not identify an event in this session.")
	}
	agent := owningResidentAgent(st, rec)
	if in.AgentID != "" {
		agent = st.ResidentAgents[in.AgentID]
		if agent == nil || agent.Scope != scope || agent.ProjectID != rec.Session.ProjectID || agent.Scope == "personal" && agent.OwnerID != a.user {
			return Case{}, missing()
		}
	}
	mode := DutyMode{Enabled: true, Protocol: in.Protocol, Objective: in.Objective}
	if agent != nil && agent.Mode != nil && agent.Mode.Enabled {
		mode = *agent.Mode
	}
	if in.Protocol != "" {
		mode.Protocol = in.Protocol
	}
	if mode.Protocol == "" {
		mode.Protocol = softwareProtocol
	}
	if in.Objective != "" || mode.Objective == "" {
		mode.Objective = in.Objective
	}
	if in.GateCommand != "" {
		mode.Acceptance.GateCommand = in.GateCommand
	}
	if in.JudgePaths != nil {
		mode.Acceptance.JudgePaths = in.JudgePaths
	}
	if in.ReviewerHarnessID != "" {
		mode.Acceptance.ReviewerHarnessID = in.ReviewerHarnessID
	}
	if in.AutonomyLevel != "" {
		mode.Acceptance.AutonomyLevel = in.AutonomyLevel
	}
	mode.Intake = nil
	if err := mode.normalize(scope, rec.Session.ProjectID); err != nil {
		return Case{}, err
	}
	c, err := newCase(scope, rec.Session.ProjectID, a.user, mode, in.Title, s.now().UTC())
	if err != nil {
		return c, err
	}
	if agent != nil {
		c.AgentID, c.ModeVersion = agent.ID, agent.ModeVersion
	}
	c.OriginKind, c.OriginRef, c.OriginSequence, c.Summary = "session", in.SessionID, upTo, mode.Objective
	c.pin = caseTargetPin(st, agent, rec)
	c.pin.HandoffContext = handoffPrompt(rec, upTo)
	payload, err := json.Marshal(in)
	if err != nil {
		return c, err
	}
	c.pin.HandoffHash = digest(payload)
	if in.RequireContractApproval && c.Protocol == softwareProtocol {
		c.Phase = "contract"
	}
	return c, nil
}

func (s *Server) caseSessionNotice(ctx context.Context, c Case, kind string) error {
	if c.OriginKind != "session" {
		return nil
	}
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	if err := s.ensureCaseSessionEventsLoaded(ctx, c.OriginRef); err != nil {
		return err
	}
	next, err := cloneState(s.store.state)
	if err != nil {
		return err
	}
	rec := next.Sessions[c.OriginRef]
	if rec == nil {
		return nil
	}
	for _, ev := range rec.Events {
		if ev.Type != "notice" {
			continue
		}
		if ev.Data["kind"] == kind && ev.Data["caseId"] == c.ID {
			return nil
		}
	}
	if err = s.systemEvent(rec, "notice", "", map[string]any{"kind": kind, "caseId": c.ID, "title": c.Title, "status": c.Status, "phase": c.Phase}); err != nil {
		return err
	}
	return s.saveRuntimeState(next)
}

func (s *Server) decideCase(ctx context.Context, a caseIdentity, c Case, raw []byte) (int, any, error) {
	var in struct {
		Action          string `json:"action"`
		Note            string `json:"note"`
		ExpectedVersion *int64 `json:"expectedVersion"`
	}
	if err := decodeBody(raw, &in); err != nil {
		return 0, nil, err
	}
	if !bounded(in.Note, 12000) {
		return 0, nil, invalid("Case decision note is too long.")
	}
	now := s.now().UTC()
	var retire string
	err := pgx.BeginFunc(ctx, s.messages.pg, func(tx pgx.Tx) error {
		var err error
		c, err = loadCase(ctx, tx, c.ID, true)
		if err != nil {
			return err
		}
		if in.ExpectedVersion != nil && *in.ExpectedVersion != c.Version {
			return caseChanged()
		}
		if c.Status == "closed" && in.Action != "supplement" {
			return conflict("This case is closed.")
		}
		if c.leaseToken != "" && in.Action != "supplement" {
			retire = c.LatestSessionID
		}
		if in.Note != "" {
			c.pin.Note = in.Note
		}
		switch in.Action {
		case "accept":
			if c.Phase == "contract" {
				c.pin.ContractApproved = true
				c.ready("implement", now)
			} else {
				c.ResolvedAt = &now
				c.pin.Accepted = true
				if c.mode.Acceptance.ObserveSeconds > 0 && !c.pin.Observed {
					c.observe(now)
				} else {
					c.close(now)
				}
			}
		case "reject":
			c.pin.Accepted = false
			c.pin.AttemptAllowance = max(c.pin.AttemptAllowance+1, c.AttemptSeq-c.mode.Execution.MaxAttempts+1)
			phase := "diagnose"
			if c.Protocol == softwareProtocol {
				phase = "implement"
			}
			c.ready(phase, now)
		case "supplement":
			if c.Status == "waiting_human" || c.Status == "paused" {
				c.pin.AttemptAllowance = max(c.pin.AttemptAllowance, c.AttemptSeq-c.mode.Execution.MaxAttempts+1)
				c.ready(c.Phase, now)
			}
		case "resume":
			c.pin.AttemptAllowance = max(c.pin.AttemptAllowance, c.AttemptSeq-c.mode.Execution.MaxAttempts+1)
			c.ready(c.Phase, now)
		case "pause":
			c.Status, c.NextWakeAt = "paused", nil
			c.releaseLease()
		case "close":
			c.close(now)
		default:
			return invalid("Unsupported case decision.")
		}
		if err = saveCase(ctx, tx, &c, now); err != nil {
			return err
		}
		return appendCaseEvent(ctx, tx, c, "decision", in.Note, a.user, "", map[string]any{"action": in.Action, "status": c.Status}, now)
	})
	if err != nil {
		return 0, nil, err
	}
	if err = s.retireCaseSession(retire, false); err != nil {
		return 0, nil, err
	}
	if in.Action == "accept" && c.Phase != "implement" {
		if err = s.caseSessionNotice(ctx, c, "case_completed"); err != nil {
			return 0, nil, err
		}
	}
	s.messages.signalCases()
	return 200, map[string]any{"case": c}, nil
}

func (s *Server) takeoverCase(r *http.Request, a caseIdentity, c Case, raw []byte) (int, any, error) {
	if len(raw) != 0 && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		if err := decodeBody(raw, &struct{}{}); err != nil {
			return 0, nil, err
		}
	}
	ctx, now := r.Context(), s.now().UTC()
	if c.Status == "closed" {
		return 0, nil, conflict("This case is closed.")
	}
	retire, keepBranch := "", false
	if c.leaseToken != "" {
		retire = c.LatestSessionID
		if attempt := s.caseAttemptSession(c); attempt != nil {
			retire, c.LatestSessionID = attempt.Session.ID, attempt.Session.ID
			if attempt.Session.CaseRole == "worker" && attempt.Session.ArchivedAt == nil &&
				attempt.Session.WorktreeBranch != "" && !attempt.WorktreeCleaned {
				c.CandidateBranch, c.CandidateCommit = attempt.Session.WorktreeBranch, ""
				c.pin.Target.MachineID = attempt.Session.MachineID
				if attempt.WorktreeSourceCwd != "" {
					c.pin.Target.Cwd = attempt.WorktreeSourceCwd
				}
				keepBranch = true
			}
		}
	}
	err := pgx.BeginFunc(ctx, s.messages.pg, func(tx pgx.Tx) error {
		c.Status, c.NextWakeAt = "waiting_human", nil
		c.releaseLease()
		if err := saveCase(ctx, tx, &c, now); err != nil {
			return err
		}
		return appendCaseEvent(ctx, tx, c, "takeover", "Manual takeover requested.", a.user, "", nil, now)
	})
	if err != nil {
		return 0, nil, err
	}
	if err = s.retireCaseSession(retire, keepBranch); err != nil {
		return 0, nil, err
	}
	session, err := s.openCaseSession(ctx, c, a.user, true)
	if err != nil {
		return 0, nil, err
	}
	err = pgx.BeginFunc(ctx, s.messages.pg, func(tx pgx.Tx) error {
		if err := linkCaseSession(ctx, tx, c, session.ID, now); err != nil {
			return err
		}
		return appendCaseEvent(ctx, tx, c, "takeover_opened", "Manual session opened.", a.user, "", map[string]any{"sessionId": session.ID}, now)
	})
	return 200, map[string]any{"case": c, "session": session}, err
}

func (c *Case) observe(now time.Time) {
	until := now.Add(seconds(c.mode.Acceptance.ObserveSeconds))
	c.Status, c.Phase, c.ObserveUntil, c.NextWakeAt = "observing", "observe", &until, &until
	if c.Protocol == batchProtocol {
		c.Phase = "verify"
	}
	c.releaseLease()
}
