package agentplatform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type DutyMode struct {
	Enabled    bool             `json:"enabled"`
	Protocol   string           `json:"protocol"`
	Objective  string           `json:"objective"`
	Intake     []DutyIntakeRule `json:"intake"`
	Identity   DutyIdentity     `json:"identity"`
	Execution  DutyExecution    `json:"execution"`
	Acceptance DutyAcceptance   `json:"acceptance"`
}

type DutyIntakeRule struct {
	SourceKind string   `json:"sourceKind"`
	SourceRef  string   `json:"sourceRef"`
	EventTypes []string `json:"eventTypes"`
	Severities []string `json:"severities"`
}

type DutyIdentity struct {
	ActiveKeyTemplate   string `json:"activeKeyTemplate"`
	CoalesceSeconds     int    `json:"coalesceSeconds"`
	ReopenWindowSeconds int    `json:"reopenWindowSeconds"`
}

type DutyExecution struct {
	SnapshotScriptID       string `json:"snapshotScriptId"`
	MaxAttempts            int    `json:"maxAttempts"`
	WakeBudgetPerHour      int    `json:"wakeBudgetPerHour"`
	AttemptLeaseSeconds    int    `json:"attemptLeaseSeconds"`
	FallbackChannelID      string `json:"fallbackChannelId"`
	FallbackTimeoutSeconds int    `json:"fallbackTimeoutSeconds"`
}

type DutyAcceptance struct {
	VerifyScriptID      string   `json:"verifyScriptId"`
	GateCommand         string   `json:"gateCommand"`
	JudgePaths          []string `json:"judgePaths"`
	ReviewerHarnessID   string   `json:"reviewerHarnessId"`
	ReviewerModelID     string   `json:"reviewerModelId"`
	MaxReviewRounds     int      `json:"maxReviewRounds"`
	OperationalEnvelope string   `json:"operationalEnvelope"`
	ObserveSeconds      int      `json:"observeSeconds"`
	AutonomyLevel       string   `json:"autonomyLevel"`
}

const (
	incidentProtocol = "incident-recovery/v1"
	softwareProtocol = "software-change/v1"
	batchProtocol    = "batch-anomaly/v1"
	defaultActiveKey = "{eventType}:{subjectKind}:{subjectId}"
)

var activeKeyPlaceholder = regexp.MustCompile(`\{[^{}]+\}`)

func (m *DutyMode) normalize(scope, project string) error {
	if m.Protocol == "" && !m.Enabled {
		m.Protocol = incidentProtocol
	}
	switch m.Protocol {
	case incidentProtocol, softwareProtocol, batchProtocol:
	default:
		return invalid("Unsupported duty protocol.")
	}
	if !bounded(m.Objective, 8000) || !bounded(m.Acceptance.OperationalEnvelope, 8000) || !bounded(m.Acceptance.GateCommand, 4000) {
		return invalid("Duty objective, operational envelope or gate command exceeds its length limit.")
	}
	if m.Identity.ActiveKeyTemplate == "" {
		m.Identity.ActiveKeyTemplate = defaultActiveKey
	}
	remain := activeKeyPlaceholder.ReplaceAllStringFunc(m.Identity.ActiveKeyTemplate, func(key string) string {
		switch key {
		case "{eventType}", "{subjectKind}", "{subjectId}":
			return ""
		}
		return key
	})
	if !label(m.Identity.ActiveKeyTemplate, 512) || strings.ContainsAny(remain, "{}") {
		return invalid("activeKeyTemplate supports {eventType}, {subjectKind} and {subjectId}.")
	}
	ex, ac := &m.Execution, &m.Acceptance
	for _, value := range []int{m.Identity.CoalesceSeconds, m.Identity.ReopenWindowSeconds, ex.AttemptLeaseSeconds, ex.FallbackTimeoutSeconds, ac.ObserveSeconds} {
		if value < 0 || value > 365*86400 {
			return invalid("Duty intervals must be between zero and one year.")
		}
	}
	if ex.MaxAttempts < 0 || ex.MaxAttempts > 100 || ex.WakeBudgetPerHour < 0 || ex.WakeBudgetPerHour > 3600 || ac.MaxReviewRounds < 0 || ac.MaxReviewRounds > 2 {
		return invalid("Invalid duty attempt, wake or review budget.")
	}
	if ex.MaxAttempts == 0 {
		ex.MaxAttempts = 3
	}
	if ex.WakeBudgetPerHour == 0 {
		ex.WakeBudgetPerHour = 6
	}
	if ex.AttemptLeaseSeconds == 0 {
		ex.AttemptLeaseSeconds = 900
	}
	if ac.MaxReviewRounds == 0 {
		ac.MaxReviewRounds = 1
	}
	if ac.AutonomyLevel == "" {
		ac.AutonomyLevel = "L1"
	}
	if ac.AutonomyLevel != "L0" && ac.AutonomyLevel != "L1" && ac.AutonomyLevel != "L2" {
		return invalid("autonomyLevel must be L0, L1 or L2.")
	}
	for _, ref := range []string{ex.SnapshotScriptID, ex.FallbackChannelID, ac.VerifyScriptID, ac.ReviewerHarnessID} {
		if ref != "" && !safeID(ref) {
			return invalid("Duty script, channel and Harness IDs must be valid identifiers.")
		}
	}
	if ac.ReviewerModelID != "" && !label(ac.ReviewerModelID, 256) {
		return invalid("Invalid reviewer model ID.")
	}
	if len(ac.JudgePaths) > 100 || len(m.Intake) > 100 {
		return invalid("Duty mode supports at most 100 intake rules and judge paths.")
	}
	for _, pattern := range ac.JudgePaths {
		if !validCasePath(pattern) {
			return invalid("judgePaths must be repository-relative path patterns.")
		}
		if _, err := path.Match(pattern, ""); err != nil {
			return invalid("Invalid judgePaths glob.")
		}
	}
	for i := range m.Intake {
		r := &m.Intake[i]
		r.SourceRef = strings.TrimSpace(r.SourceRef)
		switch r.SourceKind {
		case "project_health":
			if r.SourceRef == "" {
				r.SourceRef = project
			}
			if scope != "project" || r.SourceRef != project {
				return invalid("project_health must target this project.")
			}
		case "system_health":
			if r.SourceRef == "" {
				r.SourceRef = "platform"
			}
			if scope != "system" || r.SourceRef != "platform" {
				return invalid("system_health requires system scope.")
			}
		case "machine", "device":
			if r.SourceRef == "" {
				r.SourceRef = "all"
			}
		case "event_source", "script":
			if !safeID(r.SourceRef) {
				return invalid("An event source or script ID is required.")
			}
		default:
			return invalid("Unsupported duty intake sourceKind.")
		}
		if !safeID(r.SourceRef) {
			return invalid("Invalid duty intake sourceRef.")
		}
		for _, value := range r.EventTypes {
			if !safeID(value) {
				return invalid("Invalid duty intake eventType.")
			}
		}
		for _, value := range r.Severities {
			if severityRank(value) == 0 {
				return invalid("Duty severities must be warning, error or critical.")
			}
		}
	}
	return nil
}

func validCasePath(value string) bool {
	return bounded(value, 4096) && value != "" && !strings.ContainsAny(value, "\\:\x00\r\n") &&
		!strings.HasPrefix(value, "/") && !slices.Contains(strings.Split(value, "/"), "..")
}

func severityRank(severity string) int {
	switch severity {
	case "warning":
		return 1
	case "error":
		return 2
	case "critical":
		return 3
	}
	return 0
}

func caseActiveKey(m DutyMode, e PlatformEvent) string {
	t := m.Identity.ActiveKeyTemplate
	if t == "" {
		t = defaultActiveKey
	}
	return strings.NewReplacer("{eventType}", e.EventType, "{subjectKind}", e.SubjectKind, "{subjectId}", e.SubjectID).Replace(t)
}

func dutyIntakeMatches(m DutyMode, src EventSource, e PlatformEvent) bool {
	if e.CircuitBroken || e.SubjectKind == "case" {
		return false
	}
	for _, rule := range m.Intake {
		sourceMatch := rule.SourceKind == "event_source" && rule.SourceRef == src.ID ||
			rule.SourceKind == src.originKind && (rule.SourceRef == src.originRef || rule.SourceRef == "all" && (rule.SourceKind == "machine" || rule.SourceKind == "device")) ||
			rule.SourceKind == "script" && src.originKind == "project_health" && e.SubjectKind == "script" && rule.SourceRef == e.SubjectID
		if sourceMatch && (len(rule.EventTypes) == 0 || slices.Contains(rule.EventTypes, e.EventType)) &&
			(len(rule.Severities) == 0 || slices.Contains(rule.Severities, e.Severity)) {
			return true
		}
	}
	return false
}

func seconds(n int) time.Duration { return time.Duration(n) * time.Second }

func (s *Server) projectDutyMode(ctx context.Context, tx pgx.Tx, a ResidentAgentRecord, author string, now time.Time) error {
	raw, err := json.Marshal(a.Mode)
	if err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO aib_duty_modes(agent_id,version,scope,project_id,owner_id,mode,created_by,created_at)
VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(agent_id,version) DO NOTHING`, a.ID, a.ModeVersion, a.Scope, a.ProjectID, a.OwnerID, raw, author, now); err != nil {
		return err
	}
	id := "route_duty_" + a.ID
	enabled := a.Enabled && a.Mode != nil && a.Mode.Enabled && len(a.Mode.Intake) != 0
	if !enabled {
		_, err = tx.Exec(ctx, `UPDATE aib_message_routes SET enabled=false,managed_mode_version=$2,version=version+1,updated_at=$3
WHERE id=$1 AND managed_mode_version<=$2 AND (enabled OR managed_mode_version<>$2)`, id, a.ModeVersion, now)
		return err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO aib_message_routes(id,scope,project_id,owner_id,name,delivery_class,enabled,managed_by_agent_id,managed_mode_version,created_at,updated_at)
VALUES($1,$2,$3,$4,$5,'conversation',true,$6,$7,$8,$8)
ON CONFLICT(id) DO UPDATE SET name=excluded.name,enabled=true,policy='{}',managed_mode_version=excluded.managed_mode_version,version=aib_message_routes.version+1,updated_at=excluded.updated_at
WHERE aib_message_routes.managed_mode_version<=excluded.managed_mode_version`, id, a.Scope, a.ProjectID, a.OwnerID, a.Name, a.ID, a.ModeVersion, now); err != nil {
		return err
	}
	var version int64
	if err = tx.QueryRow(ctx, "SELECT managed_mode_version FROM aib_message_routes WHERE id=$1", id).Scan(&version); err != nil || version != a.ModeVersion {
		return err
	}
	if _, err = tx.Exec(ctx, "DELETE FROM aib_route_sources WHERE route_id=$1", id); err != nil {
		return err
	}
	for i, rule := range a.Mode.Intake {
		if _, err = tx.Exec(ctx, `INSERT INTO aib_route_sources(id,route_id,source_kind,source_ref,event_types,severities,created_at)
VALUES($1,$2,$3,$4,$5,$6,$7)`, fmt.Sprintf("%s_%d", id, i), id, rule.SourceKind, rule.SourceRef, nonnilStrings(rule.EventTypes), nonnilStrings(rule.Severities), now); err != nil {
			return err
		}
	}
	_, err = tx.Exec(ctx, `INSERT INTO aib_route_targets(id,route_id,target_kind,target_id,authorized_by,created_at,updated_at)
VALUES($1,$2,'resident_agent',$3,$4,$5,$5) ON CONFLICT(id) DO UPDATE SET enabled=true,paused_auth=false,updated_at=excluded.updated_at`, "rtgt_duty_"+a.ID, id, a.ID, a.OwnerID, now)
	return err
}

func nonnilStrings(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}

func (s *Server) validateDutyAssets(ctx context.Context, scope, project, owner string, m *DutyMode) error {
	if m == nil || !m.Enabled {
		return nil
	}
	db := s.messages.pg
	same := func(sc, p, o string) bool { return sc == scope && p == project && (sc != "personal" || o == owner) }
	for _, rule := range m.Intake {
		switch rule.SourceKind {
		case "event_source":
			src, err := loadEventSource(ctx, db, rule.SourceRef)
			if err != nil {
				return err
			}
			if !same(src.Scope, src.ProjectID, src.OwnerID) {
				return messageForbidden()
			}
		case "script":
			script, err := loadScript(ctx, db, rule.SourceRef, false)
			if err != nil {
				return err
			}
			if !same(script.Scope, script.ProjectID, script.OwnerID) {
				return messageForbidden()
			}
		}
	}
	for _, id := range []string{m.Execution.SnapshotScriptID, m.Acceptance.VerifyScriptID} {
		if id == "" {
			continue
		}
		script, err := loadScript(ctx, db, id, false)
		if err != nil {
			return err
		}
		if !same(script.Scope, script.ProjectID, script.OwnerID) {
			return messageForbidden()
		}
	}
	if id := m.Execution.FallbackChannelID; id != "" {
		c, err := loadMessageChannel(ctx, db, id, false)
		if err != nil {
			return err
		}
		if !same(c.Scope, c.ProjectID, c.OwnerID) || !c.OutboundEnabled {
			return messageForbidden()
		}
	}
	return nil
}

type residentCaseCounts struct{ open, waiting int }
type residentCountsKey struct{}

func (s *Server) loadResidentCaseCounts(ctx context.Context) (map[string]residentCaseCounts, error) {
	rows, err := s.messages.pg.Query(ctx, `SELECT agent_id,count(*),count(*) FILTER(WHERE status IN ('waiting_human','awaiting_accept'))
FROM aib_cases WHERE agent_id<>'' AND status<>'closed' GROUP BY agent_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]residentCaseCounts{}
	for rows.Next() {
		var id string
		var count residentCaseCounts
		if err := rows.Scan(&id, &count.open, &count.waiting); err != nil {
			return nil, err
		}
		out[id] = count
	}
	return out, rows.Err()
}

func isNoCase(err error) bool { return errors.Is(err, pgx.ErrNoRows) }

func (s *Server) prepareResidentDutyRequest(r *http.Request, pattern string, raw []byte) error {
	var fields struct {
		Mode      json.RawMessage `json:"mode"`
		Scope     string          `json:"scope"`
		ProjectID string          `json:"projectId"`
	}
	write := pattern == "POST /api/v1/resident-agents" || pattern == "PATCH /api/v1/resident-agents/{id}"
	if write {
		if err := json.Unmarshal(raw, &fields); err != nil {
			return invalid("Expected a JSON resident agent request.")
		}
	}
	scope, project, owner := fields.Scope, fields.ProjectID, ""
	err := func() error {
		s.store.mu.Lock()
		defer s.store.mu.Unlock()
		st := &s.store.state
		if err := s.authorize(st, r, "admin"); err != nil {
			return err
		}
		if err := s.authorizeUserRequest(st, r, raw, pattern); err != nil {
			return err
		}
		owner = actor(r).UserID
		if id := r.PathValue("id"); write && id != "" {
			a := st.ResidentAgents[id]
			if err := residentAccess(st, a, owner, true); err != nil {
				return err
			}
			scope, project, owner = a.Scope, a.ProjectID, a.OwnerID
		}
		return nil
	}()
	if err != nil {
		return err
	}
	if write && fields.Mode != nil && string(fields.Mode) != "null" {
		scope, err = messageScope(scope, project)
		if err != nil {
			return err
		}
		var mode DutyMode
		if err = decodeBody(fields.Mode, &mode); err != nil {
			return err
		}
		if err = mode.normalize(scope, project); err != nil {
			return err
		}
		if err = s.validateDutyAssets(r.Context(), scope, project, owner, &mode); err != nil {
			return err
		}
	}
	counts, err := s.loadResidentCaseCounts(r.Context())
	if err != nil {
		return err
	}
	*r = *r.WithContext(context.WithValue(r.Context(), residentCountsKey{}, counts))
	return nil
}
