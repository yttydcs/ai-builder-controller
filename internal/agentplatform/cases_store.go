package agentplatform

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type Case struct {
	ID              string     `json:"id"`
	Scope           string     `json:"scope"`
	ProjectID       string     `json:"projectId"`
	OwnerID         string     `json:"ownerId"`
	AgentID         string     `json:"agentId"`
	ModeVersion     int64      `json:"modeVersion"`
	Protocol        string     `json:"protocol"`
	ActiveKey       string     `json:"activeKey"`
	Title           string     `json:"title"`
	Summary         string     `json:"summary"`
	Status          string     `json:"status"`
	Phase           string     `json:"phase"`
	Severity        string     `json:"severity"`
	Occurrences     int        `json:"occurrences"`
	FirstSeenAt     time.Time  `json:"firstSeenAt"`
	LastSeenAt      time.Time  `json:"lastSeenAt"`
	NextWakeAt      *time.Time `json:"nextWakeAt,omitempty"`
	OriginKind      string     `json:"originKind"`
	OriginRef       string     `json:"originRef"`
	OriginSequence  int64      `json:"originSequence"`
	BaseCommit      string     `json:"baseCommit"`
	CandidateBranch string     `json:"candidateBranch"`
	CandidateCommit string     `json:"candidateCommit"`
	SnapshotRunID   string     `json:"snapshotRunId"`
	VerifyRunID     string     `json:"verifyRunId"`
	LatestSessionID string     `json:"latestSessionId"`
	LatestReport    caseReport `json:"latestReport"`
	AttemptSeq      int        `json:"attemptSeq"`
	ReviewRound     int        `json:"reviewRound"`
	FallbackSentAt  *time.Time `json:"fallbackSentAt"`
	ObserveUntil    *time.Time `json:"observeUntil"`
	ReopenCount     int        `json:"reopenCount"`
	Version         int64      `json:"version"`
	CreatedAt       time.Time  `json:"createdAt"`
	UpdatedAt       time.Time  `json:"updatedAt"`
	ResolvedAt      *time.Time `json:"resolvedAt"`
	ClosedAt        *time.Time `json:"closedAt"`
	mode            DutyMode
	pin             caseJudgePin
	wakeHistory     []time.Time
	leaseToken      string
	leaseUntil      *time.Time
	fallbackDueAt   *time.Time
	reopenUntil     *time.Time
}

type caseJudgePin struct {
	ScriptID         string                  `json:"scriptId,omitempty"`
	ScriptVersion    int64                   `json:"scriptVersion,omitempty"`
	WorkspaceID      string                  `json:"workspaceId,omitempty"`
	Repos            []WorkspaceRepoSnapshot `json:"repos,omitempty"`
	Target           Session                 `json:"target"`
	AttemptAllowance int                     `json:"attemptAllowance,omitempty"`
	Note             string                  `json:"note,omitempty"`
	Reason           string                  `json:"reason,omitempty"`
	SnapshotEvidence string                  `json:"snapshotEvidence,omitempty"`
	SnapshotSummary  string                  `json:"snapshotSummary,omitempty"`
	VerifySummary    string                  `json:"verifySummary,omitempty"`
	IncidentReport   bool                    `json:"incidentReport,omitempty"`
	Accepted         bool                    `json:"accepted,omitempty"`
	Observed         bool                    `json:"observed,omitempty"`
	HandoffContext   string                  `json:"handoffContext,omitempty"`
	HandoffHash      string                  `json:"handoffHash,omitempty"`
	ContractApproved bool                    `json:"contractApproved,omitempty"`
	Scopes           *[]string               `json:"scopes,omitempty"`
	RootEvent        string                  `json:"rootEvent,omitempty"`
	Hop              int                     `json:"hop,omitempty"`
}

type CaseLink struct {
	Kind      string    `json:"kind"`
	Ref       string    `json:"ref"`
	Scope     string    `json:"scope"`
	ProjectID string    `json:"projectId"`
	OwnerID   string    `json:"ownerId"`
	CaseID    string    `json:"caseId"`
	CreatedAt time.Time `json:"createdAt"`
}

type CaseFinding struct {
	Category     string `json:"category"`
	Claim        string `json:"claim"`
	Reproduction string `json:"reproduction"`
}

type caseReport struct {
	Outcome          string          `json:"outcome"`
	Summary          string          `json:"summary"`
	Evidence         json.RawMessage `json:"evidence,omitempty"`
	BlockingFindings []CaseFinding   `json:"blockingFindings"`
	AdvisoryFindings []CaseFinding   `json:"advisoryFindings"`
	JudgeModified    bool            `json:"judgeModified,omitempty"`
	Reason           string          `json:"reason,omitempty"`
}

const caseFields = `id,scope,project_id,owner_id,agent_id,mode_version,protocol,active_key,title,summary,status,phase,severity,occurrences,
first_seen_at,last_seen_at,next_wake_at,wake_history,mode_snapshot,judge_pin,origin_kind,origin_ref,origin_sequence,base_commit,candidate_branch,candidate_commit,
snapshot_run_id,verify_run_id,latest_session_id,latest_report,lease_token,lease_until,attempt_seq,review_round,fallback_due_at,fallback_sent_at,observe_until,reopen_until,
reopen_count,version,created_at,updated_at,resolved_at,closed_at`

func scanCase(row pgx.Row) (c Case, err error) {
	err = row.Scan(&c.ID, &c.Scope, &c.ProjectID, &c.OwnerID, &c.AgentID, &c.ModeVersion, &c.Protocol, &c.ActiveKey, &c.Title, &c.Summary, &c.Status, &c.Phase, &c.Severity, &c.Occurrences,
		&c.FirstSeenAt, &c.LastSeenAt, &c.NextWakeAt, &c.wakeHistory, &c.mode, &c.pin, &c.OriginKind, &c.OriginRef, &c.OriginSequence, &c.BaseCommit, &c.CandidateBranch, &c.CandidateCommit,
		&c.SnapshotRunID, &c.VerifyRunID, &c.LatestSessionID, &c.LatestReport, &c.leaseToken, &c.leaseUntil, &c.AttemptSeq, &c.ReviewRound, &c.fallbackDueAt, &c.FallbackSentAt, &c.ObserveUntil, &c.reopenUntil,
		&c.ReopenCount, &c.Version, &c.CreatedAt, &c.UpdatedAt, &c.ResolvedAt, &c.ClosedAt)
	return
}

func loadCase(ctx context.Context, db tableDB, id string, lock bool) (Case, error) {
	q := "SELECT " + caseFields + " FROM aib_cases WHERE id=$1"
	if lock {
		q += " FOR UPDATE"
	}
	c, err := scanCase(db.QueryRow(ctx, q, id))
	if errors.Is(err, pgx.ErrNoRows) {
		err = missing()
	}
	return c, err
}

func insertCase(ctx context.Context, tx pgx.Tx, c Case) error {
	_, err := tx.Exec(ctx, `INSERT INTO aib_cases (`+caseFields+`) VALUES
($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$31,$32,$33,$34,$35,$36,$37,$38,$39,$40,$41,$42,$43,$44)`,
		c.ID, c.Scope, c.ProjectID, c.OwnerID, c.AgentID, c.ModeVersion, c.Protocol, c.ActiveKey, c.Title, c.Summary, c.Status, c.Phase, c.Severity, c.Occurrences,
		c.FirstSeenAt, c.LastSeenAt, c.NextWakeAt, c.wakeHistory, c.mode, c.pin, c.OriginKind, c.OriginRef, c.OriginSequence, c.BaseCommit, c.CandidateBranch, c.CandidateCommit,
		c.SnapshotRunID, c.VerifyRunID, c.LatestSessionID, c.LatestReport, c.leaseToken, c.leaseUntil, c.AttemptSeq, c.ReviewRound, c.fallbackDueAt, c.FallbackSentAt, c.ObserveUntil, c.reopenUntil,
		c.ReopenCount, c.Version, c.CreatedAt, c.UpdatedAt, c.ResolvedAt, c.ClosedAt)
	return err
}

func saveCase(ctx context.Context, db tableDB, c *Case, now time.Time) error {
	tag, err := db.Exec(ctx, `UPDATE aib_cases SET summary=$2,status=$3,phase=$4,severity=$5,occurrences=$6,last_seen_at=$7,next_wake_at=$8,wake_history=$9,
mode_snapshot=$10,judge_pin=$11,base_commit=$12,candidate_branch=$13,candidate_commit=$14,snapshot_run_id=$15,verify_run_id=$16,latest_session_id=$17,latest_report=$18,
lease_token=$19,lease_until=$20,attempt_seq=$21,review_round=$22,fallback_due_at=$23,fallback_sent_at=$24,observe_until=$25,reopen_until=$26,reopen_count=$27,
version=version+1,updated_at=$28,resolved_at=$29,closed_at=$30 WHERE id=$1 AND version=$31`,
		c.ID, c.Summary, c.Status, c.Phase, c.Severity, c.Occurrences, c.LastSeenAt, c.NextWakeAt, c.wakeHistory, c.mode, c.pin, c.BaseCommit, c.CandidateBranch, c.CandidateCommit,
		c.SnapshotRunID, c.VerifyRunID, c.LatestSessionID, c.LatestReport, c.leaseToken, c.leaseUntil, c.AttemptSeq, c.ReviewRound, c.fallbackDueAt, c.FallbackSentAt,
		c.ObserveUntil, c.reopenUntil, c.ReopenCount, now, c.ResolvedAt, c.ClosedAt, c.Version)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return caseChanged()
	}
	c.Version++
	c.UpdatedAt = now
	return nil
}

func caseChanged() error {
	return problem(409, "CASE_CHANGED", "The case changed. Reload it before retrying.")
}

func caseStoreUnconfigured() error {
	return problem(503, "DATA_STORE_UNCONFIGURED", "Configure PostgreSQL to use cases.")
}

func appendCaseEvent(ctx context.Context, tx pgx.Tx, c Case, kind, summary, sender, cause string, payload any, now time.Time) error {
	id, err := newID("evt_")
	if err != nil {
		return err
	}
	src := "evsrc_" + c.ID
	if _, err := tx.Exec(ctx, `INSERT INTO aib_event_sources(id,scope,project_id,owner_id,name,kind,origin_kind,origin_ref,created_at,updated_at)
VALUES($1,$2,$3,$4,$5,'system','case',$6,$7,$7) ON CONFLICT(id) DO NOTHING`, src, c.Scope, c.ProjectID, c.OwnerID, c.Title, c.ID, now); err != nil {
		return err
	}
	if payload == nil {
		payload = map[string]any{}
	}
	_, err = tx.Exec(ctx, `INSERT INTO aib_events(id,source_id,scope,project_id,dedup_key,event_type,summary,sender,payload,subject_kind,subject_id,created_at,causation_id,severity,root_event_id)
VALUES($1,$2,$3,$4,$1,$5,$6,$7,$8,'case',$9,$10,$11,$12,$13)`, id, src, c.Scope, c.ProjectID, "case."+kind, summary, sender, payload, c.ID, now, cause, c.Severity, c.pin.RootEvent)
	return err
}

func linkCaseSession(ctx context.Context, tx pgx.Tx, c Case, id string, now time.Time) error {
	_, err := tx.Exec(ctx, `INSERT INTO aib_case_links(kind,ref,scope,project_id,owner_id,case_id,created_at)
VALUES('session',$1,$2,$3,$4,$5,$6) ON CONFLICT(kind,ref,scope,project_id,owner_id)
DO UPDATE SET case_id=excluded.case_id,created_at=excluded.created_at WHERE aib_case_links.case_id<>excluded.case_id`, id, c.Scope, c.ProjectID, c.OwnerID, c.ID, now)
	return err
}

func newCase(scope, project, owner string, mode DutyMode, title string, now time.Time) (Case, error) {
	id, err := newID("case_")
	c := Case{ID: id, Scope: scope, ProjectID: project, OwnerID: owner, Protocol: mode.Protocol, mode: mode,
		Title: title, Status: "ready", Occurrences: 1, FirstSeenAt: now, LastSeenAt: now, NextWakeAt: &now,
		wakeHistory: []time.Time{}, CreatedAt: now, UpdatedAt: now, Version: 1}
	c.Phase = c.firstPhase()
	c.resetFallback(now)
	return c, err
}

func (c Case) firstPhase() string {
	if c.Protocol == softwareProtocol {
		return "implement"
	}
	if c.Protocol == incidentProtocol && c.mode.Execution.SnapshotScriptID != "" {
		return "snapshot"
	}
	return "diagnose"
}

func (c *Case) resetFallback(now time.Time) {
	c.pin.IncidentReport = false
	c.fallbackDueAt, c.FallbackSentAt = nil, nil
	if c.mode.Execution.FallbackChannelID != "" && c.mode.Execution.FallbackTimeoutSeconds > 0 {
		due := now.Add(seconds(c.mode.Execution.FallbackTimeoutSeconds))
		c.fallbackDueAt = &due
	}
}

func (c *Case) releaseLease() {
	c.leaseToken, c.leaseUntil = "", nil
}

func (c *Case) ready(phase string, now time.Time) {
	c.Status, c.Phase = "ready", phase
	due := c.wakeTime(now)
	c.NextWakeAt = &due
	c.releaseLease()
}

func (c *Case) wakeTime(now time.Time) time.Time {
	i := 0
	for i < len(c.wakeHistory) && !c.wakeHistory[i].Add(time.Hour).After(now) {
		i++
	}
	c.wakeHistory = c.wakeHistory[i:]
	due := now
	budget := max(1, c.mode.Execution.WakeBudgetPerHour)
	if n := len(c.wakeHistory); n > 0 {
		due = laterTime(due, c.wakeHistory[n-1].Add(seconds(c.mode.Identity.CoalesceSeconds)))
		if n >= budget {
			due = laterTime(due, c.wakeHistory[n-budget].Add(time.Hour))
		}
	}
	return due
}

func laterTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func (c *Case) close(now time.Time) {
	c.Status, c.Phase = "closed", "done"
	c.NextWakeAt, c.ClosedAt, c.ObserveUntil = nil, &now, nil
	until := now.Add(seconds(c.mode.Identity.ReopenWindowSeconds))
	c.reopenUntil = &until
	c.releaseLease()
}

func (c *Case) reopen(now time.Time) {
	c.ReopenCount++
	c.SnapshotRunID, c.VerifyRunID = "", ""
	c.pin.SnapshotSummary, c.pin.SnapshotEvidence, c.pin.VerifySummary = "", "", ""
	c.ClosedAt, c.ResolvedAt, c.ObserveUntil, c.reopenUntil = nil, nil, nil, nil
	c.pin.Observed, c.pin.Accepted, c.pin.Reason = false, false, ""
	c.pin.AttemptAllowance, c.ReviewRound = c.AttemptSeq, 0
	c.resetFallback(now)
	c.ready(c.firstPhase(), now)
	if c.Phase == "snapshot" {
		c.NextWakeAt = &now
	}
}

func (c *Case) addOccurrence(e PlatformEvent, now time.Time) (observedFailure bool) {
	c.Occurrences++
	c.LastSeenAt = laterTime(c.LastSeenAt, now)
	if severityRank(e.Severity) > severityRank(c.Severity) {
		c.Severity = e.Severity
	}
	if c.Status == "closed" || c.Status == "observing" && severityRank(e.Severity) >= severityRank("error") {
		observedFailure = c.Status == "observing"
		c.reopen(now)
		if observedFailure && c.mode.Acceptance.AutonomyLevel == "L2" {
			c.mode.Acceptance.AutonomyLevel = "L1"
		}
	} else if c.Status == "open" || c.Status == "ready" && c.NextWakeAt == nil {
		c.ready(c.Phase, now)
	}
	return
}

func caseSignalTitle(e PlatformEvent) string {
	title := strings.TrimSpace(e.Summary)
	if title == "" {
		title = strings.Trim(strings.Join([]string{e.EventType, e.SubjectID}, " · "), " ·")
	}
	if title == "" {
		title = "Duty signal"
	}
	title, _ = truncateRunes(title, 255)
	return title
}

func caseJudgeBase(pin caseJudgePin) string {
	if len(pin.Repos) == 1 {
		return pin.Repos[0].BaseCommit
	}
	for _, repo := range pin.Repos {
		if repo.RelPath == "." || repo.RelPath == "" {
			return repo.BaseCommit
		}
	}
	return ""
}
