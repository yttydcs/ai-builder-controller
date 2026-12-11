package agentplatform

import (
	"encoding/json"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type caseReportInput struct {
	Outcome         string          `json:"outcome"`
	Summary         string          `json:"summary"`
	CandidateBranch string          `json:"candidateBranch"`
	CandidateCommit string          `json:"candidateCommit"`
	ModifiedFiles   []string        `json:"modifiedFiles"`
	Evidence        json.RawMessage `json:"evidence,omitempty"`
	Findings        []CaseFinding   `json:"findings"`
}

func (in *caseReportInput) validate() error {
	in.Summary = strings.TrimSpace(in.Summary)
	switch in.Outcome {
	case "resolved", "candidate_ready", "blocked", "needs_human", "review_clean", "review_blocking":
	default:
		return invalid("Unsupported case report outcome.")
	}
	if in.Summary == "" || !bounded(in.Summary, 12000) || len(in.ModifiedFiles) > 4096 || len(in.Findings) > 200 || len(in.Evidence) > 256<<10 {
		return invalid("Provide a report summary within the case report limits.")
	}
	if in.CandidateCommit != "" && !validCaseCommit(in.CandidateCommit) {
		return invalid("candidateCommit must be a full Git commit ID.")
	}
	if in.CandidateBranch != "" && !validCaseRef(in.CandidateBranch) {
		return invalid("candidateBranch must be a repository branch name.")
	}
	if string(in.Evidence) == "null" {
		in.Evidence = nil
	}
	if len(in.Evidence) != 0 && in.Evidence[0] != '{' {
		return invalid("evidence must be a JSON object.")
	}
	for i, name := range in.ModifiedFiles {
		name = strings.TrimPrefix(strings.ReplaceAll(name, "\\", "/"), "./")
		if !validCasePath(name) {
			return invalid("modifiedFiles must contain repository-relative paths.")
		}
		in.ModifiedFiles[i] = name
	}
	for _, f := range in.Findings {
		if !bounded(f.Category, 128) || !bounded(f.Claim, 4000) || !bounded(f.Reproduction, 8000) {
			return invalid("Case finding exceeds its field limits.")
		}
	}
	return nil
}

func validCaseCommit(ref string) bool {
	if len(ref) != 40 && len(ref) != 64 {
		return false
	}
	for _, ch := range ref {
		if !strings.ContainsRune("0123456789abcdefABCDEF", ch) {
			return false
		}
	}
	return true
}

func validCaseRef(ref string) bool {
	return label(ref, 256) && !strings.HasPrefix(ref, "-") && !strings.Contains(ref, "..") &&
		!strings.ContainsAny(ref, " ~^:?*[\\")
}

// Git inspection waits for a Node response without holding the authorization
// fence. Revalidate the session and lease before committing the report.
func (s *Server) reportCase(r *http.Request, raw []byte) (int, any, error) {
	var in caseReportInput
	if err := decodeBody(raw, &in); err != nil {
		return 0, nil, err
	}
	if err := in.validate(); err != nil {
		return 0, nil, err
	}
	ctx := r.Context()
	s.authFence.RLock()
	a, c, err := s.caseReportTarget(r)
	s.authFence.RUnlock()
	if err != nil {
		return 0, nil, err
	}
	source := a.source
	if source.CaseBaseCommit != "" && c.BaseCommit == "" {
		c.BaseCommit = source.CaseBaseCommit
	}
	reviewer := source.Session.CaseRole == "reviewer" || in.Outcome == "review_clean" || in.Outcome == "review_blocking"
	if !reviewer && (in.Outcome == "candidate_ready" || in.Outcome == "resolved") && in.CandidateBranch == "" {
		in.CandidateBranch = source.Session.WorktreeBranch
	}
	modified, unverified, commit, err := s.checkCaseJudge(ctx, c, source, in)
	if err != nil {
		return 0, nil, err
	}
	if !reviewer && commit != "" {
		in.CandidateCommit = commit
	}
	s.authFence.Lock()
	defer s.authFence.Unlock()
	a, current, err := s.caseReportTarget(r)
	if err != nil {
		return 0, nil, err
	}
	if current.leaseToken != c.leaseToken || a.source.Session.Cwd != source.Session.Cwd {
		return 0, nil, caseChanged()
	}
	now := s.now().UTC()
	err = pgx.BeginFunc(ctx, s.messages.pg, func(tx pgx.Tx) error {
		fresh, err := loadCase(ctx, tx, c.ID, true)
		if err != nil {
			return err
		}
		if err = caseReportLease(fresh, source, now); err != nil {
			return err
		}
		if fresh.BaseCommit == "" {
			fresh.BaseCommit = c.BaseCommit
		}
		c = fresh
		s.applyCaseReport(&c, in, reviewer, modified, unverified, now)
		if err = saveCase(ctx, tx, &c, now); err != nil {
			return err
		}
		return appendCaseEvent(ctx, tx, c, "report", in.Summary, a.user, "", map[string]any{"sessionId": source.Session.ID, "attempt": c.AttemptSeq, "report": c.LatestReport}, now)
	})
	if err != nil {
		return 0, nil, err
	}
	if c.Status == "closed" {
		if err = s.caseSessionNotice(ctx, c, "case_completed"); err != nil {
			return 0, nil, err
		}
	}
	if err = s.retireCaseSession(source.Session.ID, !reviewer && (in.CandidateBranch != "" || in.CandidateCommit != "")); err != nil {
		return 0, nil, err
	}
	s.messages.signalCases()
	return 200, map[string]any{"case": c}, nil
}

func (s *Server) caseReportTarget(r *http.Request) (caseIdentity, Case, error) {
	a, err := s.caseIdentity(r)
	if err != nil {
		return a, Case{}, err
	}
	id := r.PathValue("id")
	if id == "current" {
		id = a.source.Session.CaseID
	}
	if !safeID(id) || !strings.HasPrefix(id, "case_") {
		return a, Case{}, missing()
	}
	c, err := loadCase(r.Context(), s.messages.pg, id, false)
	if err != nil {
		return a, c, err
	}
	if err = a.access(c.Scope, c.ProjectID, c.OwnerID, true); err != nil {
		return a, c, err
	}
	return a, c, caseReportLease(c, a.source, s.now().UTC())
}

func caseReportLease(c Case, source *sessionRecord, now time.Time) error {
	if source.Session.CaseID != "" && (source.Session.CaseID != c.ID || source.Session.CaseAttempt != c.AttemptSeq) {
		return problem(409, "CASE_LEASE_EXPIRED", "This session no longer owns the case attempt.")
	}
	if terminal(source.Session.Status) || source.WorktreeCleaned || c.Status != "running" || c.leaseToken == "" || c.leaseUntil == nil || !c.leaseUntil.After(now) ||
		c.LatestSessionID != "" && c.LatestSessionID != source.Session.ID ||
		c.LatestSessionID == "" && source.Session.CaseID != c.ID {
		return problem(409, "CASE_LEASE_EXPIRED", "This session no longer owns the case attempt.")
	}
	return nil
}

func (s *Server) applyCaseReport(c *Case, in caseReportInput, reviewer, modified, unverified bool, now time.Time) {
	report := caseReport{Outcome: in.Outcome, Summary: in.Summary, Evidence: in.Evidence, BlockingFindings: []CaseFinding{}, AdvisoryFindings: []CaseFinding{}, JudgeModified: modified}
	for _, f := range in.Findings {
		switch f.Category {
		case "correctness", "security", "contract_violation", "regression":
			if reviewer && strings.TrimSpace(f.Reproduction) != "" {
				report.BlockingFindings = append(report.BlockingFindings, f)
				continue
			}
		}
		report.AdvisoryFindings = append(report.AdvisoryFindings, f)
	}
	if reviewer && (in.Outcome == "review_clean" || in.Outcome == "review_blocking" || in.Outcome == "resolved" || in.Outcome == "candidate_ready") {
		report.Outcome = "review_clean"
		if len(report.BlockingFindings) > 0 {
			report.Outcome = "review_blocking"
		}
	}
	c.Summary, c.LatestReport = in.Summary, report
	c.pin.Reason = ""
	c.NextWakeAt = nil
	c.releaseLease()
	if !reviewer {
		if in.CandidateBranch != "" {
			c.CandidateBranch = in.CandidateBranch
		}
		if in.CandidateCommit != "" {
			c.CandidateCommit = in.CandidateCommit
		}
	}
	if modified || unverified {
		c.Status = "waiting_human"
		c.LatestReport.Reason = "judge_unverified"
		if modified {
			c.LatestReport.Reason = "judge_modified"
		}
		return
	}
	switch report.Outcome {
	case "blocked", "needs_human":
		c.Status = "waiting_human"
	case "review_blocking":
		if c.ReviewRound >= c.mode.Acceptance.MaxReviewRounds {
			c.Status = "waiting_human"
			break
		}
		c.ReviewRound++
		c.ready("implement", now)
	case "candidate_ready", "resolved", "review_clean":
		if c.Phase == "diagnose" {
			c.pin.IncidentReport = true
		}
		if c.Protocol == softwareProtocol && c.Phase == "implement" && c.mode.Acceptance.ReviewerHarnessID != "" {
			c.ready("review", now)
			break
		}
		c.ResolvedAt = &now
		if c.mode.Acceptance.VerifyScriptID != "" {
			c.Status, c.NextWakeAt = "verifying", &now
			c.VerifyRunID = ""
			c.Phase = "verify"
			if c.Protocol == softwareProtocol {
				c.Phase = "gates"
			}
		} else {
			c.acceptanceReady(now)
		}
	}
}

func (c Case) deliveryPhase() string {
	switch c.Protocol {
	case softwareProtocol:
		return "deliver"
	case incidentProtocol:
		return "verify"
	default:
		return "done"
	}
}

func (c *Case) acceptanceReady(now time.Time) {
	switch {
	case c.mode.Acceptance.AutonomyLevel == "L0":
		c.Status, c.Phase, c.NextWakeAt = "waiting_human", c.deliveryPhase(), nil
	case c.mode.Acceptance.ObserveSeconds > 0 && !c.pin.Observed:
		c.observe(now)
	case c.mode.Acceptance.AutonomyLevel == "L2":
		c.close(now)
	default:
		c.Status, c.Phase, c.NextWakeAt = "awaiting_accept", c.deliveryPhase(), nil
	}
}

func judgePathMatches(pattern, file string) bool {
	glob, parts := strings.Split(pattern, "/"), strings.Split(file, "/")
	i, j, star, retry := 0, 0, -1, 0
	for j < len(parts) {
		if i < len(glob) {
			if glob[i] == "**" {
				star, retry = i, j
				i++
				continue
			}
			if match, _ := path.Match(glob[i], parts[j]); match {
				i++
				j++
				continue
			}
		}
		if star < 0 {
			return false
		}
		retry++
		i, j = star+1, retry
	}
	for i < len(glob) && glob[i] == "**" {
		i++
	}
	return i == len(glob)
}

func isJudgePath(patterns []string, file string) bool {
	for _, pattern := range patterns {
		if judgePathMatches(pattern, file) {
			return true
		}
	}
	return false
}
