package agentplatform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type caseOpenSeed struct {
	id, agent, role, scope, phase, protocol, gitRef string
	attempt                                         int
	scopes                                          *[]string
	root                                            string
	hop                                             int
}

type caseOpenKey struct{}

func (s *Server) runCaseReconciler(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		if err := s.reconcileCases(ctx); err != nil && ctx.Err() == nil {
			log.Print("case reconciler could not process its queue")
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-s.messages.caseWake:
		}
	}
}

func (s *Server) reconcileCases(ctx context.Context) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	rows, err := s.messages.pg.Query(ctx, `SELECT id FROM aib_cases
WHERE (status IN ('open','ready','verifying','observing') AND next_wake_at<=$1) OR status='running'
ORDER BY next_wake_at NULLS LAST,id`, s.now().UTC())
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	var result error
	for _, id := range ids {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err = s.reconcileCase(ctx, id); err != nil {
			result = errors.Join(result, err)
		}
	}
	return result
}

func (s *Server) reconcileCase(ctx context.Context, id string) error {
	s.authFence.RLock()
	defer s.authFence.RUnlock()
	db, now := s.messages.pg, s.now().UTC()
	c, err := loadCase(ctx, db, id, false)
	if err != nil {
		return err
	}
	if c.Status == "running" {
		rec := s.caseAttemptSession(c)
		if rec != nil && c.BaseCommit == "" && rec.CaseBaseCommit != "" {
			c.BaseCommit = rec.CaseBaseCommit
			if err = saveCase(ctx, db, &c, now); err != nil {
				return err
			}
		}
		if c.leaseUntil == nil {
			return s.failCaseAttempt(ctx, c, "Missing attempt lease.", now)
		}
		if !c.leaseUntil.After(now) {
			return s.failCaseAttempt(ctx, c, "Attempt lease expired before a report.", now)
		}
		if rec == nil {
			if c.LatestSessionID != "" {
				return s.failCaseAttempt(ctx, c, "Attempt session is missing.", now)
			}
			return s.dispatchCaseAttempt(ctx, c, now)
		}
		if c.LatestSessionID != rec.Session.ID {
			if err = s.recordCaseAttempt(ctx, &c, rec.Session, now); err != nil {
				return err
			}
		}
		if rec.Session.ArchivedAt != nil || rec.WorktreeCleaned || terminal(rec.Session.Status) {
			reason := rec.Session.Error
			if reason == "" {
				reason = "Attempt ended before reporting."
			}
			return s.failCaseAttempt(ctx, c, reason, now)
		}
		if rec.Session.Status == "idle" && len(rec.Inbox) == 0 {
			return s.failCaseAttempt(ctx, c, "Attempt returned idle without aib case report.", now)
		}
		return nil
	}
	if c.NextWakeAt == nil || c.NextWakeAt.After(now) {
		return nil
	}
	switch c.Status {
	case "observing":
		c.pin.Observed = true
		if c.pin.Accepted || c.mode.Acceptance.AutonomyLevel == "L2" {
			c.close(now)
		} else {
			c.Status, c.NextWakeAt = "awaiting_accept", nil
			c.Phase = c.deliveryPhase()
		}
		err = s.updateCaseEvent(ctx, &c, "observation_complete", "Observation window passed.", nil, now)
		if err == nil && c.Status == "closed" {
			err = s.caseSessionNotice(ctx, c, "case_completed")
		}
		return err
	case "verifying":
		return s.reconcileCaseScript(ctx, c, false, now)
	case "open", "ready":
		if c.Phase == "snapshot" {
			return s.reconcileCaseScript(ctx, c, true, now)
		}
	default:
		return nil
	}
	if c.Phase == "contract" && !c.pin.ContractApproved {
		c.Status, c.NextWakeAt = "waiting_human", nil
		return s.updateCaseEvent(ctx, &c, "contract_approval", "Approve the contract before implementation.", nil, now)
	}
	due := c.wakeTime(now)
	if due.After(now) {
		c.NextWakeAt = &due
		return saveCase(ctx, db, &c, now)
	}
	token, err := newID("lease_")
	if err != nil {
		return err
	}
	until := now.Add(seconds(c.mode.Execution.AttemptLeaseSeconds))
	c.AttemptSeq++
	c.Status, c.LatestSessionID, c.NextWakeAt, c.leaseToken, c.leaseUntil = "running", "", nil, token, &until
	c.wakeHistory = append(c.wakeHistory, now)
	if err = s.updateCaseEvent(ctx, &c, "attempt_claimed", "Attempt lease claimed.", map[string]any{"attempt": c.AttemptSeq}, now); err != nil {
		return err
	}
	return s.dispatchCaseAttempt(ctx, c, now)
}

func (s *Server) updateCaseEvent(ctx context.Context, c *Case, kind, summary string, payload any, now time.Time) error {
	return pgx.BeginFunc(ctx, s.messages.pg, func(tx pgx.Tx) error {
		if err := saveCase(ctx, tx, c, now); err != nil {
			return err
		}
		return appendCaseEvent(ctx, tx, *c, kind, summary, "", "", payload, now)
	})
}

func (s *Server) caseAttemptSession(c Case) *sessionRecord {
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	for _, rec := range s.store.state.Sessions {
		if rec.Session.CaseID == c.ID && rec.Session.CaseAttempt == c.AttemptSeq {
			copy := *rec
			return &copy
		}
	}
	return nil
}

func (s *Server) dispatchCaseAttempt(ctx context.Context, c Case, now time.Time) error {
	session, err := s.openCaseSession(ctx, c, c.OwnerID, false)
	if err != nil {
		return s.failCaseAttempt(ctx, c, err.Error(), now)
	}
	return s.recordCaseAttempt(ctx, &c, session, now)
}

func (s *Server) recordCaseAttempt(ctx context.Context, c *Case, session Session, now time.Time) error {
	c.LatestSessionID = session.ID
	return pgx.BeginFunc(ctx, s.messages.pg, func(tx pgx.Tx) error {
		if err := saveCase(ctx, tx, c, now); err != nil {
			return err
		}
		if err := linkCaseSession(ctx, tx, *c, session.ID, now); err != nil {
			return err
		}
		return appendCaseEvent(ctx, tx, *c, "attempt_started", "Attempt session opened.", "", "",
			map[string]any{"sessionId": session.ID, "attempt": c.AttemptSeq, "role": session.CaseRole}, now)
	})
}

func (s *Server) failCaseAttempt(ctx context.Context, c Case, reason string, now time.Time) error {
	sessionID := c.LatestSessionID
	if sessionID == "" {
		if rec := s.caseAttemptSession(c); rec != nil {
			sessionID = rec.Session.ID
		}
	}
	c.pin.Reason = reason
	c.ready(c.Phase, now)
	if c.AttemptSeq >= c.mode.Execution.MaxAttempts+c.pin.AttemptAllowance {
		c.Status, c.NextWakeAt = "waiting_human", nil
	}
	if err := s.updateCaseEvent(ctx, &c, "attempt_failed", reason, map[string]any{"attempt": c.AttemptSeq, "sessionId": sessionID}, now); err != nil {
		return err
	}
	return s.retireCaseSession(sessionID, false)
}

func (s *Server) retireCaseSession(id string, keepBranch bool) error {
	if id == "" {
		return nil
	}
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	old := s.store.state.Sessions[id]
	if old == nil || old.Session.ArchivedAt != nil {
		return nil
	}
	next, err := cloneState(s.store.state)
	if err != nil {
		return err
	}
	rec := next.Sessions[id]
	if keepBranch {
		rec.KeepCaseBranch = true
	}
	if err = s.archiveResidentSession(&next, rec); err != nil {
		return err
	}
	return s.saveRuntimeState(next)
}

func (s *Server) openCaseSession(ctx context.Context, c Case, user string, interactive bool) (Session, error) {
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	if interactive {
		if err := s.ensureCaseSessionEventsLoaded(ctx, c.LatestSessionID); err != nil {
			return Session{}, err
		}
	}
	next, err := cloneState(s.store.state)
	if err != nil {
		return Session{}, err
	}
	st := &next
	a := st.ResidentAgents[c.AgentID]
	if !interactive && c.AgentID != "" && (a == nil || !a.Enabled || residentAccess(st, a, a.OwnerID, true) != nil) {
		return Session{}, problem(409, "DUTY_UNAVAILABLE", "The owning resident agent is unavailable.")
	}
	if c.Scope == "system" && !isSiteAdmin(st, user) || c.Scope == "project" && !editable(projectRole(st, user, c.ProjectID)) ||
		c.Scope == "personal" && c.OwnerID != user || st.Users[user] == nil {
		return Session{}, messageForbidden()
	}
	request, _ := http.NewRequest("POST", "/api/v1/sessions", nil)
	withActor(request, principal{UserID: user})
	target := c.pin.Target
	parent := st.Sessions[c.OriginRef]
	if a != nil && c.OriginKind != "session" {
		parent = st.Sessions[a.ActiveSessionID]
		if !interactive || c.CandidateBranch == "" {
			if a.MachineID != "" {
				target.MachineID = a.MachineID
			}
			if a.Cwd != "" {
				target.Cwd = a.Cwd
			}
		}
		if a.HarnessID != "" {
			target.HarnessID = a.HarnessID
		}
		target.ModelID, target.ConfigOptions = a.ModelID, a.ConfigOptions
	}
	seed := caseOpenSeed{id: c.ID, agent: c.AgentID, scope: c.Scope, phase: c.Phase, protocol: c.Protocol, root: c.pin.RootEvent, hop: c.pin.Hop}
	if interactive {
		seed.root, seed.hop = "", 0
		seed.phase, seed.protocol = "", ""
	} else {
		seed.attempt, seed.role = c.AttemptSeq, "worker"
		scopes := c.pin.Scopes
		if scopes == nil {
			scopes = automationScopePointer(eventAutomationScopes(nil, nil))
		}
		seed.scopes = scopes
		if c.Phase == "review" {
			seed.role = "reviewer"
			target.HarnessID, target.ModelID = c.mode.Acceptance.ReviewerHarnessID, c.mode.Acceptance.ReviewerModelID
			target.ConfigOptions = nil
		}
	}
	prompt := casePrompt(c, interactive)
	if interactive {
		if latest := st.Sessions[c.LatestSessionID]; latest != nil {
			prompt += "\n" + handoffPrompt(latest, 0)
		}
	}
	if target.HarnessID == "" {
		if p := st.Projects[c.ProjectID]; p != nil {
			target.HarnessID = p.Project.DefaultHarnessID
		}
	}
	if target.MachineID == "" || target.Cwd == "" || target.HarnessID == "" {
		for _, candidate := range s.runtimeTargets(st, request, c.ProjectID) {
			if target.MachineID != "" && target.MachineID != candidate.MachineID {
				continue
			}
			for _, h := range candidate.Harnesses {
				if !h.Available || !h.Capabilities.Prompt || target.HarnessID != "" && target.HarnessID != h.ID {
					continue
				}
				target.MachineID, target.HarnessID = candidate.MachineID, h.ID
				if target.Cwd == "" {
					target.Cwd = candidate.Cwd
				}
				break
			}
			if target.MachineID == candidate.MachineID && target.HarnessID != "" && target.Cwd != "" {
				break
			}
		}
	}
	m := st.Machines[target.MachineID]
	if m == nil || !m.Machine.AIBRuntime || target.Cwd == "" || target.HarnessID == "" {
		return Session{}, problem(422, "CASE_TARGET_UNAVAILABLE", "Configure an online runtime-capable Node, workspace and Harness.")
	}
	if err := s.executionScope(st, user, target.MachineID, c.ProjectID, target.Cwd, true); err != nil {
		return Session{}, err
	}
	if seed.role == "reviewer" && target.HarnessID == "codex" && m.Machine.SessionConfig {
		target.ConfigOptions = map[string]string{"permission_mode": "read_only"}
	}
	worktree := c.Protocol == softwareProtocol || c.CandidateBranch != "" || c.CandidateCommit != "" ||
		!interactive && (c.OriginKind == "session" || c.Phase != "diagnose")
	if !interactive && !worktree {
		// Signal-driven diagnostics may target a directory inside a checkout.
		// Only use a worktree when the target itself is a known Git workspace.
		w := workspaceAtPath(st, user, target.MachineID, c.ProjectID, target.Cwd, false)
		worktree = w != nil && w.Workspace.HasGit
	}
	if worktree {
		seed.gitRef = c.BaseCommit
		if c.CandidateBranch != "" && (c.CandidateCommit == "" || len(c.pin.Repos) > 1) {
			seed.gitRef = "refs/heads/" + c.CandidateBranch
		} else if c.CandidateCommit != "" {
			seed.gitRef = c.CandidateCommit
		}
	}
	ifGit := worktree && seed.role != "reviewer" && m.Machine.WorktreeIfGit && seed.gitRef == ""
	request = request.WithContext(context.WithValue(request.Context(), caseOpenKey{}, seed))
	request = request.WithContext(context.WithValue(request.Context(), unattendedWorktreeKey{}, ifGit))
	input := map[string]any{"machineId": target.MachineID, "projectId": c.ProjectID, "cwd": target.Cwd, "harnessId": target.HarnessID,
		"modelId": target.ModelID, "configOptions": target.ConfigOptions, "title": c.Title, "autoApprove": false, "worktree": worktree}
	raw, err := json.Marshal(input)
	if err != nil {
		return Session{}, err
	}
	_, response, err := s.openSessionWithParent(st, request, raw, parent)
	if err != nil {
		return Session{}, err
	}
	rec := st.Sessions[response.(Session).ID]
	if interactive {
		rec.ResidentHandoff = prompt
		if err = s.systemEvent(rec, "notice", prompt, map[string]any{"kind": "case_takeover", "caseId": c.ID}); err != nil {
			return Session{}, err
		}
	} else if !terminal(rec.Session.Status) {
		if _, _, err = s.appendInbox(st, rec, InboxEnvelope{Kind: "user", Source: "case", Text: prompt, AutomationScopes: seed.scopes}); err != nil {
			return Session{}, err
		}
	}
	if err = s.saveRuntimeState(next); err != nil {
		return Session{}, err
	}
	return rec.Session, nil
}

func casePrompt(c Case, interactive bool) string {
	data := map[string]any{"caseId": c.ID, "protocol": c.Protocol, "phase": c.Phase, "title": c.Title, "summary": c.Summary,
		"objective": c.mode.Objective, "occurrences": c.Occurrences, "snapshotRunId": c.SnapshotRunID, "snapshot": c.pin.SnapshotSummary, "snapshotEvidence": c.pin.SnapshotEvidence,
		"lastReport": c.LatestReport, "lastFailure": c.pin.Reason, "humanNote": c.pin.Note, "operationalEnvelope": c.mode.Acceptance.OperationalEnvelope,
		"gateCommand": c.mode.Acceptance.GateCommand, "baseCommit": c.BaseCommit, "candidateBranch": c.CandidateBranch, "candidateCommit": c.CandidateCommit,
		"judgePaths": c.mode.Acceptance.JudgePaths}
	raw, _ := json.Marshal(data)
	prompt := "<case_context>\n" + string(raw) + "\n</case_context>"
	if !interactive {
		prompt += "\nComplete the current phase and call aib case report with the structured outcome before ending this turn. Read case timeline evidence with aib case show."
		if c.Phase == "review" {
			prompt += " Review from the isolated worktree without editing it. Give concrete reproductions for correctness, security, contract violations or regressions."
		}
	}
	if c.pin.HandoffContext != "" {
		prompt += "\n" + c.pin.HandoffContext
	}
	return prompt
}

func (s *Server) reconcileCaseScript(ctx context.Context, c Case, snapshot bool, now time.Time) error {
	id, scriptID, kind := c.VerifyRunID, c.mode.Acceptance.VerifyScriptID, "verify"
	if snapshot {
		id, scriptID, kind = c.SnapshotRunID, c.mode.Execution.SnapshotScriptID, "snapshot"
	}
	if id == "" {
		if scriptID == "" {
			return s.finishCaseScript(ctx, c, snapshot, ScriptRun{Status: "succeeded"}, now)
		}
		var canceled scriptCanceledRuns
		err := pgx.BeginFunc(ctx, s.messages.pg, func(tx pgx.Tx) error {
			d, err := loadScript(ctx, tx, scriptID, true)
			if err != nil {
				return err
			}
			if d.Scope != c.Scope || d.ProjectID != c.ProjectID || c.Scope == "personal" && d.OwnerID != c.OwnerID {
				return messageForbidden()
			}
			if !snapshot && (d.ID != c.pin.ScriptID || d.Version != c.pin.ScriptVersion) {
				return problem(409, "JUDGE_CHANGED", "The pinned verification script version is no longer current.")
			}
			raw, err := json.Marshal(map[string]any{"caseId": c.ID, "phase": c.Phase, "occurrences": c.Occurrences, "baseCommit": c.BaseCommit, "candidateCommit": c.CandidateCommit})
			if err != nil {
				return err
			}
			origin := scriptRunOrigin{user: c.OwnerID, kind: "case", rootEvent: c.pin.RootEvent, hop: c.pin.Hop}
			if c.pin.Scopes != nil {
				origin.scopes = *c.pin.Scopes
			}
			run, err := s.enqueueScript(ctx, tx, d, scriptRunInput{Input: raw}, origin, "", "", &canceled)
			if err != nil {
				return err
			}
			if snapshot {
				c.SnapshotRunID = run.ID
			} else {
				c.VerifyRunID = run.ID
			}
			if err = saveCase(ctx, tx, &c, now); err != nil {
				return err
			}
			return appendCaseEvent(ctx, tx, c, kind+"_started", "Managed script queued.", "", "", map[string]any{"runId": run.ID, "version": run.ScriptVersion}, now)
		})
		if err != nil {
			var api *apiError
			if errors.As(err, &api) && api.status < 500 {
				return s.finishCaseScript(ctx, c, snapshot, ScriptRun{Status: "failed", ErrorMessage: api.message}, now)
			}
			return err
		}
		s.store.mu.Lock()
		canceled.emit(s)
		s.store.mu.Unlock()
		s.scripts.signal()
		return nil
	}
	run, err := loadScriptRun(ctx, s.messages.pg, id, false)
	if err != nil {
		return err
	}
	if !scriptDone(run.Status) {
		if !snapshot || now.Before(run.CreatedAt.Add(10*time.Second)) {
			return nil
		}
		var canceled scriptCanceledRuns
		err = pgx.BeginFunc(ctx, s.messages.pg, func(tx pgx.Tx) error {
			return s.cancelScripts(ctx, tx, &canceled, "id=$2", "canceled", run.ID)
		})
		if err != nil {
			return err
		}
		s.scripts.signal()
		run.Status, run.ErrorMessage = "timed_out", "Snapshot exceeded its ten-second first-response window."
	}
	return s.finishCaseScript(ctx, c, snapshot, run, now)
}

func (s *Server) finishCaseScript(ctx context.Context, c Case, snapshot bool, run ScriptRun, now time.Time) error {
	summary := strings.TrimSpace(strings.Join([]string{run.Status, run.ErrorMessage}, " "))
	kind := "verify_finished"
	downgrade := false
	if snapshot {
		kind = "snapshot_finished"
		c.pin.SnapshotSummary = summary
		if run.ID != "" {
			err := s.messages.pg.QueryRow(ctx, `SELECT coalesce(string_agg(chunk,'' ORDER BY seq),'') FROM (
SELECT seq,left(chunk,2000) AS chunk FROM aib_script_run_logs
WHERE run_id=$1 AND stream='stdout' ORDER BY seq DESC LIMIT 3) recent`, run.ID).Scan(&c.pin.SnapshotEvidence)
			if err != nil {
				return err
			}
			c.pin.SnapshotEvidence, _ = truncateUTF8Bytes(strings.TrimSpace(c.pin.SnapshotEvidence), 4000)
		}
		c.ready("diagnose", now)
	} else {
		c.pin.VerifySummary = summary
		if run.Status == "succeeded" {
			c.acceptanceReady(now)
		} else {
			allowance := c.pin.AttemptAllowance
			c.reopen(now)
			c.pin.AttemptAllowance, c.pin.VerifySummary = allowance, summary
			c.pin.Reason = "Pinned verification failed: " + summary
			if c.mode.Acceptance.AutonomyLevel == "L2" {
				c.mode.Acceptance.AutonomyLevel = "L1"
				downgrade = true
			}
			if c.AttemptSeq >= c.mode.Execution.MaxAttempts+allowance {
				c.Status, c.NextWakeAt = "waiting_human", nil
			}
		}
	}
	if err := s.updateCaseEvent(ctx, &c, kind, summary, map[string]any{"runId": run.ID, "status": run.Status, "scriptVersion": run.ScriptVersion, "snapshotEvidence": c.pin.SnapshotEvidence}, now); err != nil {
		return err
	}
	if downgrade {
		return s.lowerDutyAutonomy(c)
	}
	if c.Status == "closed" {
		return s.caseSessionNotice(ctx, c, "case_completed")
	}
	return nil
}

func (s *Server) runCaseFallbacks(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		if err := s.sendDueCaseAlerts(ctx); err != nil && ctx.Err() == nil {
			log.Print("case fallback alert delivery will retry")
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (s *Server) sendDueCaseAlerts(ctx context.Context) error {
	db, now := s.messages.pg, s.now().UTC()
	rows, err := db.Query(ctx, `SELECT `+caseFields+` FROM aib_cases
WHERE fallback_due_at<=$1 AND fallback_sent_at IS NULL AND status NOT IN ('closed','awaiting_accept','observing')
AND NOT coalesce((judge_pin->>'incidentReport')::boolean,false) ORDER BY fallback_due_at,id`, now)
	if err != nil {
		return err
	}
	items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Case, error) { return scanCase(row) })
	if err != nil {
		return err
	}
	var result error
	for _, c := range items {
		if err = s.sendCaseAlert(ctx, c); err != nil {
			result = errors.Join(result, err)
		}
	}
	return result
}

func (s *Server) caseAlertChannel(ctx context.Context, c Case) (Case, MessageChannel, error) {
	s.authFence.RLock()
	defer s.authFence.RUnlock()
	row, err := loadCase(ctx, s.messages.pg, c.ID, false)
	if err != nil {
		return row, MessageChannel{}, err
	}
	if row.ReopenCount != c.ReopenCount || row.FallbackSentAt != nil || row.pin.IncidentReport ||
		row.fallbackDueAt == nil || row.fallbackDueAt.After(s.now()) || row.Status == "closed" || row.Status == "awaiting_accept" || row.Status == "observing" {
		return row, MessageChannel{}, nil
	}
	ch, err := loadMessageChannel(ctx, s.messages.pg, row.mode.Execution.FallbackChannelID, false)
	if err != nil {
		return row, ch, err
	}
	if row.Scope != ch.Scope || row.ProjectID != ch.ProjectID || row.Scope == "personal" && row.OwnerID != ch.OwnerID {
		return row, ch, messageForbidden()
	}
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	a := moduleIdentity{userID: row.OwnerID}
	if !editable(a.messageRole(&s.store.state, ch.Scope, ch.OwnerID, ch.ProjectID)) {
		return row, ch, messageForbidden()
	}
	return row, ch, nil
}

func (s *Server) sendCaseAlert(ctx context.Context, c Case) error {
	c, ch, err := s.caseAlertChannel(ctx, c)
	if err != nil || ch.ID == "" {
		return err
	}
	snapshot := c.pin.SnapshotSummary
	if snapshot == "" {
		snapshot = "not configured"
		if c.mode.Execution.SnapshotScriptID != "" {
			snapshot = "pending"
		}
	}
	text := fmt.Sprintf("%s\nCase %s · %d occurrences\nSnapshot: %s", c.Title, c.ID, c.Occurrences, snapshot)
	key := fmt.Sprintf("case_alert_%s_%d", c.ID, c.ReopenCount)
	if _, err = s.sendChannel(ctx, ch, channelMessage{Title: c.Title, Text: text, caseID: c.ID, sessionID: c.LatestSessionID}, key); err != nil {
		return err
	}
	now := s.now().UTC()
	return pgx.BeginFunc(ctx, s.messages.pg, func(tx pgx.Tx) error {
		row, err := loadCase(ctx, tx, c.ID, true)
		if err != nil {
			return err
		}
		if row.ReopenCount != c.ReopenCount || row.FallbackSentAt != nil {
			return nil
		}
		row.FallbackSentAt = &now
		if err = saveCase(ctx, tx, &row, now); err != nil {
			return err
		}
		return appendCaseEvent(ctx, tx, row, "fallback_sent", text, "", "", map[string]any{"channelId": ch.ID}, now)
	})
}
