package agentplatform

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

func owningResidentAgent(st *state, rec *sessionRecord) *ResidentAgentRecord {
	seen := map[string]bool{}
	for rec != nil && !seen[rec.Session.ID] {
		seen[rec.Session.ID] = true
		id := rec.Session.ResidentAgentID
		if rec.CaseAgentID != "" {
			id = rec.CaseAgentID
		}
		if a := st.ResidentAgents[id]; a != nil {
			return a
		}
		rec = st.Sessions[rec.Session.ParentSessionID]
	}
	return nil
}

func caseTargetPin(st *state, a *ResidentAgentRecord, origin *sessionRecord) caseJudgePin {
	p := caseJudgePin{}
	if origin != nil {
		p.Target = origin.Session
		if origin.WorktreeSourceCwd != "" {
			p.Target.Cwd = origin.WorktreeSourceCwd
		}
		p.Scopes, p.RootEvent, p.Hop = origin.AutomationScopes, origin.AutoRootEventID, origin.AutoHopCount
		if w := workspaceByID(st, origin.Session.WorkspaceID); w != nil {
			p.WorkspaceID, p.Repos = w.Workspace.ID, w.Workspace.Repos
		}
	}
	if a != nil {
		if origin == nil {
			p.Target = Session{MachineID: a.MachineID, Cwd: a.Cwd, HarnessID: a.HarnessID, ModelID: a.ModelID, ConfigOptions: a.ConfigOptions}
		}
		if p.WorkspaceID == "" {
			if w := workspaceAtPath(st, a.OwnerID, p.Target.MachineID, a.ProjectID, p.Target.Cwd, true); w != nil {
				p.WorkspaceID, p.Repos = w.Workspace.ID, w.Workspace.Repos
			}
		}
	}
	return p
}

func (s *Server) pinCaseJudge(ctx context.Context, tx pgx.Tx, c *Case) error {
	if id := c.mode.Acceptance.VerifyScriptID; id != "" {
		script, err := loadScript(ctx, tx, id, false)
		if err != nil {
			return err
		}
		if script.Scope != c.Scope || script.ProjectID != c.ProjectID || script.Scope == "personal" && script.OwnerID != c.OwnerID {
			return messageForbidden()
		}
		c.pin.ScriptID, c.pin.ScriptVersion = id, script.Version
	}
	c.BaseCommit = caseJudgeBase(c.pin)
	return nil
}

// The event receipt and occurrence are committed together. The key lock also
// serializes creation when there is no existing case row to lock.
func (s *Server) intakeCase(ctx context.Context, d EventDelivery, e PlatformEvent, a *ResidentAgentRecord, pin caseJudgePin, linkedID, channel, original string) (Case, error) {
	now := s.now().UTC()
	var c Case
	db := s.messages.pg
	downgrade := false
	err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		var err error
		if linkedID == "" && original != "" {
			err = tx.QueryRow(ctx, `SELECT c.id FROM aib_cases c
WHERE c.scope=$1 AND c.project_id=$2 AND c.agent_id=$3 AND ($1<>'personal' OR c.owner_id=$4)
AND (c.origin_ref=$5 OR EXISTS(SELECT 1 FROM aib_case_links l WHERE l.case_id=c.id AND l.kind='session' AND l.ref=$5))
ORDER BY (c.status<>'closed') DESC,c.updated_at DESC,c.id LIMIT 1`, a.Scope, a.ProjectID, a.ID, a.OwnerID, original).Scan(&linkedID)
			if err != nil && !isNoCase(err) {
				return err
			}
		}
		if linkedID != "" {
			c, err = loadCase(ctx, tx, linkedID, true)
			if err != nil {
				return err
			}
			if c.Scope != e.Scope || c.ProjectID != e.ProjectID || c.Scope == "personal" && c.OwnerID != a.OwnerID {
				return messageForbidden()
			}
		} else {
			key := caseActiveKey(*a.Mode, e)
			if original != "" {
				key = "frontdesk:" + original
			}
			lock := fmt.Sprintf("%s:%s:%s:%s", a.Scope, a.ProjectID, a.ID, key)
			if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", lock); err != nil {
				return err
			}
			c, err = scanCase(tx.QueryRow(ctx, `SELECT `+caseFields+` FROM aib_cases
WHERE scope=$1 AND project_id=$2 AND ($1<>'personal' OR owner_id=$3) AND agent_id=$4 AND active_key=$5
AND (status<>'closed' OR reopen_until>$6) ORDER BY (status<>'closed') DESC,closed_at DESC LIMIT 1 FOR UPDATE`, a.Scope, a.ProjectID, a.OwnerID, a.ID, key, now))
			if isNoCase(err) {
				c, err = newCase(a.Scope, a.ProjectID, a.OwnerID, *a.Mode, caseSignalTitle(e), now)
				if err != nil {
					return err
				}
				c.ActiveKey, c.AgentID, c.ModeVersion, c.Severity, c.Summary = key, a.ID, a.ModeVersion, e.Severity, e.Summary
				c.OriginKind, c.OriginRef = "signal", e.ID
				if original != "" {
					c.OriginKind, c.OriginRef = "frontdesk", original
				}
				c.pin = pin
				if err = s.pinCaseJudge(ctx, tx, &c); err != nil {
					return err
				}
				if err = insertCase(ctx, tx, c); err != nil {
					return err
				}
				if original != "" {
					if err = linkCaseSession(ctx, tx, c, original, now); err != nil {
						return err
					}
				}
				return s.finishCaseIntake(ctx, tx, c, d, e, channel, original, now)
			}
			if err != nil {
				return err
			}
		}
		var receipt bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_events WHERE subject_kind='case' AND subject_id=$1 AND event_type='case.signal' AND causation_id=$2)`, c.ID, e.ID).Scan(&receipt); err != nil {
			return err
		}
		if receipt {
			return finishDeliveryTx(ctx, tx, d, c.ID, now)
		}
		wasL2 := c.mode.Acceptance.AutonomyLevel == "L2"
		c.addOccurrence(e, now)
		downgrade = wasL2 && c.mode.Acceptance.AutonomyLevel == "L1"
		if err = saveCase(ctx, tx, &c, now); err != nil {
			return err
		}
		return s.finishCaseIntake(ctx, tx, c, d, e, channel, original, now)
	})
	if err == nil && downgrade {
		err = s.lowerDutyAutonomy(c)
	}
	if err == nil {
		s.messages.signalCases()
	}
	return c, err
}

func (s *Server) finishCaseIntake(ctx context.Context, tx pgx.Tx, c Case, d EventDelivery, e PlatformEvent, channel, original string, now time.Time) error {
	payload := map[string]any{"eventId": e.ID, "occurrences": c.Occurrences, "severity": c.Severity, "sourceId": e.SourceID, "evidence": e.Payload}
	if original != "" {
		payload["sessionId"] = original
	}
	if err := appendCaseEvent(ctx, tx, c, "signal", e.Summary, e.Sender, e.ID, payload, now); err != nil {
		return err
	}
	if channel != "" && d.ingressWSVerified && d.ingressAppID != "" {
		var payload struct {
			Meta struct {
				MessageID string `json:"messageId"`
				RootID    string `json:"rootId"`
				ThreadID  string `json:"threadId"`
			} `json:"ai_builder"`
		}
		if err := json.Unmarshal(e.Payload, &payload); err != nil {
			return err
		}
		for _, key := range []string{payload.Meta.MessageID, payload.Meta.RootID, payload.Meta.ThreadID} {
			if key == "" {
				continue
			}
			if _, err := tx.Exec(ctx, `INSERT INTO aib_conversation_links(channel_id,thread_key,session_id,app_id,created_at,route_target_id,case_id)
VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(channel_id,thread_key) DO UPDATE SET case_id=excluded.case_id
WHERE aib_conversation_links.case_id='' AND aib_conversation_links.app_id=excluded.app_id AND aib_conversation_links.session_id=excluded.session_id`,
				channel, key, original, d.ingressAppID, now, d.RouteTargetID, c.ID); err != nil {
				return err
			}
		}
	}
	return finishDeliveryTx(ctx, tx, d, c.ID, now)
}

func (s *Server) lowerDutyAutonomy(c Case) error {
	if c.AgentID == "" {
		return nil
	}
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	a := s.store.state.ResidentAgents[c.AgentID]
	if a == nil || a.ModeVersion != c.ModeVersion || a.Mode == nil || a.Mode.Acceptance.AutonomyLevel != "L2" {
		return nil
	}
	next, err := cloneState(s.store.state)
	if err != nil {
		return err
	}
	a = next.ResidentAgents[c.AgentID]
	a.Mode.Acceptance.AutonomyLevel = "L1"
	a.ModeVersion++
	a.UpdatedAt = s.now().UTC()
	copy := *a
	s.queueResidentMessageChange(&next, residentMessageChange{ID: a.ID + ":lower:" + strconv.FormatInt(a.ModeVersion, 10), DutyAgent: &copy, DutyAuthor: c.OwnerID})
	return s.saveRuntimeState(next)
}
