package sessions

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

type Ingest struct {
	Events           []contract.IncomingEvent `json:"events"`
	ExpectedSequence *int64                   `json:"expectedSequence,omitempty"`
}

type AppendResult struct {
	LastSeq, LastResultSeq int64
	Changes                contract.CommittedChanges
}

type proposedEvent struct {
	value contract.IncomingEvent
	hash  string
}

func prepareEvents(in Ingest) ([]proposedEvent, error) {
	if in.Events == nil || len(in.Events) > 128 || in.ExpectedSequence != nil && *in.ExpectedSequence < 0 {
		return nil, invalid("Invalid event batch or expected sequence.")
	}
	result := make([]proposedEvent, 0, len(in.Events))
	size := 0
	for _, e := range in.Events {
		e.Text = strings.Map(func(r rune) rune {
			if r != 0 && unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t' {
				return -1
			}
			return r
		}, e.Text)
		if !contract.EntityID(e.EventID).Valid() || !utf8.ValidString(e.Text) || strings.ContainsRune(e.Text, 0) || utf8.RuneCountInString(e.Text) > 100000 {
			return nil, invalid("Each event needs a valid eventId and bounded text.")
		}
		if e.CreatedAt != "" {
			if _, err := time.Parse(time.RFC3339Nano, e.CreatedAt); err != nil {
				return nil, invalid("Event createdAt must be RFC3339.")
			}
		}
		switch e.Type {
		case "status", "native_session", "capabilities", "context_usage", "permission_request", "permission_resolved",
			"worktree_ready", "worktree_not_needed", "error", "assistant_delta", "assistant_message", "tool_call", "tool_result", "user_message", "notice":
		default:
			return nil, invalid("Unknown session event type.")
		}
		b, err := json.Marshal(e)
		size += len(b)
		if err != nil || size > 2<<20 {
			return nil, invalid("Invalid or oversized event data.")
		}
		result = append(result, proposedEvent{e, digest(b)})
	}
	return result, nil
}

func (r *Repository) Append(ctx context.Context, node Node, id string, in Ingest, now time.Time) (AppendResult, error) {
	for _, e := range in.Events {
		if id, ok := e.Data["requestId"].(string); ok && (e.Type == "permission_request" || e.Type == "permission_resolved") && strings.HasPrefix(id, "devperm_") {
			return AppendResult{}, invalid("Device approvals are Controller events.")
		}
	}
	prepared, err := prepareEvents(in)
	if err != nil {
		return AppendResult{}, err
	}
	var result AppendResult
	err = pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		if err := authorizeNode(ctx, tx, node, true); err != nil {
			return err
		}
		s, err := readSession(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if err := checkExecution(s, node.Instance); err != nil {
			return err
		}
		if s.CaseExecution != nil {
			if err := checkCase(ctx, tx, s); err != nil {
				return err
			}
		}
		result, err = appendTx(ctx, tx, &s, prepared, in.ExpectedSequence, now)
		return err
	})
	if err != nil {
		return AppendResult{}, err
	}
	return result, nil
}

func persistedEventHash(ctx context.Context, tx pgx.Tx, session, id string) (string, bool, error) {
	var hash string
	err := tx.QueryRow(ctx, `SELECT payload_hash FROM aib_cp_session_events WHERE session_id=$1 AND event_id=$2
        UNION ALL SELECT payload_hash FROM aib_cp_session_receipts WHERE session_id=$1 AND kind='event' AND receipt_id=$2 LIMIT 1`, session, id).Scan(&hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	return hash, err == nil, err
}

func appendTx(ctx context.Context, tx pgx.Tx, s *Session, batch []proposedEvent, expected *int64, now time.Time) (AppendResult, error) {
	initial := s.LastSeq
	overview, dirty := false, false
	for _, candidate := range batch {
		hash, exists, err := persistedEventHash(ctx, tx, s.ID, candidate.value.EventID)
		if err != nil {
			return AppendResult{}, err
		}
		if exists {
			if hash != candidate.hash {
				return AppendResult{}, conflict("EVENT_CONFLICT", "An eventId was already used with different content.")
			}
			continue
		}
		if expected != nil && *expected != initial {
			return AppendResult{}, conflict("SEQUENCE_CONFLICT", "The session event sequence changed.")
		}
		e := candidate.value
		if e.CreatedAt == "" {
			e.CreatedAt = now.UTC().Format(time.RFC3339Nano)
		}
		priorStatus := s.Status
		changed, err := applyEvent(ctx, tx, s, e, now)
		if err != nil {
			return AppendResult{}, err
		}
		overview = overview || changed
		dirty = true
		if e.Type == "context_usage" {
			// This Node observation has a receipt and updates the aggregate;
			// the existing browser timeline contains only visible events.
			if _, err := tx.Exec(ctx, `INSERT INTO aib_cp_session_receipts(session_id,kind,receipt_id,payload_hash)
                VALUES($1,'event',$2,$3)`, s.ID, e.EventID, candidate.hash); err != nil {
				return AppendResult{}, err
			}
			continue
		}
		s.LastSeq++
		if isResult(e.Type) {
			s.LastResultSeq = s.LastSeq
		}
		event := contract.Event{IncomingEvent: e, Sequence: s.LastSeq, SessionID: s.ID}
		raw, err := json.Marshal(event)
		if err != nil {
			return AppendResult{}, err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO aib_cp_session_events(session_id,sequence,event_id,payload_hash,event_json)
            VALUES($1,$2,$3,$4,$5)`, s.ID, s.LastSeq, e.EventID, candidate.hash, pgutil.SanitizeJSONB(raw)); err != nil {
			return AppendResult{}, err
		}
		if err := projectMessageEvent(ctx, tx, *s, e, priorStatus, now); err != nil {
			return AppendResult{}, err
		}
	}
	if dirty {
		if err := saveSession(ctx, tx, *s, now); err != nil {
			return AppendResult{}, err
		}
	}
	out := AppendResult{LastSeq: s.LastSeq, LastResultSeq: s.LastResultSeq}
	if s.LastSeq > initial {
		out.Changes = append(out.Changes, contract.Change{Kind: "session_events", ID: contract.EntityID(s.ID),
			MachineID: contract.EntityID(s.execution().MachineID), FirstSequence: initial + 1, LastSequence: s.LastSeq})
	}
	if overview {
		out.Changes = append(out.Changes, sessionChanges(*s)...)
	}
	return out, nil
}

func isResult(kind string) bool {
	return kind == "assistant_delta" || kind == "assistant_message" || kind == "tool_result" || kind == "error"
}

func applyEvent(ctx context.Context, tx pgx.Tx, s *Session, e contract.IncomingEvent, now time.Time) (bool, error) {
	live := s.ArchivedAt == nil && !terminal(s.Status)
	switch e.Type {
	case "status":
		status, ok := e.Data["status"].(string)
		if !ok || !validStatus(status) {
			return false, invalid("A status event needs a valid data.status.")
		}
		if !live || s.Status == "closing" && !terminal(status) {
			return false, nil
		}
		if status == "closed" || status == "interrupted" || status == "error" || status == "idle" {
			var switching bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_session_account_switches
                WHERE session_id=$1 AND execution_epoch=$2 AND status='pending')`, s.ID, s.ExecutionEpoch).Scan(&switching); err != nil {
				return false, err
			}
			if switching {
				return false, nil
			}
		}
		if status == "running" {
			s.turnStarted = true
			var waiting bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_session_permissions WHERE session_id=$1)`, s.ID).Scan(&waiting); err != nil {
				return false, err
			}
			if waiting {
				status = "waiting_permission"
			}
		}
		// Delayed idle from opening must not end a prompt that the Node has not started.
		if status == "idle" && s.Status == "running" && !s.turnStarted {
			var pending bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_commands WHERE session_id=$1 AND kind='message'
                AND result IS NULL AND NOT retired)`, s.ID).Scan(&pending); err != nil {
				return false, err
			}
			if pending {
				return false, nil
			}
		}
		if status == "idle" || terminal(status) {
			s.turnStarted = false
		}
		if terminal(status) {
			if _, err := tx.Exec(ctx, `DELETE FROM aib_cp_session_permissions WHERE session_id=$1`, s.ID); err != nil {
				return false, err
			}
		}
		hibernated, _ := e.Data["hibernated"].(bool)
		hibernated = hibernated && status == "idle"
		changed := s.Status != status || s.Hibernated != hibernated
		s.Status, s.Hibernated = status, hibernated
		return changed, nil
	case "context_usage":
		var usage ContextUsage
		b, _ := json.Marshal(e.Data)
		if json.Unmarshal(b, &usage) != nil || usage.UsedTokens < 0 || usage.ContextWindow < 0 || usage.InputTokens < 0 ||
			usage.CachedTokens < 0 || usage.OutputTokens < 0 || usage.TotalTokens < 0 {
			return false, invalid("Context usage must contain nonnegative token counts.")
		}
		if !live {
			return false, nil
		}
		old := s.ContextUsage
		if old != nil && old.UsedTokens == usage.UsedTokens && old.ContextWindow == usage.ContextWindow && old.TotalTokens == usage.TotalTokens &&
			old.CachedTokens == usage.CachedTokens && old.InputTokens == usage.InputTokens && old.OutputTokens == usage.OutputTokens {
			return false, nil
		}
		usage.UpdatedAt = now
		s.ContextUsage = &usage
		return true, nil
	case "native_session":
		id, ok := e.Data["nativeSessionId"].(string)
		if !ok || strings.TrimSpace(id) == "" || len(id) > 4096 {
			return false, invalid("Invalid native session identity.")
		}
		if s.NativeSessionID != "" && s.NativeSessionID != id && !s.AllowNativeIDReset {
			return false, conflict("NATIVE_SESSION_CHANGED", "The native conversation identity cannot change.")
		}
		if !live {
			return false, nil
		}
		changed := s.NativeSessionID != id
		if !changed {
			s.PortableThrough = 0
		}
		s.NativeSessionID, s.AllowNativeIDReset, s.NeedsArchiveRestore = id, false, false
		return changed, nil
	case "capabilities":
		b, _ := json.Marshal(e.Data)
		var caps Capabilities
		if e.Data == nil || json.Unmarshal(b, &caps) != nil {
			return false, invalid("Invalid session capabilities.")
		}
		if !live {
			return false, nil
		}
		changed := s.Capabilities != caps
		s.Capabilities = caps
		return changed, nil
	case "permission_request", "permission_resolved":
		id, ok := e.Data["requestId"].(string)
		if !ok || !contract.EntityID(id).Valid() {
			return false, invalid("Invalid permission request identifier.")
		}
		if !live || s.Status == "closing" {
			return false, nil
		}
		if e.Type == "permission_request" {
			options, ok := e.Data["options"].([]any)
			if !ok || len(options) == 0 || len(options) > 32 {
				return false, invalid("Permission requests need 1..32 options.")
			}
			_, err := tx.Exec(ctx, `INSERT INTO aib_cp_session_permissions(session_id,request_id,record) VALUES($1,$2,$3)
                ON CONFLICT(session_id,request_id) DO UPDATE SET record=excluded.record`, s.ID, id, e.Data)
			if err != nil {
				return false, err
			}
			s.Status = "waiting_permission"
		} else {
			if _, err := tx.Exec(ctx, `DELETE FROM aib_cp_session_permissions WHERE session_id=$1 AND request_id=$2`, s.ID, id); err != nil {
				return false, err
			}
			var pending bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_session_permissions WHERE session_id=$1)`, s.ID).Scan(&pending); err != nil {
				return false, err
			}
			if !pending && s.Status == "waiting_permission" {
				s.Status = "running"
			}
		}
		return true, nil
	case "worktree_ready":
		cwd, cwdOK := e.Data["cwd"].(string)
		branch, branchOK := e.Data["branch"].(string)
		var os string
		if err := tx.QueryRow(ctx, `SELECT coalesce(record#>>'{machine,os}','') FROM aib_cp_machines WHERE id=$1`, s.execution().MachineID).Scan(&os); err != nil {
			return false, err
		}
		current, currentOK := contract.MachinePath(cwd, os == "windows")
		expected, expectedOK := contract.MachinePath(s.ExpectedWorktreePath, os == "windows")
		wantBranch := "aib/" + s.ID
		if s.CaseExecution != nil {
			wantBranch = "aib/case-" + s.CaseExecution.CaseID
			raw, err := json.Marshal(e.Data["caseExecution"])
			var execution CaseExecution
			if err != nil || json.Unmarshal(raw, &execution) != nil || execution != *s.CaseExecution {
				return false, staleCase()
			}
			base, _ := e.Data["baseCommit"].(string)
			if base == "" || s.CaseBaseCommit != "" && s.CaseBaseCommit != base {
				return false, invalid("Case worktree baseline missing or changed.")
			}
		}
		if !s.Worktree || !cwdOK || !branchOK || branch != wantBranch || !currentOK || !expectedOK || current != expected {
			return false, invalid("Invalid session worktree directory or branch.")
		}
		if !live {
			return false, nil
		}
		if base, _ := e.Data["baseCommit"].(string); s.CaseID != "" && s.CaseBaseCommit == "" && base != "" {
			if len(base) != 40 && len(base) != 64 || strings.IndexFunc(base, func(c rune) bool {
				return !strings.ContainsRune("0123456789abcdefABCDEF", c)
			}) >= 0 {
				return false, invalid("Invalid worktree base commit.")
			}
			s.CaseBaseCommit = base
		}
		s.Cwd, s.WorktreeBranch = cwd, branch
		return true, nil
	case "worktree_not_needed":
		if !live {
			return false, nil
		}
		if s.CaseExecution != nil || !s.Worktree || s.WorktreeBranch != "" {
			return false, invalid("Unexpected worktree result.")
		}
		s.Worktree = false
		return true, nil
	case "error":
		if live && s.Error != e.Text {
			s.Error = e.Text
			return true, nil
		}
	}
	return false, nil
}

// RecordNoticeTx appends a Controller-authored timeline event in the caller's transaction.
func (r *Repository) RecordNoticeTx(ctx context.Context, tx pgx.Tx, session, event, text string, data map[string]any, now time.Time) (contract.CommittedChanges, error) {
	s, err := readSession(ctx, tx, session, true)
	if err != nil {
		return nil, err
	}
	if s.ArchivedAt != nil {
		return nil, nil
	}
	batch, err := prepareEvents(Ingest{Events: []contract.IncomingEvent{{EventID: event, Type: "notice", Text: text, Data: data}}})
	if err != nil {
		return nil, err
	}
	out, err := appendTx(ctx, tx, &s, batch, nil, now)
	return out.Changes, err
}
