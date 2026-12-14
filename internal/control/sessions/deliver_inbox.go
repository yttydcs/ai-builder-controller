package sessions

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

func (r *Repository) ReadyInboxSessions(ctx context.Context, limit int) ([]string, error) {
	rows, err := r.pool.Query(ctx, `SELECT s.id FROM aib_cp_sessions s WHERE s.status='idle' AND s.archived_at IS NULL
 AND EXISTS(SELECT 1 FROM aib_cp_session_inbox i WHERE i.session_id=s.id AND i.command_id IS NULL)
 ORDER BY s.updated_at,s.id LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

const InboxBatchLimit = 16

type PrepareInboxMessage func(context.Context, Session, InboxEntry, time.Time) (PreparedMessage, error)
type CombineInboxMessages func([]InboxEntry, []PreparedMessage) (PreparedMessage, error)
type ResolveInboxWake func(context.Context, Session) (target Instance, endpoint string, cluster bool, ready bool, err error)

// WakeHibernatedInbox resumes a hibernated idle session that has undelivered
// inbox entries so the next delivery pass can dispatch them once open succeeds.
// The bool return indicates whether the session was hibernated (handled or deferred).
func (r *Repository) WakeHibernatedInbox(ctx context.Context, id string, resolve ResolveInboxWake, now time.Time) (bool, contract.CommittedChanges, error) {
	initial, err := readSession(ctx, r.pool, id, false)
	if err != nil {
		var prob *contract.Problem
		if errors.As(err, &prob) && prob.Code == "NOT_FOUND" {
			return false, nil, nil
		}
		return false, nil, err
	}
	if initial.Status != "idle" || !initial.Hibernated || initial.ArchivedAt != nil || initial.CaseExecution != nil {
		return false, nil, nil
	}
	var hasPending bool
	if err := r.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_session_inbox WHERE session_id=$1 AND command_id IS NULL)`, id).Scan(&hasPending); err != nil {
		return true, nil, err
	}
	if !hasPending {
		return true, nil, nil
	}
	target, endpoint, cluster, ready, err := resolve(ctx, initial)
	if err != nil || !ready {
		return true, nil, err
	}
	if !cluster && (initial.NativeSessionID == "" || !initial.Capabilities.Resume) {
		return true, nil, nil
	}
	var changes contract.CommittedChanges
	err = pgutil.WithTransaction(ctx, r.pool, func(ctx context.Context, tx pgx.Tx) error {
		if initial.ProjectID != "" {
			var role string
			if err := tx.QueryRow(ctx, `SELECT role FROM aib_cp_project_members WHERE project_id=$1 AND user_id=$2 FOR SHARE`, initial.ProjectID, initial.OwnerID).Scan(&role); err != nil {
				return missingRow(err)
			}
			if role == "viewer" {
				return nil
			}
		}
		var pending bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_session_inbox WHERE session_id=$1 AND command_id IS NULL)`, id).Scan(&pending); err != nil || !pending {
			return err
		}
		if cluster {
			_, committed, err := r.reopenClusterSessionTx(ctx, tx, initial, endpoint, now)
			changes = committed
			return err
		}
		payload, err := resumeOpenPayloadTx(ctx, tx, initial)
		if err != nil {
			return err
		}
		_, committed, err := r.ResumeTx(ctx, tx, Resume{
			SessionID:       initial.ID,
			OwnerID:         initial.OwnerID,
			ExpectedEpoch:   initial.ExecutionEpoch,
			Target:          target,
			OpenPayload:     payload,
			RuntimeEndpoint: endpoint,
		}, now)
		changes = committed
		return err
	})
	return true, changes, err
}

func resumeOpenPayloadTx(ctx context.Context, tx pgx.Tx, s Session) (map[string]any, error) {
	var raw map[string]any
	err := tx.QueryRow(ctx, `SELECT record#>'{command,payload}' FROM aib_cp_commands WHERE session_id=$1 AND kind='open' ORDER BY ord DESC LIMIT 1`, s.ID).Scan(&raw)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	payload := make(map[string]any, len(raw)+8)
	for k, v := range raw {
		payload[k] = v
	}
	for _, staleKey := range []string{"worktree", "worktreeIfGit", "uncommittedPatch", "sessionToken", "runtimeEndpoint", "gitCredential", "gitCredentials", "repoManifest"} {
		delete(payload, staleKey)
	}
	payload["harnessId"] = s.HarnessID
	payload["cwd"] = s.Cwd
	payload["autoApprove"] = s.AutoApprove
	payload["suppressReplay"] = true
	if s.Title != "" {
		payload["title"] = s.Title
	}
	if s.ProjectID != "" {
		payload["projectId"] = s.ProjectID
	}
	if s.ModelID != "" {
		payload["modelId"] = s.ModelID
	}
	if len(s.ConfigOptions) > 0 {
		payload["configOptions"] = s.ConfigOptions
	}
	return payload, nil
}

func (r *Repository) DeliverInbox(ctx context.Context, id string, expected []string, now time.Time, prepare PrepareInboxMessage, combine CombineInboxMessages) (contract.CommittedChanges, error) {
	var changes contract.CommittedChanges
	err := pgutil.WithTransaction(ctx, r.pool, func(ctx context.Context, tx pgx.Tx) error {
		initial, err := readSession(ctx, tx, id, false)
		if err != nil {
			return err
		}
		if initial.Status != "idle" || initial.Hibernated {
			return nil
		}
		var role string
		if initial.ProjectID != "" {
			if err := tx.QueryRow(ctx, `SELECT role FROM aib_cp_project_members WHERE project_id=$1 AND user_id=$2 FOR SHARE`, initial.ProjectID, initial.OwnerID).Scan(&role); err != nil {
				return missingRow(err)
			}
			if role == "viewer" {
				return nil
			}
		}
		// Authorization precedes the machine and session locks, as it does
		// in HTTP submission. Revoking a share must not race its delivery.
		shared, err := inboxShares(ctx, tx, id, expected, now)
		if err != nil {
			return err
		}
		target := initial.Target()
		if err := lockInstance(ctx, tx, target); err != nil {
			return err
		}
		s, err := readSession(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if s.Status != "idle" || s.Hibernated || s.ArchivedAt != nil {
			return nil
		}
		if err := checkExecution(s, target); err != nil {
			return err
		}
		if s.WorkerMachineID != "" {
			reclaiming, err := clusterReclaimPending(ctx, tx, s.ID)
			if err != nil || reclaiming {
				return err
			}
		}
		rows, err := tx.Query(ctx, `SELECT record FROM aib_cp_session_inbox WHERE session_id=$1 AND command_id IS NULL ORDER BY ord LIMIT $2 FOR UPDATE`, id, len(expected))
		if err != nil {
			return err
		}
		entries, err := pgx.CollectRows(rows, pgx.RowTo[InboxEntry])
		if err != nil || len(entries) == 0 {
			return err
		}
		if entries[0].ID != expected[0] {
			return nil
		}
		var text strings.Builder
		ids := make([]string, 0, len(entries))
		posts := make([]InboxEntry, 0, len(entries))
		messages := make([]PreparedMessage, 0, len(entries))
		hasUserMessage := false
		for i, e := range entries {
			if e.ID != expected[i] {
				break
			}
			allowed, err := inboxSenderAllowed(ctx, tx, s, e, shared)
			if err != nil {
				return err
			}
			if !allowed {
				if _, err := tx.Exec(ctx, `DELETE FROM aib_cp_session_inbox WHERE session_id=$1 AND id=$2`, id, e.ID); err != nil {
					return err
				}
				continue
			}
			message := PreparedMessage{Text: e.Text}
			if len(e.Message) > 0 {
				var err error
				message, err = prepare(ctx, s, e, now)
				if err != nil {
					var denied *contract.Problem
					if !errors.As(err, &denied) || denied.Status >= 500 {
						return err
					}
					if _, err := tx.Exec(ctx, `DELETE FROM aib_cp_session_inbox WHERE session_id=$1 AND id=$2`, id, e.ID); err != nil {
						return err
					}
					ev := contract.IncomingEvent{EventID: newID("event_"), Type: "notice", Text: "A queued message could not be delivered.", Data: map[string]any{"code": denied.Code, "envelopeId": e.ID}}
					batch, err := prepareEvents(Ingest{Events: []contract.IncomingEvent{ev}})
					if err != nil {
						return err
					}
					result, err := appendTx(ctx, tx, &s, batch, nil, now)
					if err != nil {
						return err
					}
					changes = append(changes, result.Changes...)
					continue
				}
				hasUserMessage = true
			} else {
				if text.Len() > 0 {
					text.WriteString("\n\n")
				}
				text.WriteString(e.Text)
			}
			posts = append(posts, e)
			messages = append(messages, message)
			ids = append(ids, e.ID)
		}
		if len(ids) == 0 {
			return nil
		}
		prepared := PreparedMessage{Payload: map[string]any{"text": text.String()}}
		if hasUserMessage {
			for {
				prepared, err = combine(posts, messages)
				if err == nil {
					break
				}
				var limit *contract.Problem
				if len(posts) == 1 || !errors.As(err, &limit) || (limit.Status != 413 && limit.Code != "CLOUD_SKILL_LIMIT") {
					return err
				}
				// Keep the suffix pending when the bounded Node payload is full.
				n := len(posts) - 1
				posts, messages, ids = posts[:n], messages[:n], ids[:n]
				if len(posts[0].Message) == 0 && len(posts) == 1 {
					prepared = PreparedMessage{Payload: map[string]any{"text": posts[0].Text}, Text: posts[0].Text}
					hasUserMessage = false
					break
				}
			}
		}
		committed, err := r.dispatchInboxTx(ctx, tx, s, ids, prepared, hasUserMessage, now)
		changes = append(changes, committed...)
		return err
	})
	return changes, err
}

func attachPortableHistory(ctx context.Context, tx pgx.Tx, s Session, payload map[string]any) error {
	rows, err := tx.Query(ctx, `SELECT event_type,content FROM (
		SELECT sequence,event_json->>'type' AS event_type,left(event_json->>'text',512) AS content
		FROM aib_cp_session_events
		WHERE session_id=$1 AND sequence<=$2 AND event_json->>'type' IN('user_message','assistant_message')
			AND coalesce(event_json->>'text','')<>'' AND NOT coalesce(event_json#>>'{data,replay}'='true',false)
		ORDER BY sequence DESC LIMIT 16
	) turns ORDER BY sequence`, s.ID, s.PortableThrough)
	if err != nil {
		return err
	}
	type turn struct {
		Type    string `json:"type"`
		Content string `json:"text"`
	}
	history, err := pgx.CollectRows(rows, pgx.RowToStructByPos[turn])
	if err != nil || len(history) == 0 {
		return err
	}
	raw, err := json.Marshal(history)
	if err != nil {
		return err
	}
	text := payload["text"].(string)
	prefix := "Previous conversation (restored Controller history):\n" + string(raw) + "\n\n"
	if len(text)+len(prefix) < (1<<20)-1024 {
		payload["text"] = prefix + text
	}
	return nil
}

func inboxShares(ctx context.Context, tx pgx.Tx, id string, expected []string, now time.Time) ([]string, error) {
	shareRows, err := tx.Query(ctx, `SELECT e.id FROM aib_cp_session_inbox e
			JOIN aib_cp_session_shares a ON a.id=e.record->>'senderShareId' AND a.session_id=e.session_id
			JOIN aib_cp_project_members m ON m.project_id=a.project_id AND m.user_id=e.record->>'senderUserId'
			WHERE e.session_id=$1 AND e.id=ANY($2) AND e.command_id IS NULL AND a.revoked_at IS NULL
				AND a.content_mode='live' AND a.permission='write' AND (a.expires_at IS NULL OR a.expires_at>$3)
				AND (a.audience='all' OR m.user_id=ANY(a.member_ids)) ORDER BY a.id,e.id FOR SHARE OF a,m`, id, expected, now)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(shareRows, pgx.RowTo[string])
}

func inboxSenderAllowed(ctx context.Context, tx pgx.Tx, s Session, e InboxEntry, shared []string) (bool, error) {
	if e.SenderShareID != "" {
		return slices.Contains(shared, e.ID), nil
	}
	if e.SenderUserID == "" || e.SenderUserID == s.OwnerID {
		return true, nil
	}
	var editable bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM aib_cp_project_members WHERE project_id=$1 AND user_id=$2 AND role<>'viewer')`, s.ProjectID, e.SenderUserID).Scan(&editable)
	return editable, err
}

func (r *Repository) dispatchInboxTx(ctx context.Context, tx pgx.Tx, s Session, ids []string, prepared PreparedMessage, hasUserMessage bool, now time.Time) (contract.CommittedChanges, error) {
	payload := prepared.Payload
	if s.PortableThrough > 0 {
		if err := attachPortableHistory(ctx, tx, s, payload); err != nil {
			return nil, err
		}
		s.PortableThrough = 0
	}
	c, committed, err := r.QueueTx(ctx, tx, s.Target(), Command{SessionID: s.ID, Type: "message", Payload: payload}, now)
	if err != nil {
		return nil, err
	}
	if err := r.BindInboxTx(ctx, tx, s.ID, c.ID, ids); err != nil {
		return nil, err
	}
	s.Status = "running"
	s.turnStarted = false
	if hasUserMessage {
		result, err := recordPreparedMessage(ctx, tx, &s, prepared, now)
		committed = append(committed, sessionChanges(s)...)
		return append(committed, result.Changes...), err
	}
	if err := saveSession(ctx, tx, s, now); err != nil {
		return nil, err
	}
	return append(committed, sessionChanges(s)...), nil
}
