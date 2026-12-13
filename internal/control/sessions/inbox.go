package sessions

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/jackc/pgx/v5"
)

type InboxEntry struct {
	Message       json.RawMessage `json:"message,omitempty"`
	ID            string          `json:"id"`
	Kind          string          `json:"kind"`
	Text          string          `json:"text"`
	Source        string          `json:"source,omitempty"`
	SenderShareID string          `json:"senderShareId,omitempty"`
	SenderUserID  string          `json:"senderUserId,omitempty"`
	SenderName    string          `json:"senderName,omitempty"`
	RootEventID   string          `json:"rootEventId,omitempty"`
	AutoHop       int             `json:"autoHop,omitempty"`
	CreatedAt     time.Time       `json:"createdAt"`
	Attributes    json.RawMessage `json:"attributes,omitempty"`
}

func canSteerInbox(s Session) bool {
	return s.Status == "running" && !s.Hibernated && s.ArchivedAt == nil && s.Capabilities.Steer
}

func (r *Repository) EnqueueInboxTx(ctx context.Context, tx pgx.Tx, id, receipt string, in InboxEntry, now time.Time) (InboxEntry, contract.CommittedChanges, error) {
	if !contract.EntityID(receipt).Valid() || len(in.Text) > 448<<10 || in.AutoHop < 0 || in.AutoHop > 15 ||
		len(in.Message) > 448<<10 || len(in.Attributes) > 448<<10 || len(in.Attributes) > 0 && !json.Valid(in.Attributes) {
		return InboxEntry{}, nil, invalid("Invalid inbox envelope.")
	}
	// Match QueueTx's lock order: lock the instance before the session.
	var locked Instance
	if in.Source != "web" && len(in.Message) == 0 {
		initial, err := readSession(ctx, tx, id, false)
		if err != nil {
			return InboxEntry{}, nil, err
		}
		target := initial.Target()
		if canSteerInbox(initial) && target.InstanceID != "" {
			var problem *contract.Problem
			if err := lockInstance(ctx, tx, target); err == nil {
				locked = target
			} else if !errors.As(err, &problem) || problem.Code != "INSTANCE_CHANGED" {
				return InboxEntry{}, nil, err
			}
		}
	}
	s, err := readSession(ctx, tx, id, true)
	if err != nil {
		return InboxEntry{}, nil, err
	}
	in.ID, in.CreatedAt = "", time.Time{}
	canonical, err := json.Marshal(in)
	if err != nil {
		return InboxEntry{}, nil, err
	}
	hash := digest(canonical)
	var existingHash, existingID string
	err = tx.QueryRow(ctx, `SELECT payload_hash,entity_id FROM aib_cp_session_receipts
        WHERE session_id=$1 AND kind='inbox' AND receipt_id=$2`, id, receipt).Scan(&existingHash, &existingID)
	if err == nil {
		if existingHash != hash {
			return InboxEntry{}, nil, conflict("INBOX_CONFLICT", "The inbox receipt already has different content.")
		}
		in.ID = existingID
		return in, nil, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return InboxEntry{}, nil, err
	}
	if terminal(s.Status) || s.Status == "closing" || s.ArchivedAt != nil {
		return InboxEntry{}, nil, conflict("SESSION_TERMINAL", "The session has ended.")
	}
	in.ID, in.CreatedAt = newID("inbox_"), now
	changes := sessionChanges(s)
	if locked.InstanceID != "" && canSteerInbox(s) && checkExecution(s, locked) == nil {
		message := PreparedMessage{
			Text:      in.Text,
			Payload:   map[string]any{"text": in.Text},
			EventData: map[string]any{"source": in.Source, "senderName": in.SenderName, "envelopeId": in.ID},
		}
		_, changes, err = r.steerTx(ctx, tx, s, message, now)
	} else {
		_, err = tx.Exec(ctx, `INSERT INTO aib_cp_session_inbox(session_id,id,record) VALUES($1,$2,$3)`, id, in.ID, in)
	}
	if err != nil {
		return InboxEntry{}, nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO aib_cp_session_receipts(session_id,kind,receipt_id,payload_hash,entity_id) VALUES($1,'inbox',$2,$3,$4)`,
		id, receipt, hash, in.ID); err != nil {
		return InboxEntry{}, nil, err
	}
	return in, changes, nil
}

func (r *Repository) Inbox(ctx context.Context, id string, limit int) ([]InboxEntry, error) {
	if limit < 1 || limit > 500 {
		return nil, invalid("Invalid inbox page size.")
	}
	rows, err := r.pool.Query(ctx, `SELECT record FROM aib_cp_session_inbox WHERE session_id=$1 AND command_id IS NULL ORDER BY ord LIMIT $2`, id, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[InboxEntry])
}

func (r *Repository) BindInboxTx(ctx context.Context, tx pgx.Tx, id, command string, ids []string) error {
	tag, err := tx.Exec(ctx, `UPDATE aib_cp_session_inbox SET command_id=$2 WHERE session_id=$1 AND id=ANY($3)
        AND command_id IS NULL AND EXISTS(SELECT 1 FROM aib_cp_commands WHERE id=$2 AND session_id=$1 AND kind='message'
          AND result IS NULL AND NOT retired)`, id, command, ids)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != int64(len(ids)) {
		return conflict("INBOX_CHANGED", "A queued inbox entry is no longer available.")
	}
	return nil
}

type Watch struct {
	WatcherSessionID string    `json:"watcherSessionId"`
	CreatedAt        time.Time `json:"createdAt"`
	RootEventID      string    `json:"rootEventId,omitempty"`
	AutoHop          int       `json:"autoHop,omitempty"`
	AutomationScopes *[]string `json:"automationScopes,omitempty"`
}

func (r *Repository) PutWatchTx(ctx context.Context, tx pgx.Tx, id string, w Watch) error {
	if id == w.WatcherSessionID || !contract.EntityID(id).Valid() || !contract.EntityID(w.WatcherSessionID).Valid() || w.AutoHop < 0 || w.AutoHop > 15 {
		return invalid("Invalid session watch.")
	}
	pair := []string{id, w.WatcherSessionID}
	sort.Strings(pair)
	for _, sid := range pair {
		if _, err := readSession(ctx, tx, sid, true); err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx, `INSERT INTO aib_cp_session_watches(session_id,watcher_session_id,record) VALUES($1,$2,$3)
        ON CONFLICT(session_id,watcher_session_id) DO UPDATE SET record=excluded.record`, id, w.WatcherSessionID, w)
	return err
}

func (r *Repository) Watches(ctx context.Context, id string) ([]Watch, error) {
	rows, err := r.pool.Query(ctx, `SELECT record FROM aib_cp_session_watches WHERE session_id=$1 ORDER BY watcher_session_id`, id)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[Watch])
}

func (r *Repository) HasInbox(ctx context.Context, id string) (bool, error) {
	var pending bool
	err := r.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_session_inbox WHERE session_id=$1)`, id).Scan(&pending)
	return pending, err
}

// EnqueueMessageTx accepts a user message and grants its device references to
// the current execution in the same transaction.
func (r *Repository) EnqueueMessageTx(ctx context.Context, tx pgx.Tx, previous Session, receipt string, in InboxEntry, devices []string, now time.Time) (InboxEntry, contract.CommittedChanges, error) {
	entry, changes, err := r.EnqueueInboxTx(ctx, tx, previous.ID, receipt, in, now)
	if err != nil || len(devices) == 0 {
		return entry, changes, err
	}
	current, err := readSession(ctx, tx, previous.ID, false)
	if err != nil {
		return InboxEntry{}, nil, err
	}
	if current.ExecutionEpoch != previous.ExecutionEpoch {
		return InboxEntry{}, nil, instanceChanged()
	}
	if !current.Hibernated {
		err = grantDevices(ctx, tx, current, devices)
	}
	return entry, changes, err
}

type InboxItem struct {
	ID         string    `json:"id"`
	Kind       string    `json:"kind"`
	Text       string    `json:"text"`
	Source     string    `json:"source"`
	SenderName string    `json:"senderName"`
	CreatedAt  time.Time `json:"createdAt"`
}

func (r *Repository) InboxItemsTx(ctx context.Context, tx pgx.Tx, id string) ([]InboxItem, error) {
	rows, err := tx.Query(ctx, `SELECT id,record->>'kind',record->>'text',coalesce(record->>'source',''),
		coalesce(record->>'senderName',''),(record->>'createdAt')::timestamptz
		FROM aib_cp_session_inbox WHERE session_id=$1 AND command_id IS NULL ORDER BY ord`, id)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[InboxItem])
}

func (r *Repository) OrderInboxTx(ctx context.Context, tx pgx.Tx, id string, ids []string) error {
	if ids == nil {
		return invalid("Provide envelopeIds.")
	}
	seen := make(map[string]bool, len(ids))
	for _, key := range ids {
		if !contract.EntityID(key).Valid() || seen[key] {
			return invalid("Envelope IDs must be valid and unique.")
		}
		seen[key] = true
	}
	if _, err := readSession(ctx, tx, id, true); err != nil {
		return err
	}
	// Finish at the existing maximum so future identity values stay behind the queue.
	_, err := tx.Exec(ctx, `WITH pending AS (
		SELECT id,ord FROM aib_cp_session_inbox WHERE session_id=$1 AND command_id IS NULL ORDER BY ord FOR UPDATE
	), ranked AS (
		SELECT p.id, max(p.ord) OVER () - count(*) OVER () +
			row_number() OVER (ORDER BY requested.pos NULLS LAST,p.ord) AS ord
		FROM pending p LEFT JOIN unnest($2::text[]) WITH ORDINALITY AS requested(id,pos) USING(id)
	)
	UPDATE aib_cp_session_inbox i SET ord=r.ord FROM ranked r
	WHERE i.session_id=$1 AND i.id=r.id AND i.ord<>r.ord`, id, ids)
	return err
}
