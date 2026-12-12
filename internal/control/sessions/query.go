package sessions

import (
	"context"
	"errors"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

type View struct {
	Session
	LastSequence       int64 `json:"lastSequence"`
	EventCount         int64 `json:"eventCount"`
	LastResultSequence int64 `json:"lastResultSequence"`
}

func (r *Repository) View(ctx context.Context, verify VerifyViewer, id string, now time.Time) (View, error) {
	var v View
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		viewer, err := verify(ctx, tx)
		if err != nil {
			return err
		}
		s, err := readSession(ctx, tx, id, false)
		if err != nil {
			return err
		}
		access, err := authorizeHistory(ctx, tx, s, viewer, now)
		if err != nil {
			return err
		}
		v = View{s, access.through, access.through, min(s.LastResultSeq, access.through)}
		return nil
	})
	return v, err
}

func (r *Repository) List(ctx context.Context, verify VerifyViewer, project string, now time.Time) ([]View, error) {
	list := []View{}
	err := pgx.BeginTxFunc(ctx, r.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		viewer, err := verify(ctx, tx)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT `+sessionColumns+` FROM aib_cp_sessions s WHERE ($1='' OR project_id=$1)
            AND (owner_id=$2 OR EXISTS(SELECT 1 FROM aib_cp_project_members m WHERE m.project_id=s.project_id AND m.user_id=$2))
            ORDER BY updated_at DESC,id`, project, viewer.UserID)
		if err != nil {
			return err
		}
		candidates, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Session, error) { return scanSession(row) })
		if err != nil {
			return err
		}
		for _, s := range candidates {
			access, err := authorizeHistory(ctx, tx, s, viewer, now)
			if err != nil {
				var denied *contract.Problem
				if errors.As(err, &denied) && (denied.Status == 403 || denied.Status == 404) {
					continue
				}
				return err
			}
			list = append(list, View{s, access.through, access.through, min(s.LastResultSeq, access.through)})
		}
		return nil
	})
	return list, err
}

func (r *Repository) OwnedTx(ctx context.Context, tx pgx.Tx, owner, id string) (Session, error) {
	s, err := readSession(ctx, tx, id, false)
	if err == nil && s.OwnerID != owner {
		return Session{}, missing()
	}
	return s, err
}

func (s Session) Target() Instance { return s.execution() }

func (r *Repository) ChangeArchive(ctx context.Context, owner, id string, archive bool, now time.Time) (contract.CommittedChanges, error) {
	var changed Session
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		s, err := readSession(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if s.OwnerID != owner {
			return missing()
		}
		if archive && !terminal(s.Status) {
			return conflict("SESSION_ACTIVE", "Close this session before archiving it.")
		}
		s.ArchivedAt = nil
		if archive {
			s.ArchivedAt = &now
		}
		changed = s
		return saveSession(ctx, tx, s, now)
	})
	if err != nil {
		return nil, err
	}
	return sessionChanges(changed), nil
}

func (r *Repository) Delete(ctx context.Context, owner, id string) (contract.CommittedChanges, error) {
	var removed Session
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		s, err := readSession(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if s.OwnerID != owner {
			return missing()
		}
		if !terminal(s.Status) {
			return conflict("SESSION_ACTIVE", "Close this session before deleting it.")
		}
		removed = s
		if _, err := tx.Exec(ctx, `DELETE FROM aib_cp_commands WHERE session_id=$1`, id); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM aib_cp_sessions WHERE id=$1`, id)
		return err
	})
	if err != nil {
		return nil, err
	}
	out := sessionChanges(removed)
	out[0].Deleted = true
	return append(out, contract.Change{Kind: "session_access_revoked", ID: contract.EntityID(id)}), nil
}

func (r *Repository) PurgeArchived(ctx context.Context, owner, project string, siteAdmin bool) ([]string, int, contract.CommittedChanges, error) {
	ids := []string{}
	skipped := 0
	var out contract.CommittedChanges
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id FROM aib_cp_sessions WHERE owner_id=$1 AND archived_at IS NOT NULL
			AND ($2='' OR project_id=$2) AND ($3 OR coalesce(meta#>>'{session,residentScope}','')<>'system')
			ORDER BY id FOR UPDATE`, owner, project, siteAdmin)
		if err != nil {
			return err
		}
		current, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `WITH RECURSIVE eligible AS (
			SELECT s.id,s.parent_session_id FROM aib_cp_sessions s WHERE s.id=ANY($1)
			AND s.status NOT IN('opening','running','waiting_permission','closing')
			AND NOT EXISTS(SELECT 1 FROM aib_cp_resident_agents a WHERE a.active_session_id=s.id)
		), blocked(id) AS (
			SELECT e.id FROM eligible e JOIN aib_cp_sessions c ON c.parent_session_id=e.id
			WHERE NOT EXISTS(SELECT 1 FROM eligible same WHERE same.id=c.id)
			UNION
			SELECT parent.id FROM blocked b JOIN eligible child ON child.id=b.id JOIN eligible parent ON parent.id=child.parent_session_id
		)
		SELECT e.id FROM eligible e WHERE NOT EXISTS(SELECT 1 FROM blocked b WHERE b.id=e.id) ORDER BY e.id`, current)
		if err != nil {
			return err
		}
		ids, err = pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		skipped = len(current) - len(ids)
		if len(ids) == 0 {
			return nil
		}
		if _, err := tx.Exec(ctx, `DELETE FROM aib_cp_commands WHERE session_id=ANY($1)`, ids); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM aib_cp_sessions WHERE id=ANY($1)`, ids); err != nil {
			return err
		}
		for _, id := range ids {
			out = append(out, contract.Change{Kind: "session", ID: contract.EntityID(id), Deleted: true}, contract.Change{Kind: "session_access_revoked", ID: contract.EntityID(id)})
		}
		return nil
	})
	return ids, skipped, out, err
}

type ReferenceTurn struct {
	User, Assistant, Error, Status    string
	UserTruncated, AssistantTruncated bool
}

// LatestReferenceTurn projects bounded context from the authorized history
// watermark. It leaves archived and shared histories in PostgreSQL.
func (r *Repository) LatestReferenceTurn(ctx context.Context, view View) (int64, ReferenceTurn, error) {
	var turn ReferenceTurn
	var total int64
	var failed, interrupted bool
	err := pgutil.Executor(ctx, r.pool).QueryRow(ctx, `WITH marks AS (
		SELECT count(*) FILTER(WHERE event_json->>'type'='user_message') AS turns,
			coalesce(max(sequence) FILTER(WHERE event_json->>'type'='user_message'),0) AS latest,
			min(sequence) FILTER(WHERE event_json->>'type'='user_message') AS first_user,
			min(sequence) FILTER(WHERE event_json->>'type' IN('assistant_message','error','permission_request')) AS initial
		FROM aib_cp_session_events WHERE session_id=$1 AND sequence<=$2 AND NOT coalesce((event_json#>>'{data,replay}')='true',false)
	), recent AS (
		SELECT sequence,event_json,event_json->>'type' AS kind FROM aib_cp_session_events
		WHERE session_id=$1 AND sequence BETWEEN (SELECT latest FROM marks) AND $2
			AND NOT coalesce((event_json#>>'{data,replay}')='true',false)
	), body AS (
		SELECT
			coalesce((SELECT event_json->>'text' FROM recent WHERE kind='user_message' LIMIT 1),'') AS user_text,
			coalesce((SELECT event_json->>'text' FROM recent WHERE kind='assistant_message' AND event_json->>'text'<>''
				ORDER BY sequence DESC LIMIT 1),'') AS assistant,
			coalesce((SELECT coalesce(nullif(event_json->>'text',''),event_json#>>'{data,message}') FROM recent
				WHERE kind='error' ORDER BY sequence DESC LIMIT 1),'') AS error_text,
			coalesce((SELECT kind='error' FROM recent WHERE kind IN('error','assistant_message') ORDER BY sequence DESC LIMIT 1),false) AS failed,
			EXISTS(SELECT 1 FROM recent WHERE kind='status' AND event_json#>>'{data,status}'='interrupted') AS interrupted
	)
	SELECT turns+CASE WHEN initial IS NOT NULL AND (first_user IS NULL OR initial<first_user) THEN 1 ELSE 0 END,
		left(user_text,400), left(assistant,2048), left(error_text,300), length(user_text)>400,length(assistant)>2048, failed, interrupted
	FROM marks,body`, view.ID, view.LastSequence).Scan(&total, &turn.User, &turn.Assistant, &turn.Error, &turn.UserTruncated, &turn.AssistantTruncated, &failed, &interrupted)
	turn.Status = "completed"
	if failed {
		turn.Status = "error"
	}
	if interrupted {
		turn.Status = "interrupted"
	}
	switch view.Status {
	case "opening", "running", "closing", "waiting_permission", "interrupted", "error":
		turn.Status = view.Status
	}
	return total, turn, err
}
