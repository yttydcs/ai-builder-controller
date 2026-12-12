package sessions

import (
	"context"
	"errors"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

func (r *Repository) RequestDeviceApproval(ctx context.Context, secret, title string, details map[string]any, expires, now time.Time) (string, contract.CommittedChanges, error) {
	id := newID("devperm_")
	var out contract.CommittedChanges
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		source, err := r.RuntimeTx(ctx, tx, secret, true)
		if err != nil {
			return err
		}
		s, err := readSession(ctx, tx, source.ID, true)
		if err != nil {
			return err
		}
		if s.ExecutionEpoch != source.ExecutionEpoch {
			return staleACK()
		}
		_, err = tx.Exec(ctx, `INSERT INTO aib_cp_device_approvals(id,session_id,epoch,previous_status,status,expires_at)
			VALUES($1,$2,$3,$4,'pending',$5)`, id, s.ID, s.ExecutionEpoch, s.Status, expires)
		if err != nil {
			return err
		}
		batch, err := prepareEvents(Ingest{Events: []contract.IncomingEvent{{EventID: newID("event_"), Type: "permission_request", Data: map[string]any{
			"requestId": id, "title": title, "details": details, "options": []any{
				map[string]any{"id": "allow", "name": "允许本次", "kind": "allow_once"},
				map[string]any{"id": "deny", "name": "拒绝", "kind": "reject_once"},
			},
		}}}})
		if err != nil {
			return err
		}
		change, err := appendTx(ctx, tx, &s, batch, nil, now)
		out = change.Changes
		return err
	})
	return id, out, err
}

func (r *Repository) DeviceApproval(ctx context.Context, session, id string, now time.Time) (string, error) {
	var status string
	err := r.pool.QueryRow(ctx, `SELECT CASE WHEN d.epoch=s.execution_epoch AND d.expires_at>$3
		AND s.archived_at IS NULL AND s.status IN('idle','running','waiting_permission','opening')
		THEN d.status ELSE 'deny' END FROM aib_cp_device_approvals d JOIN aib_cp_sessions s ON s.id=d.session_id
		WHERE d.id=$1 AND s.id=$2`, id, session, now).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return "deny", nil
	}
	return status, err
}

func (r *Repository) ResolveDeviceApproval(ctx context.Context, owner, session, id, option string, expired bool, now time.Time) (contract.CommittedChanges, error) {
	if option != "allow" && option != "deny" {
		return nil, invalid("Choose allow or deny.")
	}
	var out contract.CommittedChanges
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		s, err := readSession(ctx, tx, session, true)
		if err != nil {
			return err
		}
		if owner != s.OwnerID {
			return missing()
		}
		q := `UPDATE aib_cp_device_approvals SET status=$4 WHERE id=$1 AND session_id=$2 AND epoch=$3 AND status='pending'
			AND (expires_at>$5 OR $6 AND $4='deny') RETURNING previous_status`
		var previous string
		err = tx.QueryRow(ctx, q, id, s.ID, s.ExecutionEpoch, option, now, expired).Scan(&previous)
		if errors.Is(err, pgx.ErrNoRows) {
			if expired {
				return nil
			}
			return conflict("PERMISSION_NOT_PENDING", "The device operation is no longer awaiting approval.")
		}
		if err != nil {
			return err
		}
		batch, err := prepareEvents(Ingest{Events: []contract.IncomingEvent{{EventID: newID("event_"), Type: "permission_resolved", Data: map[string]any{"requestId": id, "optionId": option}}}})
		if err != nil {
			return err
		}
		change, err := appendTx(ctx, tx, &s, batch, nil, now)
		if err != nil {
			return err
		}
		if previous == "idle" && s.Status == "running" {
			s.Status = "idle"
			if err := saveSession(ctx, tx, s, now); err != nil {
				return err
			}
		}
		out = append(change.Changes, contract.Change{Kind: "device_approval", ID: contract.EntityID(id)})
		return nil
	})
	return out, err
}
