package sessions

import (
	"context"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/jackc/pgx/v5"
)

func (r *Repository) SteerMessageTx(ctx context.Context, tx pgx.Tx, previous Session, receipt string, entry InboxEntry, message PreparedMessage, now time.Time) (Command, string, contract.CommittedChanges, error) {
	s, err := lockSteerSession(ctx, tx, previous)
	if err != nil {
		return Command{}, "", nil, err
	}
	if s.Status != "running" {
		return Command{}, "", nil, conflict("SESSION_NOT_RUNNING", "The session is no longer running.")
	}
	if !s.Capabilities.Steer {
		entry, _, err = r.EnqueueMessageTx(ctx, tx, s, receipt, entry, message.Devices, now)
		if err != nil {
			return Command{}, "", nil, err
		}
		if _, err := moveInboxFirst(ctx, tx, s.ID, entry.ID); err != nil {
			return Command{}, "", nil, missingRow(err)
		}
	}
	cmd, changes, err := r.steerTx(ctx, tx, s, message, now)
	return cmd, entry.ID, changes, err
}

func (r *Repository) steerTx(ctx context.Context, tx pgx.Tx, s Session, message PreparedMessage, now time.Time) (Command, contract.CommittedChanges, error) {
	cmd := Command{SessionID: s.ID, Type: "interrupt"}
	if s.Capabilities.Steer {
		cmd.Type, cmd.Payload = "steer", message.Payload
	}
	cmd, changes, err := r.QueueTx(ctx, tx, s.Target(), cmd, now)
	if err != nil {
		return Command{}, nil, err
	}
	changes = append(changes, sessionChanges(s)...)
	if !s.Capabilities.Steer {
		return cmd, changes, nil
	}
	if message.EventData == nil {
		message.EventData = map[string]any{}
	}
	message.EventData["steered"] = true
	result, err := recordPreparedMessage(ctx, tx, &s, message, now)
	return cmd, append(changes, result.Changes...), err
}

func lockSteerSession(ctx context.Context, tx pgx.Tx, previous Session) (Session, error) {
	if err := lockInstance(ctx, tx, previous.Target()); err != nil {
		return Session{}, err
	}
	s, err := readSession(ctx, tx, previous.ID, true)
	if err != nil {
		return Session{}, err
	}
	if s.ExecutionEpoch != previous.ExecutionEpoch || s.Target() != previous.Target() {
		return Session{}, instanceChanged()
	}
	if s.ArchivedAt != nil || s.Hibernated || (s.Status != "running" && s.Status != "idle") {
		return Session{}, conflict("SESSION_UNAVAILABLE", "Only active idle or running sessions can receive queued messages.")
	}
	return s, nil
}

func moveInboxFirst(ctx context.Context, tx pgx.Tx, id, envelope string) (InboxEntry, error) {
	var e InboxEntry
	err := tx.QueryRow(ctx, `UPDATE aib_cp_session_inbox SET ord=(
		SELECT min(ord)-1 FROM aib_cp_session_inbox WHERE session_id=$1 AND command_id IS NULL)
		WHERE session_id=$1 AND id=$2 AND command_id IS NULL RETURNING record`, id, envelope).Scan(&e)
	return e, err
}

func (r *Repository) SteerInboxTx(ctx context.Context, tx pgx.Tx, previous Session, envelope string, now time.Time, prepare PrepareInboxMessage) (Command, contract.CommittedChanges, error) {
	ids := []string{envelope}
	shared, err := inboxShares(ctx, tx, previous.ID, ids, now)
	if err != nil {
		return Command{}, nil, err
	}
	s, err := lockSteerSession(ctx, tx, previous)
	if err != nil {
		return Command{}, nil, err
	}
	var entry InboxEntry
	if s.Status == "running" && s.Capabilities.Steer {
		err = tx.QueryRow(ctx, `DELETE FROM aib_cp_session_inbox WHERE session_id=$1 AND id=$2 AND command_id IS NULL RETURNING record`, s.ID, envelope).Scan(&entry)
	} else {
		entry, err = moveInboxFirst(ctx, tx, s.ID, envelope)
	}
	if err != nil {
		return Command{}, nil, missingRow(err)
	}
	allowed, err := inboxSenderAllowed(ctx, tx, s, entry, shared)
	if err != nil {
		return Command{}, nil, err
	}
	if !allowed {
		return Command{}, nil, conflict("INBOX_ACCESS_REVOKED", "The sender no longer has write access.")
	}
	if s.Status == "running" && !s.Capabilities.Steer {
		return r.steerTx(ctx, tx, s, PreparedMessage{}, now)
	}
	message := PreparedMessage{Text: entry.Text, Payload: map[string]any{"text": entry.Text}}
	if len(entry.Message) > 0 {
		message, err = prepare(ctx, s, entry, now)
		if err != nil {
			return Command{}, nil, err
		}
	}
	if s.Status == "running" {
		return r.steerTx(ctx, tx, s, message, now)
	}
	if s.WorkerMachineID != "" {
		reclaiming, err := clusterReclaimPending(ctx, tx, s.ID)
		if err != nil {
			return Command{}, nil, err
		}
		if reclaiming {
			return Command{}, nil, conflict("SESSION_BUSY", "The cluster Worker is archiving this session.")
		}
	}
	changes, err := r.dispatchInboxTx(ctx, tx, s, ids, message, len(entry.Message) > 0, now)
	return Command{}, changes, err
}
