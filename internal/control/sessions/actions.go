package sessions

import (
	"context"
	"errors"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

func (r *Repository) RequestCommand(ctx context.Context, owner, id, kind string, payload map[string]any, now time.Time) (Session, Command, contract.CommittedChanges, error) {
	return r.requestCommand(ctx, owner, id, kind, payload, nil, now)
}

type PreparedMessage struct {
	Payload   map[string]any `json:"payload"`
	Text      string         `json:"text"`
	EventData map[string]any `json:"eventData"`
	Devices   []string       `json:"devices,omitempty"`
}

func (r *Repository) RequestMessage(ctx context.Context, owner, id string, in PreparedMessage, now time.Time) (Command, contract.CommittedChanges, error) {
	_, cmd, changes, err := r.requestCommand(ctx, owner, id, "message", in.Payload, &in, now)
	return cmd, changes, err
}

func (r *Repository) requestCommand(ctx context.Context, owner, id, kind string, payload map[string]any, message *PreparedMessage, now time.Time) (Session, Command, contract.CommittedChanges, error) {
	var s Session
	var c Command
	var changes contract.CommittedChanges
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		initial, err := r.OwnedTx(ctx, tx, owner, id)
		if err != nil {
			return err
		}
		if initial.InstanceID == "" && kind == "close" && !initial.Hibernated {
			s, changes, err = r.CancelClusterOpenTx(ctx, tx, id, now)
			return err
		}
		target := initial.Target()
		instanceErr := lockInstance(ctx, tx, target)
		var problem *contract.Problem
		if instanceErr != nil && (kind != "close" || !errors.As(instanceErr, &problem) || problem.Code != "INSTANCE_CHANGED") {
			return instanceErr
		}
		s, err = readSession(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if err := checkExecution(s, target); err != nil {
			return err
		}
		localClose := kind == "close" && (instanceErr != nil || s.Hibernated)
		retryClose := kind == "close" && s.Status == "error" && s.closeFailed
		if s.ArchivedAt != nil || terminal(s.Status) && !retryClose || s.Status == "closing" && !localClose {
			return conflict("SESSION_CLOSED", "This session is closed or archived.")
		}
		if retryClose {
			s.closeFailed, s.Error = false, ""
		}
		if localClose {
			if _, err := tx.Exec(ctx, `UPDATE aib_cp_commands SET retired=true,updated_at=$2
				WHERE session_id=$1 AND result IS NULL AND NOT retired`, id, now); err != nil {
				return err
			}
			s.Status, s.Hibernated = "closed", false
			changes = sessionChanges(s)
			return saveSession(ctx, tx, s, now)
		}
		if kind == "message" {
			if s.Status != "idle" {
				return conflict("SESSION_BUSY", "The session is processing a message.")
			}
			if s.WorkerMachineID != "" {
				reclaiming, err := clusterReclaimPending(ctx, tx, s.ID)
				if err != nil {
					return err
				}
				if reclaiming {
					return conflict("SESSION_BUSY", "Wait for the cluster Worker to finish archiving this session.")
				}
			}
		}
		c, changes, err = r.QueueTx(ctx, tx, target, Command{SessionID: id, Type: kind, Payload: payload}, now)
		if err != nil {
			return err
		}
		switch kind {
		case "set_auto_approve":
			s.AutoApprove = payload["autoApprove"].(bool)
		case "close":
			s.Status = "closing"
			if err := clearDeviceGrants(ctx, tx, id); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE aib_cp_sessions SET runtime_token_hash=NULL WHERE id=$1`, id); err != nil {
				return err
			}
		case "message":
			s.Status = "running"
			s.turnStarted = false
			text, _ := payload["text"].(string)
			if message == nil {
				message = &PreparedMessage{Text: text, EventData: map[string]any{"attachments": payload["attachments"]}}
			}
			recorded, err := recordPreparedMessage(ctx, tx, &s, *message, now)
			if err != nil {
				return err
			}
			changes = append(changes, recorded.Changes...)
			return nil
		}
		return saveSession(ctx, tx, s, now)
	})
	if err != nil {
		return Session{}, Command{}, nil, err
	}
	return s, c, changes, nil
}
