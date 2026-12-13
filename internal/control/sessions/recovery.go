package sessions

import (
	"context"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

// RetireInstance handles only work still bound to the old execution identity.
func (r *Repository) RetireInstance(ctx context.Context, old Instance, now time.Time) (contract.CommittedChanges, error) {
	var out contract.CommittedChanges
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		var ended bool
		if err := tx.QueryRow(ctx, `SELECT revoked OR instance_id<>$2 FROM aib_cp_machines WHERE id=$1 FOR SHARE`,
			old.MachineID, old.InstanceID).Scan(&ended); err != nil {
			return err
		}
		if !ended {
			return nil
		}
		rows, err := tx.Query(ctx, `SELECT id FROM aib_cp_sessions WHERE coalesce(worker_machine_id,machine_id)=$1 AND instance_id=$2
            AND archived_at IS NULL AND status NOT IN ('closed','error','interrupted') AND NOT coalesce((meta->>'hibernated')::boolean,false) ORDER BY id FOR UPDATE`, old.MachineID, old.InstanceID)
		if err != nil {
			return err
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, id := range ids {
			s, err := readSession(ctx, tx, id, false)
			if err != nil {
				return err
			}
			if s.Status == "idle" && s.NativeSessionID != "" && s.Capabilities.Resume {
				s.Hibernated = true
				s.ExecutionEpoch++
				if err := saveSession(ctx, tx, s, now); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `UPDATE aib_cp_sessions SET runtime_token_hash=NULL WHERE id=$1`, s.ID); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `DELETE FROM aib_cp_session_permissions WHERE session_id=$1`, s.ID); err != nil {
					return err
				}
				out = append(out, sessionChanges(s)...)
			} else {
				changes, err := interrupt(ctx, tx, &s, "The Node restarted; the previous execution was interrupted.", now)
				if err != nil {
					return err
				}
				out = append(out, changes...)
			}
		}
		commands, err := tx.Query(ctx, `UPDATE aib_cp_commands SET retired=true,updated_at=$3 WHERE machine_id=$1 AND instance_id=$2
            AND workspace_id IS NULL AND NOT retired AND result IS NULL RETURNING id`, old.MachineID, old.InstanceID, now)
		if err != nil {
			return err
		}
		retired, err := pgx.CollectRows(commands, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, id := range retired {
			out = append(out, contract.Change{Kind: "command", ID: contract.EntityID(id), MachineID: contract.EntityID(old.MachineID)})
		}
		operations, err := tx.Query(ctx, `UPDATE aib_cp_operations SET status='interrupted',updated_at=$3
            WHERE machine_id=$1 AND instance_id=$2 AND status='pending' RETURNING id`, old.MachineID, old.InstanceID, now)
		if err != nil {
			return err
		}
		names, err := pgx.CollectRows(operations, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, id := range names {
			out = append(out, contract.Change{Kind: "operation", ID: contract.EntityID(id), MachineID: contract.EntityID(old.MachineID)})
		}
		_, err = tx.Exec(ctx, `UPDATE aib_cp_session_account_switches SET status='interrupted',updated_at=$3
            WHERE machine_id=$1 AND instance_id=$2 AND status='pending'`, old.MachineID, old.InstanceID, now)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func interrupt(ctx context.Context, tx pgx.Tx, s *Session, message string, now time.Time) (contract.CommittedChanges, error) {
	if s.Hibernated {
		s.Hibernated = false
	}
	if _, err := tx.Exec(ctx, `UPDATE aib_cp_session_account_switches SET status='interrupted',updated_at=$2
        WHERE session_id=$1 AND status='pending'`, s.ID, now); err != nil {
		return nil, err
	}
	s.ExecutionEpoch++
	e := contract.IncomingEvent{EventID: newID("evt_"), Type: "status", Text: message, Data: map[string]any{"status": "interrupted"}}
	// Move away from closing only for this authoritative control-plane event.
	out, err := appendTx(ctx, tx, s, []proposedEvent{{e, digest([]byte(e.EventID))}}, nil, now)
	return out.Changes, err
}

func (r *Repository) StopRevokedMemberTx(ctx context.Context, tx pgx.Tx, project, user string, machines []string, now time.Time) (contract.CommittedChanges, error) {
	if machines == nil {
		machines = []string{}
	}
	refs, err := tx.Query(ctx, `SELECT DISTINCT coalesce(worker_machine_id,machine_id) FROM aib_cp_sessions
        WHERE project_id=$1 AND (owner_id=$2 OR machine_id=ANY($3)) AND status NOT IN ('closed','error','interrupted')
        AND archived_at IS NULL`, project, user, machines)
	if err != nil {
		return nil, err
	}
	targets, err := pgx.CollectRows(refs, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	if err := lockMachines(ctx, tx, targets); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT id FROM aib_cp_sessions WHERE project_id=$1 AND (owner_id=$2 OR machine_id=ANY($3))
        AND status NOT IN ('closed','error','interrupted') AND archived_at IS NULL ORDER BY id FOR UPDATE`, project, user, machines)
	if err != nil {
		return nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	var out contract.CommittedChanges
	for _, id := range ids {
		s, err := readSession(ctx, tx, id, false)
		if err != nil {
			return nil, err
		}
		prior := s
		changes, err := interrupt(ctx, tx, &s, "The project authorization for this execution was revoked.", now)
		if err != nil {
			return nil, err
		}
		out = append(out, changes...)
		if _, err := tx.Exec(ctx, `UPDATE aib_cp_commands SET retired=true,updated_at=$2 WHERE session_id=$1 AND result IS NULL AND NOT retired`, id, now); err != nil {
			return nil, err
		}
		closeChanges, _, err := queueCloseIfCurrent(ctx, tx, prior, s.ExecutionEpoch, now)
		if err != nil {
			return nil, err
		}
		out = append(out, closeChanges...)
	}
	return out, nil
}
