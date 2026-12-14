package sessions

import (
	"context"
	"errors"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

func (r *Repository) QueueWorktreeCleanup(ctx context.Context, owner, id string, force bool, now time.Time) (Operation, Command, contract.CommittedChanges, error) {
	var op Operation
	var cmd Command
	var out contract.CommittedChanges
	err := pgutil.WithTransaction(ctx, r.pool, func(ctx context.Context, tx pgx.Tx) error {
		initial, err := r.OwnedTx(ctx, tx, owner, id)
		if err != nil {
			return err
		}
		target := initial.Target()
		if terminal(initial.Status) || initial.Hibernated {
			var currentInstance string
			if err := tx.QueryRow(ctx, `SELECT instance_id FROM aib_cp_machines WHERE id=$1 AND instance_id<>'' AND NOT revoked FOR SHARE`, target.MachineID).Scan(&currentInstance); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return instanceChanged()
				}
				return err
			}
			target.InstanceID = currentInstance
		} else {
			if err := lockInstance(ctx, tx, target); err != nil {
				return err
			}
		}
		s, err := readSession(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if terminal(s.Status) || s.Hibernated {
			if s.execution().MachineID != target.MachineID {
				return contract.NewProblem(403, "SESSION_FORBIDDEN", "This session belongs to another machine.")
			}
		} else if err := checkExecution(s, target); err != nil {
			return err
		}
		if !s.Worktree || s.WorktreeBranch == "" || s.WorktreeCleaned {
			return conflict("WORKTREE_UNAVAILABLE", "The session has no ready worktree.")
		}
		if !terminal(s.Status) && s.Status != "idle" && !s.Hibernated {
			return conflict("SESSION_BUSY", "Stop the current reply before cleaning up its worktree.")
		}
		var pending bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_operations WHERE kind='worktree_cleanup' AND record->>'targetSessionId'=$1
			AND status='pending' AND expires_at>$2)`, id, now).Scan(&pending); err != nil {
			return err
		}
		if pending {
			return conflict("WORKTREE_CLEANUP_PENDING", "Worktree cleanup is already pending.")
		}
		var close Command
		if !terminal(s.Status) && !s.Hibernated {
			_, close, out, err = r.RequestCommand(ctx, owner, id, "close", nil, now)
			if err != nil {
				return err
			}
		}
		var changes contract.CommittedChanges
		cmd, changes, err = r.QueueTx(ctx, tx, target, Command{Type: "worktree_cleanup", Payload: map[string]any{
			"targetSessionId": s.ID, "cwd": s.Cwd, "branch": s.WorktreeBranch, "force": force,
		}}, now)
		if err != nil {
			return err
		}
		if close.ID != "" {
			if _, err := tx.Exec(ctx, `UPDATE aib_cp_commands SET depends_on=$2 WHERE id=$1`, cmd.ID, close.ID); err != nil {
				return err
			}
		}
		out = append(out, changes...)
		op, changes, err = r.BindOperationTx(ctx, tx, target, cmd, Operation{OwnerID: owner, ID: cmd.ID, ProjectID: s.ProjectID,
			HarnessID: s.HarnessID, Kind: "worktree_cleanup", ExpiresAt: now.Add(time.Minute)}, now)
		if err != nil {
			return err
		}
		out = append(out, changes...)
		_, err = tx.Exec(ctx, `UPDATE aib_cp_operations SET record=record||jsonb_build_object('targetSessionId',$2::text,'targetEpoch',$3::bigint) WHERE id=$1`, op.ID, s.ID, s.ExecutionEpoch)
		return err
	})
	return op, cmd, out, err
}

func (r *Repository) QueuePreparedCaseWorktreeCleanup(ctx context.Context, target Instance, owner, projectID, caseID, cwd, branch, prepareCommandID string, now time.Time) (Operation, Command, contract.CommittedChanges, error) {
	var op Operation
	var cmd Command
	var out contract.CommittedChanges
	err := pgutil.WithTransaction(ctx, r.pool, func(ctx context.Context, tx pgx.Tx) error {
		if err := lockInstance(ctx, tx, target); err != nil {
			return err
		}
		var cleaned bool
		if err := tx.QueryRow(ctx, `SELECT coalesce((record->>'worktreeCleaned')::boolean, false) FROM aib_cp_commands WHERE id=$1 AND kind='case_prepare' FOR UPDATE`, prepareCommandID).Scan(&cleaned); err != nil {
			return missingRow(err)
		}
		if cleaned {
			return conflict("WORKTREE_UNAVAILABLE", "Prepared Case worktree is already cleaned.")
		}
		var pending bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_operations WHERE kind='worktree_cleanup' AND record->>'prepareCommandId'=$1
			AND status='pending' AND expires_at>$2)`, prepareCommandID, now).Scan(&pending); err != nil {
			return err
		}
		if pending {
			return conflict("WORKTREE_CLEANUP_PENDING", "Worktree cleanup is already pending.")
		}
		var changes contract.CommittedChanges
		var err error
		cmd, changes, err = r.QueueTx(ctx, tx, target, Command{Type: "worktree_cleanup", Payload: map[string]any{
			"targetSessionId": caseID, "cwd": cwd, "branch": branch, "force": true,
		}}, now)
		if err != nil {
			return err
		}
		out = append(out, changes...)
		op, changes, err = r.BindOperationTx(ctx, tx, target, cmd, Operation{OwnerID: owner, ID: cmd.ID, ProjectID: projectID,
			Kind: "worktree_cleanup", ExpiresAt: now.Add(2 * time.Minute)}, now)
		if err != nil {
			return err
		}
		out = append(out, changes...)
		_, err = tx.Exec(ctx, `UPDATE aib_cp_operations SET record=record||jsonb_build_object('prepareCommandId',$2::text,'targetCaseId',$3::text) WHERE id=$1`, op.ID, prepareCommandID, caseID)
		return err
	})
	return op, cmd, out, err
}

func (r *Repository) CompleteWorktreeCleanupTx(ctx context.Context, tx pgx.Tx, c Command, now time.Time) (contract.CommittedChanges, error) {
	var session, prepareCmdID string
	var epoch int64
	err := tx.QueryRow(ctx, `SELECT coalesce(record->>'targetSessionId',''), coalesce((record->>'targetEpoch')::bigint,0), coalesce(record->>'prepareCommandId','') FROM aib_cp_operations
		WHERE command_id=$1 AND kind='worktree_cleanup' AND status='pending' AND expires_at>$2`, c.ID, now).Scan(&session, &epoch, &prepareCmdID)
	if err != nil {
		return nil, missingRow(err)
	}
	if prepareCmdID != "" {
		_, err = tx.Exec(ctx, `UPDATE aib_cp_commands SET record=record||jsonb_build_object('worktreeCleaned',true),updated_at=$2 WHERE id=$1`, prepareCmdID, now)
		return nil, err
	}
	s, err := readSession(ctx, tx, session, true)
	if err != nil {
		return nil, err
	}
	if s.ExecutionEpoch != epoch {
		return nil, staleACK()
	}
	s.WorktreeCleaned = true
	if err := saveSession(ctx, tx, s, now); err != nil {
		return nil, err
	}
	return sessionChanges(s), nil
}
