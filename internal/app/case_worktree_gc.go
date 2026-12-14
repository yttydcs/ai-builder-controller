package app

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control/sessions"
	"github.com/jackc/pgx/v5"
)

const (
	caseWorktreeGCCanceledGrace = 5 * time.Minute
	caseWorktreeGCFailedGrace   = time.Hour
	caseWorktreeGCBatchLimit    = 16
)

// reapCaseWorktrees schedules Node worktree_cleanup commands for terminated Case
// worktrees that are no longer needed. Unmerged succeeded root Cases and all
// active/blocked/waiting_human Cases are strictly preserved.
func (a *App) reapCaseWorktrees(ctx context.Context, now time.Time) error {
	if a.control == nil || a.state == nil {
		return nil
	}
	onlineCutoff := now.Add(-30 * time.Second)
	canceledCutoff := now.Add(-caseWorktreeGCCanceledGrace)
	failedCutoff := now.Add(-caseWorktreeGCFailedGrace)

	type workerTarget struct {
		SessionID string
		OwnerID   string
	}
	rows, err := a.state.Query(ctx, `SELECT s.id, s.owner_id
		FROM aib_cp_sessions s
		JOIN aib_cases c ON c.id = s.meta#>>'{session,caseId}'
		JOIN aib_cp_machines m ON m.id = coalesce(s.worker_machine_id, s.machine_id)
		WHERE s.archived_at IS NULL
		  AND s.status IN ('closed','error','interrupted')
		  AND s.meta#>>'{session,worktree}' = 'true'
		  AND coalesce(s.meta#>>'{session,worktreeCleaned}','false') = 'false'
		  AND coalesce(s.meta#>>'{session,worktreeBranch}','') LIKE 'aib/case-%'
		  AND NOT m.revoked AND m.instance_id <> '' AND m.instance_id = s.instance_id AND m.last_seen >= $1
		  AND (
			(coalesce(c.parent_case_id,'') <> '' AND (
				c.status = 'succeeded'
				OR (c.status = 'canceled' AND c.updated_at <= $2)
				OR (c.status = 'failed' AND c.updated_at <= $3)
			))
			OR (coalesce(c.parent_case_id,'') = '' AND (
				(c.status = 'succeeded' AND coalesce(c.projection->>'mergedBackCommit','') <> '')
				OR (c.status = 'canceled' AND c.updated_at <= $2)
				OR (c.status = 'failed' AND c.updated_at <= $3)
			))
		  )
		  AND NOT EXISTS(
			SELECT 1 FROM aib_cp_operations o
			WHERE o.kind = 'worktree_cleanup' AND o.record->>'targetSessionId' = s.id
			  AND o.status = 'pending' AND o.expires_at > $4
		  )
		ORDER BY c.updated_at ASC, s.id ASC
		LIMIT $5`, onlineCutoff, canceledCutoff, failedCutoff, now, caseWorktreeGCBatchLimit)
	if err != nil {
		return err
	}
	workers, err := pgx.CollectRows(rows, pgx.RowToStructByPos[workerTarget])
	if err != nil {
		return err
	}
	var errs error
	for _, w := range workers {
		_, _, changes, qErr := a.control.Sessions.QueueWorktreeCleanup(ctx, w.OwnerID, w.SessionID, true, now)
		if qErr != nil {
			if isRetryableWorktreeGCError(qErr) {
				continue
			}
			errs = errors.Join(errs, qErr)
			continue
		}
		a.control.Publish(changes)
		slog.Info("Queued Case worker worktree GC", "sessionId", w.SessionID)
	}

	type preparedTarget struct {
		CommandID  string
		MachineID  string
		InstanceID string
		CaseID     string
		OwnerID    string
		ProjectID  string
		Cwd        string
		Branch     string
	}
	pRows, err := a.state.Query(ctx, `SELECT cmd.id, cmd.machine_id, cmd.instance_id, c.id, coalesce(c.projection->>'runAs', c.created_by),
		  CASE WHEN c.scope = 'project' THEN c.scope_id ELSE '' END,
		  coalesce(cmd.record#>>'{command,payload,worktreePath}',''),
		  coalesce(cmd.record#>>'{command,payload,branch}','')
		FROM aib_cp_commands cmd
		JOIN aib_cases c ON c.id = cmd.record#>>'{command,payload,caseExecution,caseId}'
		JOIN aib_cp_machines m ON m.id = cmd.machine_id
		WHERE cmd.kind = 'case_prepare'
		  AND NOT cmd.retired
		  AND cmd.result->>'ok' = 'true'
		  AND coalesce((cmd.record->>'worktreeCleaned')::boolean, false) = false
		  AND coalesce(cmd.record#>>'{command,payload,worktreePath}','') <> ''
		  AND coalesce(cmd.record#>>'{command,payload,branch}','') LIKE 'aib/case-%'
		  AND NOT m.revoked AND m.instance_id <> '' AND m.instance_id = cmd.instance_id AND m.last_seen >= $1
		  AND (
			(coalesce(c.parent_case_id,'') <> '' AND (
				c.status = 'succeeded'
				OR (c.status = 'canceled' AND c.updated_at <= $2)
				OR (c.status = 'failed' AND c.updated_at <= $3)
			))
			OR (coalesce(c.parent_case_id,'') = '' AND (
				(c.status = 'succeeded' AND coalesce(c.projection->>'mergedBackCommit','') <> '')
				OR (c.status = 'canceled' AND c.updated_at <= $2)
				OR (c.status = 'failed' AND c.updated_at <= $3)
			))
		  )
		  AND NOT EXISTS(
			SELECT 1 FROM aib_cp_operations o
			WHERE o.kind = 'worktree_cleanup' AND o.record->>'prepareCommandId' = cmd.id
			  AND o.status = 'pending' AND o.expires_at > $4
		  )
		ORDER BY c.updated_at ASC, cmd.id ASC
		LIMIT $5`, onlineCutoff, canceledCutoff, failedCutoff, now, caseWorktreeGCBatchLimit)
	if err != nil {
		return errors.Join(errs, err)
	}
	prepared, err := pgx.CollectRows(pRows, pgx.RowToStructByPos[preparedTarget])
	if err != nil {
		return errors.Join(errs, err)
	}
	for _, item := range prepared {
		_, _, changes, qErr := a.control.Sessions.QueuePreparedCaseWorktreeCleanup(
			ctx,
			sessions.Instance{MachineID: item.MachineID, InstanceID: item.InstanceID},
			item.OwnerID,
			item.ProjectID,
			item.CaseID,
			item.Cwd,
			item.Branch,
			item.CommandID,
			now,
		)
		if qErr != nil {
			if isRetryableWorktreeGCError(qErr) {
				continue
			}
			errs = errors.Join(errs, qErr)
			continue
		}
		a.control.Publish(changes)
		slog.Info("Queued prepared Case worktree GC", "caseId", item.CaseID, "prepareCommandId", item.CommandID)
	}
	return errs
}

func isRetryableWorktreeGCError(err error) bool {
	var prob *contract.Problem
	if !errors.As(err, &prob) {
		return false
	}
	switch prob.Code {
	case "WORKTREE_CLEANUP_PENDING", "WORKTREE_UNAVAILABLE", "INSTANCE_CHANGED", "SESSION_BUSY", "NOT_FOUND":
		return true
	default:
		return false
	}
}
