package control

import (
	"context"
	"errors"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control/fleet"
	"github.com/ai-builder/controller/internal/control/sessions"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

type PrepareClusterAccount func(context.Context, pgx.Tx, sessions.ClusterOpen, fleet.Machine, time.Time) (bool, error)

func (s *Service) DispatchClusterSessions(ctx context.Context, prepare PrepareClusterAccount, now time.Time) error {
	rows, err := s.pool.Query(ctx, `SELECT q.session_id,q.cluster_id,s.owner_id,s.project_id,s.workspace_id,s.harness_id,
        s.meta#>>'{session,cwd}' FROM aib_cp_cluster_session_queue q JOIN aib_cp_sessions s ON s.id=q.session_id
        ORDER BY q.queued_at,q.session_id LIMIT 32`)
	if err != nil {
		return err
	}
	work, err := pgx.CollectRows(rows, pgx.RowToStructByPos[sessions.ClusterOpen])
	if err != nil {
		return err
	}
	var failures error
	for _, w := range work {
		err := pgutil.WithTransaction(ctx, s.pool, func(ctx context.Context, tx pgx.Tx) error {
			if w.ProjectID != "" {
				var role string
				err := tx.QueryRow(ctx, `SELECT role FROM aib_cp_project_members WHERE project_id=$1 AND user_id=$2 FOR SHARE`, w.ProjectID, w.OwnerID).Scan(&role)
				if errors.Is(err, pgx.ErrNoRows) || err == nil && role == "viewer" {
					return s.cancelClusterOpen(ctx, tx, w.SessionID, now)
				}
				if err != nil {
					return err
				}
			}
			var revoked bool
			if err := tx.QueryRow(ctx, `SELECT revoked FROM aib_cp_machines WHERE id=$1 FOR SHARE`, w.ClusterID).Scan(&revoked); err != nil {
				return err
			}
			if revoked {
				return s.cancelClusterOpen(ctx, tx, w.SessionID, now)
			}
			worker, err := s.Fleet.LockClusterWorker(ctx, tx, w.ClusterID, w.HarnessID, w.WorkspaceID, w.Cwd, now)
			if err != nil || worker.ID == "" {
				return err
			}
			if w.WorkspaceID != "" {
				var ready bool
				err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_workspaces WHERE id=$1 AND machine_id=$2
                    AND project_id=$3 AND NOT deleted AND status='ready' AND NOT needs_rebuild AND pending_command_id IS NULL)`,
					w.WorkspaceID, w.ClusterID, w.ProjectID).Scan(&ready)
				if err != nil || !ready {
					return err
				}
			}
			ready, err := prepare(ctx, tx, w, worker, now)
			if err != nil || !ready {
				return err
			}
			changes, err := s.Sessions.DispatchClusterOpenTx(ctx, tx, w, sessions.Instance{MachineID: worker.ID, InstanceID: worker.InstanceID}, now)
			if err == nil {
				s.publishAfter(ctx, changes)
			}
			return err
		})
		failures = errors.Join(failures, err)
	}
	return failures
}

func (s *Service) cancelClusterOpen(ctx context.Context, tx pgx.Tx, id string, now time.Time) error {
	_, changes, err := s.Sessions.CancelClusterOpenTx(ctx, tx, id, now)
	var p *contract.Problem
	if errors.As(err, &p) && p.Code == "SESSION_CHANGED" {
		return nil
	}
	if err == nil {
		s.publishAfter(ctx, changes)
	}
	return err
}
