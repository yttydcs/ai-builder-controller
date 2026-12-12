package control

import (
	"context"
	"errors"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control/workspaces"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

type clusterWorkspace struct {
	ID, OwnerID, ProjectID, MachineID, Cwd, Kind string
	Version                                      int64
	IncludeUncommitted                           bool
}

func (s *Service) RestoreClusterWorkspaces(ctx context.Context, now time.Time) error {
	rows, err := s.pool.Query(ctx, `SELECT w.id,w.owner_id,w.project_id,w.machine_id,w.path,w.record#>>'{workspace,kind}',
        w.version,coalesce((w.record->>'includeUncommitted')::bool,false)
        FROM aib_cp_workspaces w JOIN aib_cp_machines c ON c.id=w.machine_id
        WHERE c.kind='kubernetes_cluster' AND NOT c.revoked AND NOT w.deleted AND w.pending_command_id IS NULL
            AND (w.status='provisioning' OR w.needs_rebuild) AND coalesce(w.record#>>'{workspace,error}','')=''
            AND (w.parent_workspace_id IS NULL OR EXISTS(SELECT 1 FROM aib_cp_workspaces p WHERE p.id=w.parent_workspace_id
                AND p.status='ready' AND NOT p.needs_rebuild AND p.pending_command_id IS NULL AND NOT p.deleted))
        ORDER BY w.updated_at,w.id LIMIT 32`)
	if err != nil {
		return err
	}
	work, err := pgx.CollectRows(rows, pgx.RowToStructByPos[clusterWorkspace])
	if err != nil {
		return err
	}
	var failures error
	for _, w := range work {
		err := s.restoreClusterWorkspace(ctx, w, now)
		var problem *contract.Problem
		if errors.As(err, &problem) && problem.Code == "WORKSPACE_REBUILD_SOURCE_MISSING" {
			err = pgutil.Transact(ctx, s.pool, func(tx pgx.Tx) error {
				return s.Workspaces.ClusterRebuildFailedTx(ctx, tx, w.ID, problem.Message, now)
			})
			if err == nil {
				s.Publish(contract.CommittedChanges{{Kind: "workspace", ID: contract.EntityID(w.ID)}})
			}
		}
		failures = errors.Join(failures, err)
	}
	return failures
}

func (s *Service) restoreClusterWorkspace(ctx context.Context, w clusterWorkspace, now time.Time) error {
	return pgutil.WithTransaction(ctx, s.pool, func(ctx context.Context, tx pgx.Tx) error {
		authorize := func(ctx context.Context, tx pgx.Tx, scope workspaces.Scope, _ bool) error {
			if scope.OwnerID != w.OwnerID || scope.ProjectID != w.ProjectID || scope.MachineID != w.MachineID || scope.Path != w.Cwd {
				return contract.NewProblem(409, "VERSION_CONFLICT", "The workspace changed.")
			}
			if scope.ProjectID != "" {
				var role string
				err := tx.QueryRow(ctx, `SELECT role FROM aib_cp_project_members WHERE project_id=$1 AND user_id=$2 FOR SHARE`,
					scope.ProjectID, scope.OwnerID).Scan(&role)
				if errors.Is(err, pgx.ErrNoRows) || err == nil && role == "viewer" {
					return contract.NewProblem(403, "PROJECT_READ_ONLY", "The workspace owner cannot restore this project workspace.")
				}
				if err != nil {
					return err
				}
			}
			return nil
		}
		if err := authorize(ctx, tx, workspaces.Scope{OwnerID: w.OwnerID, ProjectID: w.ProjectID, MachineID: w.MachineID, Path: w.Cwd}, true); err != nil {
			return err
		}
		var revoked bool
		if err := tx.QueryRow(ctx, `SELECT revoked FROM aib_cp_machines WHERE id=$1 FOR SHARE`, w.MachineID).Scan(&revoked); err != nil || revoked {
			return err
		}
		worker, err := s.Fleet.LockClusterWorker(ctx, tx, w.MachineID, "", w.ID, w.Cwd, now)
		if err != nil || worker.ID == "" {
			return err
		}
		kind := workspaces.Prepare
		if w.Kind == "branch" {
			kind = workspaces.Derive
		}
		payload := map[string]any{"includeUncommitted": w.IncludeUncommitted}
		if kind == workspaces.Prepare {
			payload["createDirectory"] = true
		}
		cmd, err := s.Workspaces.Queue(ctx, workspaces.Request{WorkspaceID: w.ID, Target: workspaces.Node{MachineID: worker.ID, InstanceID: worker.InstanceID},
			Version: w.Version, Kind: kind, Payload: payload}, authorize, now)
		if err == nil {
			s.publishAfter(ctx, contract.CommittedChanges{{Kind: "workspace", ID: contract.EntityID(w.ID), MachineID: contract.EntityID(worker.ID)},
				{Kind: "command", ID: contract.EntityID(cmd.ID), MachineID: contract.EntityID(worker.ID)}})
		}
		return err
	})
}

func (s *Service) RetryClusterWorkspace(ctx context.Context, id, cluster string, authorize workspaces.Authorize, now time.Time) error {
	return pgutil.Transact(ctx, s.pool, func(tx pgx.Tx) error {
		if err := s.Workspaces.RetryClusterRebuildTx(ctx, tx, id, authorize, now); err != nil {
			return err
		}
		return s.Fleet.WakeReconciliation(ctx, cluster, now)
	})
}
