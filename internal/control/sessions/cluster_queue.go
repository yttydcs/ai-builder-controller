package sessions

import (
	"context"
	"errors"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

func reserveClusterOpen(ctx context.Context, tx pgx.Tx, cluster, harness string, now time.Time) error {
	var maxReplicas int
	err := tx.QueryRow(ctx, `SELECT (m.record#>>'{machine,clusterConfig,maxReplicas}')::int FROM aib_cp_machines m
        JOIN aib_cp_cluster_reconcile r ON r.machine_id=m.id WHERE m.id=$1 AND m.kind='kubernetes_cluster' AND NOT m.revoked
        AND EXISTS(SELECT 1 FROM jsonb_array_elements(m.record#>'{machine,harnesses}') h WHERE h->>'id'=$2) FOR UPDATE OF r`, cluster, harness).Scan(&maxReplicas)
	if errors.Is(err, pgx.ErrNoRows) {
		return conflict("CLUSTER_UNAVAILABLE", "The cluster or selected Harness is unavailable.")
	}
	if err != nil {
		return err
	}
	var waiting int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM aib_cp_cluster_session_queue WHERE cluster_id=$1`, cluster).Scan(&waiting); err != nil {
		return err
	}
	if waiting >= maxReplicas*2 {
		return conflict("CLUSTER_BUSY", "The cluster queue is full. Wait for existing sessions to start.")
	}
	_, err = tx.Exec(ctx, `UPDATE aib_cp_cluster_reconcile SET due_at=least(due_at,$2) WHERE machine_id=$1`, cluster, now)
	return err
}

type ClusterOpen struct {
	SessionID, ClusterID, OwnerID, ProjectID, WorkspaceID, HarnessID, Cwd string
}

func (r *Repository) reopenClusterSessionTx(ctx context.Context, tx pgx.Tx, previous Session, endpoint string, now time.Time) (Session, contract.CommittedChanges, error) {
	if err := reserveClusterOpen(ctx, tx, previous.MachineID, previous.HarnessID, now); err != nil {
		return Session{}, nil, err
	}
	s, err := readSession(ctx, tx, previous.ID, true)
	if err != nil {
		return Session{}, nil, err
	}
	if s.Version != previous.Version || s.ArchivedAt != nil || !s.Hibernated && !terminal(s.Status) {
		return Session{}, nil, conflict("SESSION_CHANGED", "The session changed while scheduling its next execution.")
	}
	payload := map[string]any{"harnessId": s.HarnessID, "cwd": s.Cwd, "title": s.Title, "projectId": s.ProjectID, "autoApprove": s.AutoApprove}
	if s.ModelID != "" {
		payload["modelId"] = s.ModelID
	}
	if len(s.ConfigOptions) > 0 {
		payload["configOptions"] = s.ConfigOptions
	}
	if s.NativeSessionID != "" && s.Capabilities.Resume {
		payload["resumeSessionId"] = s.NativeSessionID
		payload["suppressReplay"] = true
	}
	if s.Worktree {
		payload["worktree"], payload["locationMode"] = true, "attached"
		if s.WorktreeSourceCwd != "" {
			payload["archiveWorktreeSource"] = s.WorktreeSourceCwd
		}
	}
	if s.PlatformArchived {
		payload["restoreArchive"] = true
	}
	if _, err := tx.Exec(ctx, `UPDATE aib_cp_commands SET retired=true,updated_at=$2
		WHERE session_id=$1 AND NOT retired AND result IS NULL`, s.ID, now); err != nil {
		return Session{}, nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE aib_cp_sessions SET worker_machine_id=NULL,instance_id='',runtime_token_hash=NULL WHERE id=$1`, s.ID); err != nil {
		return Session{}, nil, err
	}
	if err := clearDeviceGrants(ctx, tx, s.ID); err != nil {
		return Session{}, nil, err
	}
	s.Error, s.Status, s.Hibernated, s.NeedsArchiveRestore = "", "opening", false, s.PlatformArchived
	s.AllowNativeIDReset = s.NativeSessionID != ""
	s.PortableThrough = s.LastSeq
	s.ExecutionEpoch++
	if err := saveSession(ctx, tx, s, now); err != nil {
		return Session{}, nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO aib_cp_cluster_session_queue(session_id,cluster_id,payload,endpoint,queued_at)
		VALUES($1,$2,$3,$4,$5)`, s.ID, s.MachineID, payload, endpoint, now); err != nil {
		return Session{}, nil, err
	}
	return s, sessionChanges(s), nil
}

// ReopenClusterTx parks a prompt until a Worker has been staged and the
// workspace is ready. The retired execution cannot write into the new epoch.
func (r *Repository) ReopenClusterTx(ctx context.Context, tx pgx.Tx, previous Session, endpoint, receipt string, in InboxEntry, now time.Time) (InboxEntry, contract.CommittedChanges, error) {
	s, _, err := r.reopenClusterSessionTx(ctx, tx, previous, endpoint, now)
	if err != nil {
		return InboxEntry{}, nil, err
	}
	return r.EnqueueInboxTx(ctx, tx, s.ID, receipt, in, now)
}

func (r *Repository) DispatchClusterOpenTx(ctx context.Context, tx pgx.Tx, in ClusterOpen, target Instance, now time.Time) (contract.CommittedChanges, error) {
	s, err := readSession(ctx, tx, in.SessionID, true)
	if err != nil {
		return nil, err
	}
	var payload map[string]any
	var endpoint string
	err = tx.QueryRow(ctx, `DELETE FROM aib_cp_cluster_session_queue WHERE session_id=$1 AND cluster_id=$2 RETURNING payload,endpoint`, s.ID, s.MachineID).Scan(&payload, &endpoint)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if s.InstanceID != "" || s.Status != "opening" || s.ArchivedAt != nil {
		return nil, nil
	}
	if _, err := tx.Exec(ctx, `UPDATE aib_cp_sessions SET worker_machine_id=$2,instance_id=$3,version=version+1,updated_at=$4 WHERE id=$1`,
		s.ID, target.MachineID, target.InstanceID, now); err != nil {
		return nil, err
	}
	payload["persistArchive"] = true
	if s.WorkspaceID != "" {
		var workspace map[string]any
		var path, storage string
		if err := tx.QueryRow(ctx, `SELECT w.record->'workspace',w.path,m.record#>>'{machine,clusterConfig,workspaceStorage}'
			FROM aib_cp_workspaces w JOIN aib_cp_machines m ON m.id=w.machine_id WHERE w.id=$1`,
			s.WorkspaceID).Scan(&workspace, &path, &storage); err != nil {
			return nil, err
		}
		payload["workspace"] = workspace
		if s.ProjectID != "" {
			payload["scopeCwd"] = path
		}
		if s.NeedsArchiveRestore && !s.Worktree && storage != "pvc" {
			payload["restoreNativeOnly"] = true
		}
	}
	command := Command{ID: newID("command_"), MachineID: target.MachineID, SessionID: s.ID, Type: "open", Payload: payload, CreatedAt: now}
	if err := insertCommand(ctx, tx, target, command, s.ExecutionEpoch, now); err != nil {
		return nil, err
	}
	if err := r.setRuntimeToken(ctx, tx, s.ID, command.ID, endpoint); err != nil {
		return nil, err
	}
	s.WorkerMachineID = target.MachineID
	return append(sessionChanges(s), commandChange(command)...), nil
}

func (r *Repository) CancelClusterOpenTx(ctx context.Context, tx pgx.Tx, id string, now time.Time) (Session, contract.CommittedChanges, error) {
	s, err := readSession(ctx, tx, id, true)
	if err != nil {
		return s, nil, err
	}
	tag, err := tx.Exec(ctx, `DELETE FROM aib_cp_cluster_session_queue WHERE session_id=$1`, id)
	if err != nil {
		return s, nil, err
	}
	if tag.RowsAffected() == 0 || s.InstanceID != "" || s.Status != "opening" {
		return s, nil, conflict("SESSION_CHANGED", "The session has been assigned. Retry the close request.")
	}
	s.Status = "closed"
	err = saveSession(ctx, tx, s, now)
	return s, sessionChanges(s), err
}

// ReclaimClusterWorker asks the active Node to persist its idle sessions
// before the fleet may delete its Pod.
func (r *Repository) ReclaimClusterWorker(ctx context.Context, machine string, now time.Time) (contract.CommittedChanges, error) {
	var out contract.CommittedChanges
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		target := Instance{MachineID: machine}
		err := tx.QueryRow(ctx, `SELECT m.instance_id FROM aib_cp_machines m JOIN aib_cp_cluster_workers w ON w.machine_id=m.id
			WHERE m.id=$1 AND NOT m.revoked AND w.phase='draining' FOR SHARE OF m`, machine).Scan(&target.InstanceID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id FROM aib_cp_sessions s WHERE worker_machine_id=$1 AND instance_id=$2 AND status='idle'
			AND archived_at IS NULL AND NOT coalesce((meta->>'hibernated')::boolean,false) AND NOT EXISTS(
				SELECT 1 FROM aib_cp_commands c WHERE c.session_id=s.id AND NOT c.retired AND c.result IS NULL)
			ORDER BY id FOR UPDATE`, machine, target.InstanceID)
		if err != nil {
			return err
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, id := range ids {
			_, changes, err := r.QueueTx(ctx, tx, target, Command{SessionID: id, Type: "reclaim"}, now)
			if err != nil {
				return err
			}
			out = append(out, changes...)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func clusterReclaimPending(ctx context.Context, tx pgx.Tx, session string) (bool, error) {
	var pending bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_commands WHERE session_id=$1
		AND kind='reclaim' AND NOT retired AND result IS NULL)`, session).Scan(&pending)
	return pending, err
}
