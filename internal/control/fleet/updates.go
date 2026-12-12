package fleet

import (
	"context"
	"errors"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

type NodeUpdateRequest struct {
	MachineID, Version string
	Force              bool
	RequireIdle        bool
	Automatic          bool
}

func (r *Repository) QueueNodeUpdate(ctx context.Context, owner string, q NodeUpdateRequest, now time.Time) (Command, contract.CommittedChanges, error) {
	if !releaseVersion(q.Version) {
		return Command{}, nil, invalid("A safe Node release version is required.")
	}
	var cmd Command
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		// Publication/deletion and dispatch take the same release-version lock.
		if err := lockRelease(ctx, tx, q.Version); err != nil {
			return err
		}
		m, err := readOwner(ctx, tx, owner, q.MachineID, now, true)
		if err != nil {
			return err
		}
		if !m.Online || m.ClusterID != "" || !m.SelfUpdate || m.SelfUpdateMode != "binary" {
			return conflict("NODE_UPDATE_UNAVAILABLE", "This online Node does not support binary self-update.")
		}
		if updateInFlight(m.UpdateStatus) {
			return conflict("NODE_UPDATE_PENDING", "A Node update is already in progress.")
		}
		if q.Automatic {
			var busy bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_sessions
                WHERE coalesce(worker_machine_id,machine_id)=$1 AND archived_at IS NULL
                AND status IN ('opening','running','waiting_permission','closing')) OR EXISTS(
                SELECT 1 FROM aib_cp_commands WHERE machine_id=$1 AND instance_id=$2 AND kind IN ('open','message')
                   AND result IS NULL AND NOT retired) OR EXISTS(
                SELECT 1 FROM aib_cp_node_update_jobs WHERE machine_id=$1 AND release_version=$3 AND status='failed')
                FROM aib_cp_machines WHERE id=$1`, m.ID, m.InstanceID, q.Version).Scan(&busy); err != nil {
				return err
			}
			if busy || m.Version == q.Version {
				return conflict("NODE_UPDATE_DEFERRED", "The Node is busy or this automatic update was already attempted.")
			}
		}
		release, err := readRelease(ctx, tx, q.Version)
		if err != nil {
			return err
		}
		a, ok := release.Artifacts[m.OS+"/"+m.Arch]
		if !ok {
			return conflict("NODE_BINARY_MISSING", "The release has no binary for this Node platform.")
		}
		payload := map[string]any{"version": q.Version, "os": m.OS, "arch": m.Arch, "sha256": a.SHA256,
			"size": a.Size, "requireIdle": q.RequireIdle, "force": q.Force}
		if m.SignedSelfUpdate && a.Signature != "" {
			payload["signature"] = a.Signature
		}
		cmd = commandFor(m.instance(), newID("command_"), "self_update", payload, now)
		if err := writeCommand(ctx, tx, m.instance(), cmd); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO aib_cp_node_update_jobs(command_id,machine_id,instance_id,release_version,status,updated_at)
            VALUES($1,$2,$3,$4,'pending',$5)`, cmd.ID, m.ID, m.InstanceID, q.Version, now)
		if err != nil {
			return err
		}
		return writeUpdateState(ctx, tx, m.ID, "pending", q.Version, "", now)
	})
	if err != nil {
		return Command{}, nil, err
	}
	return cmd, emit(changes(q.MachineID, "command", cmd.ID), q.MachineID, "machine", q.MachineID), nil
}

func updateInFlight(status string) bool {
	return status == "pending" || status == "downloading" || status == "restarting"
}

func writeUpdateState(ctx context.Context, tx pgx.Tx, id, status, version, message string, now time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE aib_cp_machines SET updated_at=$5,
        record=jsonb_set(record,'{machine}',record->'machine' ||
            jsonb_build_object('updateStatus',$2::text,'updateTargetVersion',$3::text,'updateError',$4::text)) WHERE id=$1`,
		id, status, version, message, now)
	return err
}

func (r *Repository) NoteDownload(ctx context.Context, node Node, version, platform string, now time.Time) (contract.CommittedChanges, error) {
	changed := false
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		m, err := readNode(ctx, tx, node, now, true)
		if err != nil {
			return err
		}
		if m.UpdateStatus != "pending" || m.UpdateTargetVersion != version || m.OS+"/"+m.Arch != platform {
			return nil
		}
		tag, err := tx.Exec(ctx, `UPDATE aib_cp_node_update_jobs SET status='downloading',updated_at=$4
            WHERE machine_id=$1 AND instance_id=$2 AND release_version=$3 AND status='pending'`, m.ID, m.InstanceID, version, now)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		changed = true
		return writeUpdateState(ctx, tx, m.ID, "downloading", version, "", now)
	})
	if err != nil || !changed {
		return nil, err
	}
	return changes(node.MachineID, "machine", node.MachineID), nil
}

func (r *Repository) AcknowledgeNodeUpdate(ctx context.Context, node Node, id string, ack CommandResult, now time.Time) (contract.CommittedChanges, error) {
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		m, err := requiredNode(ctx, tx, node, now, true)
		if err != nil {
			return err
		}
		status, message := "restarting", ""
		if !ack.OK {
			status, message = "failed", ack.Error
		}
		var version string
		err = tx.QueryRow(ctx, `UPDATE aib_cp_node_update_jobs SET status=$4,updated_at=$5
            WHERE command_id=$1 AND machine_id=$2 AND instance_id=$3 AND status IN ('pending','downloading')
            RETURNING release_version`, id, m.ID, m.InstanceID, status, now).Scan(&version)
		if err != nil {
			return ackRow(err)
		}
		if err := finishCommand(ctx, tx, node.Instance, id, "self_update", ack, now); err != nil {
			return err
		}
		return writeUpdateState(ctx, tx, m.ID, status, version, message, now)
	})
	if err != nil {
		return nil, err
	}
	return changes(node.MachineID, "machine", node.MachineID), nil
}

func observeNodeUpdate(ctx context.Context, tx pgx.Tx, m Machine, p NodeReport, now time.Time) (string, error) {
	if !(updateInFlight(m.UpdateStatus) && m.InstanceID != p.InstanceID ||
		m.UpdateStatus == "failed" && p.Version == m.UpdateTargetVersion && m.Version != p.Version) {
		return m.UpdateStatus, nil
	}
	status, nodeStatus := "failed", "failed"
	if p.Version == m.UpdateTargetVersion {
		status, nodeStatus = "succeeded", "idle"
	}
	var id string
	err := tx.QueryRow(ctx, `SELECT command_id FROM aib_cp_node_update_jobs WHERE machine_id=$1 AND release_version=$2
        AND status IN ('pending','downloading','restarting','failed') ORDER BY updated_at DESC,command_id DESC LIMIT 1`,
		m.ID, m.UpdateTargetVersion).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nodeStatus, nil
	}
	if err != nil {
		return "", err
	}
	_, err = tx.Exec(ctx, `UPDATE aib_cp_node_update_jobs SET status=$2,updated_at=$3 WHERE command_id=$1`, id, status, now)
	return nodeStatus, err
}

func (r *Repository) ReleaseTargets(ctx context.Context, ids []string, version string, now time.Time) (map[string]string, error) {
	if !releaseVersion(version) {
		return nil, invalid("Choose a valid Node release version.")
	}
	rows, err := pgutil.Executor(ctx, r.pool).Query(ctx, `SELECT id,owner_id FROM aib_cp_machines WHERE ($1::text[] IS NULL
		AND NOT revoked AND cluster_id IS NULL AND last_seen>$2 AND coalesce((record#>>'{machine,selfUpdate}')::boolean,false)
		AND record#>>'{machine,selfUpdateMode}'='binary' AND record#>>'{machine,version}'<>$3) OR id=ANY($1)`, ids, now.Add(-onlineTTL), version)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := map[string]string{}
	for rows.Next() {
		var id, owner string
		if err := rows.Scan(&id, &owner); err != nil {
			return nil, err
		}
		result[id] = owner
	}
	return result, rows.Err()
}
