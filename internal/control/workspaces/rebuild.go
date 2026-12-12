package workspaces

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

// ReconcileNode retires work delivered to a superseded instance. The fleet
// invokes it after persisting the instance change or revoking the machine.
func (r *Repository) ReconcileNode(ctx context.Context, previous Node, now time.Time) error {
	_, err := r.ReconcileNodeWithChanges(ctx, previous, now)
	return err
}

func (r *Repository) ReconcileNodeWithChanges(ctx context.Context, previous Node, now time.Time) (contract.CommittedChanges, error) {
	var out contract.CommittedChanges
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		var changed bool
		if err := tx.QueryRow(ctx, `SELECT revoked OR instance_id<>$2 FROM aib_cp_machines WHERE id=$1 FOR SHARE`,
			previous.MachineID, previous.InstanceID).Scan(&changed); err != nil {
			return err
		}
		if !changed {
			return nil
		}
		rows, err := tx.Query(ctx, `WITH retired AS (
            UPDATE aib_cp_commands SET retired=true,updated_at=$3 WHERE workspace_id IS NOT NULL
                AND machine_id=$1 AND instance_id=$2 AND result IS NULL AND NOT retired RETURNING id,kind
        ), changed AS (
        UPDATE aib_cp_workspaces w SET
            pending_command_id=CASE WHEN w.pending_command_id IN (SELECT id FROM retired) THEN NULL ELSE w.pending_command_id END,
            worker_machine_id=CASE WHEN worker_machine_id=$1 AND worker_instance_id=$2 THEN NULL ELSE worker_machine_id END,
            worker_instance_id=CASE WHEN worker_machine_id=$1 AND worker_instance_id=$2 THEN NULL ELSE worker_instance_id END,
            needs_rebuild=needs_rebuild OR coalesce(worker_machine_id=$1 AND worker_instance_id=$2,false) AND status='ready'
                AND NOT EXISTS(SELECT 1 FROM aib_cp_machines c WHERE c.id=w.machine_id AND c.record#>>'{machine,clusterConfig,workspaceStorage}'='pvc'),
            status=CASE WHEN status='deleting' AND w.pending_command_id IN (SELECT id FROM retired) THEN 'ready'
                        WHEN status='provisioning' AND w.pending_command_id IN (SELECT id FROM retired)
                         AND NOT EXISTS(SELECT 1 FROM aib_cp_machines c WHERE c.id=w.machine_id AND c.kind='kubernetes_cluster')
                        THEN 'error' ELSE status END,
            version=version+1,updated_at=$3
        WHERE NOT deleted AND (worker_machine_id=$1 AND worker_instance_id=$2 OR w.pending_command_id IN (SELECT id FROM retired)) RETURNING w.id
        ) SELECT 'workspace',id FROM changed UNION ALL SELECT 'command',id FROM retired`, previous.MachineID, previous.InstanceID, now)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (contract.Change, error) {
			c := contract.Change{MachineID: contract.EntityID(previous.MachineID)}
			err := row.Scan(&c.Kind, &c.ID)
			return c, err
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func rebuildPayload(ctx context.Context, tx pgx.Tx, w Record, req Request, payload map[string]any) error {
	if !w.NeedsRebuild || req.Kind != Prepare && req.Kind != Derive {
		return nil
	}
	payload["rebuild"] = true
	var archiveID string
	if err := tx.QueryRow(ctx, `SELECT coalesce((
        SELECT s.id FROM aib_cp_sessions s JOIN aib_cp_session_archives a ON a.session_id=s.id
        WHERE s.workspace_id=$1 AND s.project_id=$2 AND s.machine_id=$3 AND s.meta#>>'{session,cwd}'=$4
          AND NOT coalesce((s.meta#>>'{session,worktree}')::boolean,false)
        ORDER BY s.archive_updated_at DESC NULLS LAST,s.id LIMIT 1
    ),'')`, w.ID, w.ProjectID, w.MachineID, w.Path).Scan(&archiveID); err != nil {
		return err
	}
	if archiveID != "" {
		payload["workspaceArchiveSessionId"] = archiveID
	}
	if req.Kind == Prepare {
		payload["createDirectory"] = true
		if len(w.BootstrapManifest) == 0 && w.HasGit && archiveID == "" {
			manifest, err := manifestFromRepos(w.Repos)
			if err != nil {
				return err
			}
			payload["repoManifest"] = manifest
		}
		return nil
	}
	parent, err := read(ctx, tx, w.ParentWorkspaceID, false)
	if err != nil {
		return err
	}
	if parent.Status != "ready" || parent.NeedsRebuild && (parent.PendingCommandID == "" || parent.PendingCommandID != req.DependsOn) {
		return conflict("WORKSPACE_REBUILD_SOURCE_MISSING", "Restore the workspace origin before rebuilding this branch.")
	}
	return nil
}

func manifestFromRepos(repos []RepoSnapshot) (json.RawMessage, error) {
	type entry struct {
		RelPath       string `json:"relPath"`
		RemoteURL     string `json:"remoteUrl"`
		DefaultBranch string `json:"defaultBranch,omitempty"`
	}
	var manifest struct {
		PrimaryRemoteURL string  `json:"primaryRemoteUrl,omitempty"`
		DefaultBranch    string  `json:"defaultBranch,omitempty"`
		Subrepos         []entry `json:"subrepos,omitempty"`
	}
	for _, r := range repos {
		u, err := url.Parse(r.RemoteURL)
		validURL := err == nil && u.Host != "" && (u.User == nil || u.Scheme == "ssh" && u.User.String() == "git") &&
			(u.Scheme == "https" || u.Scheme == "http" || u.Scheme == "git" || u.Scheme == "ssh")
		host, path, gitSSH := strings.Cut(strings.TrimPrefix(r.RemoteURL, "git@"), ":")
		if !validURL && !(strings.HasPrefix(r.RemoteURL, "git@") && gitSSH && host != "" && !strings.ContainsAny(host, "/@") && path != "") {
			return nil, conflict("WORKSPACE_REBUILD_SOURCE_MISSING", "The workspace needs a repository manifest or a valid archive.")
		}
		if r.RelPath == "." {
			manifest.PrimaryRemoteURL, manifest.DefaultBranch = r.RemoteURL, r.Branch
		} else {
			name, ok := contract.MachinePath("/"+r.RelPath, false)
			if !ok || name != "/"+r.RelPath || strings.HasPrefix(r.RelPath, "/") {
				return nil, conflict("WORKSPACE_REBUILD_SOURCE_MISSING", "The repository path cannot be restored safely.")
			}
			manifest.Subrepos = append(manifest.Subrepos, entry{r.RelPath, r.RemoteURL, r.Branch})
		}
	}
	return json.Marshal(manifest)
}

func (r *Repository) ClusterRebuildFailedTx(ctx context.Context, tx pgx.Tx, id string, cause string, now time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE aib_cp_workspaces SET version=version+1,updated_at=$2,
        record=jsonb_set(record,'{workspace,error}',to_jsonb($3::text)),status=CASE WHEN status='provisioning' THEN 'error' ELSE status END
        WHERE id=$1 AND NOT deleted AND pending_command_id IS NULL`, id, now, cause)
	return err
}

func (r *Repository) RetryClusterRebuildTx(ctx context.Context, tx pgx.Tx, id string, authorize Authorize, now time.Time) error {
	if err := scopeWrite(ctx, tx, id, authorize); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE aib_cp_workspaces SET version=version+1,updated_at=$2,
        record=record ||jsonb_build_object('workspace',(record->'workspace')-'error')
        WHERE id=$1 AND needs_rebuild AND NOT deleted AND pending_command_id IS NULL`, id, now)
	return err
}
