package workspaces

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

type Kind string

const (
	Prepare   Kind = "workspace_prepare"
	Derive    Kind = "workspace_derive"
	Delete    Kind = "workspace_delete"
	Diff      Kind = "workspace_diff"
	MergeBack Kind = "workspace_merge_back"
	Probe     Kind = "workspace_probe"
	Files     Kind = "workspace_files"
)

type Node struct{ MachineID, InstanceID string }

type Command struct {
	ID        string         `json:"id"`
	MachineID string         `json:"machineId"`
	SessionID string         `json:"sessionId"`
	Type      Kind           `json:"type"`
	Payload   map[string]any `json:"payload"`
	CreatedAt time.Time      `json:"createdAt"`
}

type Request struct {
	WorkspaceID string
	Target      Node
	Kind        Kind
	// Only server-constructed, non-secret Node payload fields are persisted.
	Payload   map[string]any
	DependsOn string
	Version   int64
}

type Result struct {
	OK       bool            `json:"ok"`
	Error    string          `json:"error,omitempty"`
	DataHash string          `json:"dataHash,omitempty"`
	Value    json.RawMessage `json:"-"`
}

func lockNode(ctx context.Context, tx pgx.Tx, node Node) (cluster string, windows bool, err error) {
	err = tx.QueryRow(ctx, `SELECT coalesce(cluster_id,''),coalesce(record#>>'{machine,os}'='windows',false)
        FROM aib_cp_machines WHERE id=$1 AND instance_id=$2 AND instance_id<>'' AND NOT revoked FOR SHARE`,
		node.MachineID, node.InstanceID).Scan(&cluster, &windows)
	if errors.Is(err, pgx.ErrNoRows) {
		err = stale()
	}
	return
}

func checkDelete(ctx context.Context, tx pgx.Tx, id string) error {
	var inUse, hasChild bool
	err := tx.QueryRow(ctx, `SELECT
                EXISTS(SELECT 1 FROM aib_cp_sessions WHERE workspace_id=$1 AND archived_at IS NULL
                    AND status NOT IN ('closed','error','interrupted')),
                EXISTS(SELECT 1 FROM aib_cp_workspaces WHERE parent_workspace_id=$1 AND NOT deleted)`, id).
		Scan(&inUse, &hasChild)
	if err != nil {
		return err
	}
	if hasChild {
		return conflict("WORKSPACE_HAS_CHILDREN", "Delete child workspaces before their origin.")
	}
	if inUse {
		return conflict("WORKSPACE_IN_USE", "Close active sessions before deleting the workspace.")
	}
	return nil
}

func (r *Repository) DeleteMain(ctx context.Context, id string, authorize Authorize, now time.Time) error {
	return pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		if err := scopeWrite(ctx, tx, id, authorize); err != nil {
			return err
		}
		w, err := read(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if w.Kind != "main" {
			return invalid("Only main workspaces can be detached.")
		}
		if err := checkDelete(ctx, tx, id); err != nil {
			return err
		}
		if w.PendingCommandID != "" {
			if _, err := tx.Exec(ctx, `UPDATE aib_cp_commands SET retired=true,updated_at=$2 WHERE id=$1 AND result IS NULL`, w.PendingCommandID, now); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `UPDATE aib_cp_workspaces SET deleted=true,pending_command_id=NULL,version=version+1,updated_at=$2 WHERE id=$1`, id, now)
		return err
	})
}

func (r *Repository) Queue(ctx context.Context, req Request, authorize Authorize, now time.Time) (Command, error) {
	var command Command
	switch req.Kind {
	case Prepare, Derive, Delete, Diff, MergeBack, Probe, Files, CaseMergeBack:
	default:
		return command, invalid("Unknown workspace command.")
	}
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		if err := scopeWrite(ctx, tx, req.WorkspaceID, authorize); err != nil {
			return err
		}
		cluster, windows, err := lockNode(ctx, tx, req.Target)
		if err != nil {
			return err
		}
		w, err := read(ctx, tx, req.WorkspaceID, true)
		if err != nil {
			return err
		}
		if req.Target.MachineID != w.MachineID && cluster != w.MachineID ||
			w.WorkerMachineID != "" && (w.WorkerMachineID != req.Target.MachineID || w.WorkerInstanceID != req.Target.InstanceID) {
			return stale()
		}
		if w.PendingCommandID != "" {
			return conflict("WORKSPACE_OPERATION_PENDING", "A workspace command is already pending.")
		}
		if w.Version != req.Version {
			return conflict("VERSION_CONFLICT", "The workspace version changed.")
		}
		if (req.Kind == Derive || req.Kind == MergeBack) && w.Kind != "branch" || req.Kind == Prepare && w.Kind != "main" {
			return invalid("This command does not support the workspace kind.")
		}
		if req.Kind == CaseMergeBack && (w.NeedsRebuild || w.Status != "ready") {
			return stale()
		}
		if req.Kind == Delete {
			if w.Kind != "branch" {
				return invalid("Only branch workspaces can be deleted on a Node.")
			}
			if err := checkDelete(ctx, tx, w.ID); err != nil {
				return err
			}
		}
		if req.DependsOn != "" {
			var parent string
			err := tx.QueryRow(ctx, `SELECT workspace_id FROM aib_cp_commands WHERE id=$1 AND NOT retired
                AND machine_id=$2 AND instance_id=$3 AND kind IN ('workspace_prepare','workspace_derive')
                AND (result IS NULL OR result->>'ok'='true')`, req.DependsOn, req.Target.MachineID, req.Target.InstanceID).Scan(&parent)
			if errors.Is(err, pgx.ErrNoRows) {
				return stale()
			}
			if err != nil {
				return err
			}
			if parent != w.ParentWorkspaceID && parent != w.ID {
				return stale()
			}
		}
		payload := make(map[string]any, len(req.Payload)+1)
		for k, v := range req.Payload {
			payload[k] = v
		}
		switch req.Kind {
		case Probe, Files:
			// Probe scope is the first-class workspace directory, never a location fallback.
			if err := scopeProbe(w, req.Kind, windows, payload); err != nil {
				return err
			}
		case CaseMergeBack:
			// Node validates exact payload keys for case_merge_back.
		default:
			payload["workspace"] = w.Workspace
		}
		if req.Kind == Prepare && len(w.BootstrapManifest) > 0 {
			payload["repoManifest"] = w.BootstrapManifest
			payload["createDirectory"] = true
		}
		if err := rebuildPayload(ctx, tx, w, req, payload); err != nil {
			return err
		}
		var id [16]byte
		rand.Read(id[:])
		command = Command{ID: "command_" + hex.EncodeToString(id[:]), MachineID: req.Target.MachineID, Type: req.Kind, Payload: payload, CreatedAt: now}
		_, err = tx.Exec(ctx, `INSERT INTO aib_cp_commands(id,machine_id,instance_id,workspace_id,kind,depends_on,record,updated_at)
            VALUES($1,$2,$3,$4,$5,nullif($6,''),jsonb_build_object('command',$7::jsonb),$8)`,
			command.ID, command.MachineID, req.Target.InstanceID, w.ID, req.Kind, req.DependsOn, command, now)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE aib_cp_workspaces SET pending_command_id=$2,version=version+1,updated_at=$3,
            status=CASE WHEN $4='workspace_delete' THEN 'deleting' ELSE status END WHERE id=$1`, w.ID, command.ID, now, req.Kind)
		return err
	})
	if err != nil {
		return Command{}, err
	}
	return command, nil
}

func (r *Repository) Pending(ctx context.Context, node Node, limit int) ([]Command, error) {
	rows, err := r.pool.Query(ctx, `SELECT c.record->'command'
        FROM aib_cp_commands c JOIN aib_cp_machines m ON m.id=c.machine_id
        JOIN aib_cp_workspaces w ON w.id=c.workspace_id AND w.pending_command_id=c.id
        LEFT JOIN aib_cp_commands d ON d.id=c.depends_on
        WHERE c.machine_id=$1 AND c.instance_id=$2 AND m.instance_id=$2 AND NOT m.revoked
            AND c.workspace_id IS NOT NULL AND NOT c.retired AND c.result IS NULL AND NOT w.deleted
            AND (c.depends_on IS NULL OR d.result->>'ok'='true')
        ORDER BY c.ord LIMIT $3`, node.MachineID, node.InstanceID, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[Command])
}

func (r *Repository) Settle(ctx context.Context, node Node, id string, result Result, now time.Time) (Record, error) {
	// The adapter passes the existing command result body, stripped of transport fields.
	if len(result.Value) > 768<<10 || len(result.Value) > 0 && (result.Value[0] != '{' || !json.Valid(result.Value)) ||
		result.OK && len(result.Value) == 0 {
		return Record{}, invalid("Workspace command requires a bounded JSON result object.")
	}
	var w Record
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		cluster, windows, err := lockNode(ctx, tx, node)
		if err != nil {
			return err
		}
		var workspaceID string
		var kind Kind
		err = tx.QueryRow(ctx, `SELECT workspace_id,kind FROM aib_cp_commands WHERE id=$1 AND machine_id=$2
            AND instance_id=$3 AND workspace_id IS NOT NULL AND NOT retired AND result IS NULL
            AND (depends_on IS NULL OR EXISTS(SELECT 1 FROM aib_cp_commands d
                WHERE d.id=aib_cp_commands.depends_on AND d.result->>'ok'='true'))`, id, node.MachineID, node.InstanceID).
			Scan(&workspaceID, &kind)
		if errors.Is(err, pgx.ErrNoRows) {
			return stale()
		}
		if err != nil {
			return err
		}
		w, err = read(ctx, tx, workspaceID, true)
		if err != nil {
			return err
		}
		if w.PendingCommandID != id || w.MachineID != node.MachineID && cluster != w.MachineID ||
			w.WorkerMachineID != "" && (w.WorkerMachineID != node.MachineID || w.WorkerInstanceID != node.InstanceID) {
			return stale()
		}
		if kind == CaseDiff || kind == CaseMerge || kind == CasePrepare {
			if result.OK {
				var input GitPayload
				if err := tx.QueryRow(ctx, `SELECT record#>'{command,payload}' FROM aib_cp_commands WHERE id=$1`, id).Scan(&input); err != nil {
					return err
				}
				if _, err := verifyGit(kind, input, result.Value); err != nil {
					return err
				}
			}
		} else if err := applyResult(&w, kind, result, windows); err != nil {
			return err
		}
		deleted := kind == Delete && result.OK
		tag, err := tx.Exec(ctx, `UPDATE aib_cp_commands SET result=$4,workspace_result=$5,updated_at=$6,
            record=record-ARRAY['gitCredentialCipher','gitCredentialsCipher']
            WHERE id=$1 AND machine_id=$2 AND instance_id=$3 AND result IS NULL AND NOT retired`,
			id, node.MachineID, node.InstanceID, result, result.Value, now)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return stale()
		}
		if result.OK && (kind == Prepare || kind == Derive) && cluster != "" {
			var ephemeral bool
			if err := tx.QueryRow(ctx, `SELECT coalesce(record#>>'{machine,clusterConfig,workspaceStorage}' <> 'pvc',false)
                FROM aib_cp_machines WHERE id=$1`, w.MachineID).Scan(&ephemeral); err != nil {
				return err
			}
			if ephemeral {
				w.WorkerMachineID, w.WorkerInstanceID = node.MachineID, node.InstanceID
			}
		}
		w.PendingCommandID, w.UpdatedAt, w.Version = "", now, w.Version+1
		data := workspacePayload{Workspace: w.Workspace, BootstrapManifest: w.BootstrapManifest, IncludeUncommitted: w.IncludeUncommitted}
		_, err = tx.Exec(ctx, `UPDATE aib_cp_workspaces SET pending_command_id=NULL,version=$2,path=$3,status=$4,
            needs_rebuild=$5,deleted=$6,record=$7,updated_at=$8,worker_machine_id=nullif($9,''),worker_instance_id=nullif($10,'') WHERE id=$1`,
			w.ID, w.Version, w.Path, w.Status, w.NeedsRebuild, deleted, data, now, w.WorkerMachineID, w.WorkerInstanceID)
		return err
	})
	if err != nil {
		return Record{}, err
	}
	return w, nil
}

// Outcome is available to the authenticated workspace owner or project member.
func (r *Repository) Outcome(ctx context.Context, id string, authorize Authorize) (Result, error) {
	var result Result
	err := pgx.BeginTxFunc(ctx, r.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var scope Scope
		var value json.RawMessage
		var receipt *Result
		var retired bool
		err := tx.QueryRow(ctx, `SELECT w.project_id,w.owner_id,w.machine_id,w.path,c.result,c.workspace_result,c.retired FROM aib_cp_commands c
            JOIN aib_cp_workspaces w ON w.id=c.workspace_id WHERE c.id=$1`, id).Scan(&scope.ProjectID, &scope.OwnerID, &scope.MachineID, &scope.Path, &receipt, &value, &retired)
		if errors.Is(err, pgx.ErrNoRows) {
			return missing()
		}
		if err != nil {
			return err
		}
		if err = authorize(ctx, tx, scope, false); err != nil {
			return err
		}
		if retired {
			return stale()
		}
		if receipt == nil {
			return conflict("WORKSPACE_OPERATION_PENDING", "The workspace command is pending.")
		}
		result = *receipt
		result.Value = value
		return nil
	})
	return result, err
}

func applyResult(w *Record, kind Kind, result Result, windows bool) error {
	if !result.OK {
		if kind == Prepare || kind == Derive || kind == Delete {
			w.Error = result.Error
			if kind == Delete {
				w.Status = "ready"
			} else if !w.NeedsRebuild {
				w.Status = "error"
			}
		}
		return nil
	}
	switch kind {
	case Prepare, Derive:
		var actual Workspace
		if json.Unmarshal(result.Value, &actual) != nil || actual.ID != w.ID || actual.Kind != w.Kind ||
			!sameDirectory(actual.Path, w.Path, windows) || len(actual.Repos) > 128 ||
			actual.HasGit != (len(actual.Repos) > 0) || kind == Derive && (actual.ParentWorkspaceID != w.ParentWorkspaceID ||
			actual.BranchName != w.BranchName || !sameDirectory(actual.OriginPath, w.OriginPath, windows)) {
			return invalid("Node returned invalid workspace identity, paths or repositories.")
		}
		if actual.Repos == nil {
			actual.Repos = []RepoSnapshot{}
		}
		w.Path, w.Repos, w.HasGit, w.BaseRef = actual.Path, actual.Repos, actual.HasGit, actual.BaseRef
		w.Status, w.Error, w.NeedsRebuild = "ready", "", false
	case Diff:
		var diff struct {
			WorkspaceID string `json:"workspaceId"`
		}
		if json.Unmarshal(result.Value, &diff) != nil || diff.WorkspaceID != w.ID {
			return invalid("Node returned a diff for the wrong workspace.")
		}
	case MergeBack, CaseMergeBack, Delete:
		var outcome struct {
			Merged  bool `json:"merged"`
			Deleted bool `json:"deleted"`
		}
		if json.Unmarshal(result.Value, &outcome) != nil || (kind == MergeBack || kind == CaseMergeBack) && !outcome.Merged || kind == Delete && !outcome.Deleted {
			return invalid("Node did not confirm the workspace operation.")
		}
	}
	return nil
}

func stale() error {
	return conflict("WORKSPACE_OPERATION_INTERRUPTED", "The workspace command or Node instance is no longer current.")
}
