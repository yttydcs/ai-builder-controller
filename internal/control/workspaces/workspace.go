// Package workspaces owns the durable workspace and Node command lifecycle.
package workspaces

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Repository struct{ pool *pgxpool.Pool }

func New(pool *pgxpool.Pool) *Repository { return &Repository{pool: pool} }

type RepoSnapshot struct {
	RelPath    string `json:"relPath"`
	RemoteURL  string `json:"remoteUrl,omitempty"`
	Branch     string `json:"branch,omitempty"`
	BaseBranch string `json:"baseBranch,omitempty"`
	BaseCommit string `json:"baseCommit,omitempty"`
	Dirty      bool   `json:"dirty"`
}

type SessionRef struct {
	SessionID       string `json:"sessionId"`
	Title           string `json:"title"`
	Status          string `json:"status"`
	HarnessID       string `json:"harnessId"`
	Role            string `json:"role,omitempty"`
	ParentSessionID string `json:"parentSessionId,omitempty"`
}

type Workspace struct {
	ID                  string         `json:"id"`
	ProjectID           string         `json:"projectId"`
	IsPersonal          bool           `json:"isPersonal,omitempty"`
	IsDefault           bool           `json:"isDefault,omitempty"`
	MachineID           string         `json:"machineId"`
	MachineName         string         `json:"machineName,omitempty"`
	Name                string         `json:"name"`
	Kind                string         `json:"kind"`
	Path                string         `json:"path"`
	SourceLocationID    string         `json:"sourceLocationId,omitempty"`
	ParentWorkspaceID   string         `json:"parentWorkspaceId,omitempty"`
	ParentWorkspaceName string         `json:"parentWorkspaceName,omitempty"`
	OriginPath          string         `json:"originPath,omitempty"`
	BaseRef             string         `json:"baseRef,omitempty"`
	BranchName          string         `json:"branchName,omitempty"`
	Repos               []RepoSnapshot `json:"repos"`
	HasGit              bool           `json:"hasGit"`
	NeedsRebuild        bool           `json:"needsRebuild,omitempty"`
	Status              string         `json:"status"`
	Error               string         `json:"error,omitempty"`
	ActiveSessions      []SessionRef   `json:"activeSessions"`
	CreatedAt           time.Time      `json:"createdAt"`
	UpdatedAt           time.Time      `json:"updatedAt"`
	Version             int64          `json:"version"`
}

type Record struct {
	Workspace
	OwnerID            string          `json:"-"`
	WorkerMachineID    string          `json:"-"`
	WorkerInstanceID   string          `json:"-"`
	PendingCommandID   string          `json:"-"`
	BootstrapManifest  json.RawMessage `json:"-"`
	IncludeUncommitted bool            `json:"-"`
}

type workspacePayload struct {
	Workspace          Workspace       `json:"workspace"`
	BootstrapManifest  json.RawMessage `json:"bootstrapManifest,omitempty"`
	IncludeUncommitted bool            `json:"includeUncommitted,omitempty"`
}

// Authorize checks the current principal against the workspace scope in tx.
// A write check must hold the credential and project locks until tx ends.
type Authorize func(ctx context.Context, tx pgx.Tx, scope Scope, write bool) error

type Scope struct {
	ProjectID, OwnerID, MachineID, Path string
}

func (w Record) scope() Scope { return Scope{w.ProjectID, w.OwnerID, w.MachineID, w.Path} }

const workspaceColumns = `id,project_id,owner_id,machine_id,coalesce(worker_machine_id,''),coalesce(worker_instance_id,''),coalesce(pending_command_id,''),
    version,is_default,needs_rebuild,status,path,updated_at,record`

func readWorkspace(row pgx.Row) (Record, error) {
	var w Record
	var data workspacePayload
	var id, project, machine, status, cwd string
	var version int64
	var isDefault, rebuild bool
	var updated time.Time
	err := row.Scan(&id, &project, &w.OwnerID, &machine, &w.WorkerMachineID, &w.WorkerInstanceID, &w.PendingCommandID,
		&version, &isDefault, &rebuild, &status, &cwd, &updated, &data)
	if errors.Is(err, pgx.ErrNoRows) {
		return Record{}, missing()
	}
	if err != nil {
		return Record{}, err
	}
	w.Workspace, w.BootstrapManifest, w.IncludeUncommitted = data.Workspace, data.BootstrapManifest, data.IncludeUncommitted
	w.ID, w.ProjectID, w.MachineID, w.Path, w.Status = id, project, machine, cwd, status
	w.Version, w.IsPersonal, w.IsDefault, w.NeedsRebuild, w.UpdatedAt = version, project == "", isDefault, rebuild, updated
	if w.Repos == nil {
		w.Repos = []RepoSnapshot{}
	}
	// Live session references are assembled by the control plane from session rows.
	w.ActiveSessions = []SessionRef{}
	return w, nil
}

func read(ctx context.Context, db pgutil.DB, id string, lock bool) (Record, error) {
	query := `SELECT ` + workspaceColumns + ` FROM aib_cp_workspaces WHERE id=$1 AND NOT deleted`
	if lock {
		query += ` FOR UPDATE`
	}
	return readWorkspace(db.QueryRow(ctx, query, id))
}

func (r *Repository) Get(ctx context.Context, id string, authorize Authorize) (Record, error) {
	var w Record
	err := pgx.BeginTxFunc(ctx, r.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly},
		func(tx pgx.Tx) error {
			var err error
			w, err = read(ctx, tx, id, false)
			if err != nil {
				return err
			}
			return authorize(ctx, tx, w.scope(), false)
		})
	if err != nil {
		return Record{}, err
	}
	return w, nil
}

func scopeWrite(ctx context.Context, tx pgx.Tx, id string, authorize Authorize) error {
	var scope Scope
	err := tx.QueryRow(ctx, `SELECT project_id,owner_id,machine_id,path FROM aib_cp_workspaces WHERE id=$1 AND NOT deleted`, id).
		Scan(&scope.ProjectID, &scope.OwnerID, &scope.MachineID, &scope.Path)
	if errors.Is(err, pgx.ErrNoRows) {
		return missing()
	}
	if err != nil {
		return err
	}
	return authorize(ctx, tx, scope, true)
}

func (r *Repository) Create(ctx context.Context, w Record, authorize Authorize, now time.Time) (Record, error) {
	return r.create(ctx, w, authorize, now, "provisioning")
}

func (r *Repository) CreateLocation(ctx context.Context, w Record, authorize Authorize, now time.Time) (Record, error) {
	if len(w.BootstrapManifest) > 0 {
		return r.Create(ctx, w, authorize, now)
	}
	return r.create(ctx, w, authorize, now, "ready")
}

func (r *Repository) create(ctx context.Context, w Record, authorize Authorize, now time.Time, status string) (Record, error) {
	if w.Kind == "branch" && w.BranchName == "" {
		parts := strings.FieldsFunc(strings.ToLower(w.Name), func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9') })
		slug := strings.Join(parts, "-")
		if slug == "" {
			slug = w.ID[max(0, len(w.ID)-8):]
		}
		w.BranchName = "ws/" + slug
	}
	if !contract.EntityID(w.ID).Valid() || !contract.EntityID(w.OwnerID).Valid() || !contract.EntityID(w.MachineID).Valid() ||
		w.Name == "" || len(w.Name) > 128 || w.Path == "" || w.Kind != "main" && w.Kind != "branch" ||
		w.Kind == "branch" && (w.ParentWorkspaceID == "" || !validBranch(w.BranchName)) {
		return Record{}, invalid("Invalid workspace identity, directory or branch.")
	}
	w.Status, w.Version, w.IsPersonal, w.CreatedAt, w.UpdatedAt = status, 1, w.ProjectID == "", now, now
	w.Repos, w.ActiveSessions = []RepoSnapshot{}, []SessionRef{}
	w.NeedsRebuild, w.HasGit, w.Error = false, false, ""
	w.PendingCommandID, w.WorkerMachineID, w.WorkerInstanceID = "", "", ""
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		if err := authorize(ctx, tx, w.scope(), true); err != nil {
			return err
		}
		var windows bool
		err := tx.QueryRow(ctx, `SELECT coalesce(record#>>'{machine,os}'='windows',false) FROM aib_cp_machines
            WHERE id=$1 AND NOT revoked FOR SHARE`, w.MachineID).Scan(&windows)
		if errors.Is(err, pgx.ErrNoRows) {
			return missing()
		}
		if err != nil {
			return err
		}
		if _, ok := contract.MachinePath(w.Path, windows); !ok {
			return invalid("Provide a valid absolute workspace path.")
		}
		if w.Kind == "branch" {
			parent, err := read(ctx, tx, w.ParentWorkspaceID, true)
			if err != nil {
				return err
			}
			if parent.ProjectID != w.ProjectID || parent.MachineID != w.MachineID ||
				w.IsPersonal && parent.OwnerID != w.OwnerID || parent.Status != "ready" {
				return conflict("WORKSPACE_REBUILD_SOURCE_MISSING", "The workspace origin is unavailable.")
			}
			w.OriginPath = parent.Path
		}
		data := workspacePayload{Workspace: w.Workspace, BootstrapManifest: w.BootstrapManifest, IncludeUncommitted: w.IncludeUncommitted}
		tag, err := tx.Exec(ctx, `INSERT INTO aib_cp_workspaces(id,project_id,owner_id,machine_id,is_default,status,path,record,updated_at,parent_workspace_id)
            VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,nullif($10,''))
            ON CONFLICT DO NOTHING`, w.ID, w.ProjectID, w.OwnerID, w.MachineID, w.IsDefault, w.Status, w.Path, data, now, w.ParentWorkspaceID)
		if err != nil || tag.RowsAffected() != 0 {
			return err
		}
		if w.IsPersonal && w.IsDefault {
			w, err = readWorkspace(tx.QueryRow(ctx, `SELECT `+workspaceColumns+` FROM aib_cp_workspaces
                WHERE owner_id=$1 AND machine_id=$2 AND project_id='' AND is_default AND NOT deleted`, w.OwnerID, w.MachineID))
			return err
		}
		return conflict("WORKSPACE_UNAVAILABLE", "The workspace ID or machine is unavailable.")
	})
	if err != nil {
		return Record{}, err
	}
	return w, nil
}

func validBranch(value string) bool {
	if value == "" || len(value) > 240 || value == "@" || strings.HasPrefix(value, "-") || strings.HasSuffix(value, ".") ||
		strings.Contains(value, "..") || strings.Contains(value, "@{") || strings.ContainsAny(value, " ~^:?*[\\\t\r\n") {
		return false
	}
	for _, part := range strings.Split(value, "/") {
		if part == "" || strings.HasPrefix(part, ".") || strings.HasSuffix(part, ".lock") {
			return false
		}
		for _, r := range part {
			if r < 32 || r == 127 {
				return false
			}
		}
	}
	return true
}

func missing() error               { return contract.NewProblem(404, "NOT_FOUND", "Workspace was not found.") }
func invalid(message string) error { return contract.NewProblem(400, "INVALID_REQUEST", message) }
func conflict(code contract.ErrorCode, message string) error {
	return contract.NewProblem(409, code, message)
}
