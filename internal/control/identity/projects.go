package identity

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

type Role string

const (
	Viewer Role = "viewer"
	Editor Role = "editor"
	Admin  Role = "admin"
	Owner  Role = "owner"
)

func rank(role Role) int {
	switch role {
	case Viewer:
		return 1
	case Editor:
		return 2
	case Admin:
		return 3
	case Owner:
		return 4
	}
	return 0
}

type ProjectConfig struct {
	Aliases             []string          `json:"aliases,omitempty"`
	Name                string            `json:"name"`
	Description         string            `json:"description,omitempty"`
	DefaultMachineID    string            `json:"defaultMachineId,omitempty"`
	DefaultHarnessID    string            `json:"defaultHarnessId,omitempty"`
	DefaultModelID      string            `json:"defaultModelId,omitempty"`
	DefaultAutoApprove  bool              `json:"defaultAutoApprove,omitempty"`
	DefaultWorktree     bool              `json:"defaultWorktree,omitempty"`
	GitPushPolicy       string            `json:"gitPushPolicy,omitempty"`
	GitCredentialID     string            `json:"gitCredentialId,omitempty"`
	GitCredentialIDs    map[string]string `json:"gitCredentialIds,omitempty"`
	AccountPoolIDs      map[string]string `json:"accountPoolIds,omitempty"`
	MemoryLibraryIDs    []string          `json:"memoryLibraryIds,omitempty"`
	SuperAgentSessionID string            `json:"superAgentSessionId,omitempty"`
	RepoManifest        *RepoManifest     `json:"repoManifest,omitempty"`
}

type RepoManifest struct {
	PrimaryRemoteURL string          `json:"primaryRemoteUrl,omitempty"`
	DefaultBranch    string          `json:"defaultBranch,omitempty"`
	Subrepos         []ManifestEntry `json:"subrepos,omitempty"`
}
type ManifestEntry struct {
	RelPath       string `json:"relPath"`
	RemoteURL     string `json:"remoteUrl"`
	DefaultBranch string `json:"defaultBranch,omitempty"`
}

type Project struct {
	ID      string `json:"id"`
	OwnerID string `json:"ownerId"`
	MyRole  Role   `json:"myRole,omitempty"`
	ProjectConfig
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

func (r *Repository) CreateProject(ctx context.Context, p Principal, config ProjectConfig, now time.Time) (Project, error) {
	config.Name = strings.TrimSpace(config.Name)
	if config.Name == "" || len(config.Name) > 256 || !validProjectAliases(config.Aliases) {
		return Project{}, contract.NewProblem(400, "INVALID_REQUEST", "Provide a project name and unique nonempty aliases.")
	}
	project := Project{ID: "project_" + randomHex(16), OwnerID: p.UserID, MyRole: Owner, ProjectConfig: config, CreatedAt: now, UpdatedAt: now}
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		if _, _, _, err := checkModule(ctx, tx, p, "", now, true); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO aib_cp_projects(id,owner_id,record,created_at,updated_at) VALUES($1,$2,$3,$4,$4)`,
			project.ID, project.OwnerID, config, now); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO aib_cp_project_members(project_id,user_id,role,joined_at) VALUES($1,$2,'owner',$3)`, project.ID, project.OwnerID, now)
		return err
	})
	if err != nil {
		return Project{}, err
	}
	return project, nil
}

func (r *Repository) Project(ctx context.Context, p Principal, id string, now time.Time) (Project, error) {
	db := pgutil.Executor(ctx, r.pool)
	user, _, _, err := checkModule(ctx, db, p, "", now, false)
	if err != nil {
		return Project{}, err
	}
	var project Project
	err = db.QueryRow(ctx, `SELECT p.id,p.owner_id,p.record,p.created_at,p.updated_at,m.role
        FROM aib_cp_projects p JOIN aib_cp_project_members m ON m.project_id=p.id
        WHERE p.id=$1 AND m.user_id=$2`, id, user).Scan(&project.ID, &project.OwnerID, &project.ProjectConfig, &project.CreatedAt, &project.UpdatedAt, &project.MyRole)
	return project, notFound(err)
}

func lockProject(ctx context.Context, tx pgx.Tx, id string) error {
	var found string
	return notFound(tx.QueryRow(ctx, `SELECT id FROM aib_cp_projects WHERE id=$1 FOR UPDATE`, id).Scan(&found))
}

func authorizeProject(ctx context.Context, tx pgx.Tx, user, id string, minimum Role) (Role, error) {
	// Every membership mutation and protected write takes the same project row
	// first. Read membership in a separate statement after any lock wait.
	if err := lockProject(ctx, tx, id); err != nil {
		return "", err
	}
	role, err := roleFor(ctx, tx, user, id)
	if err != nil {
		return "", err
	}
	if rank(role) < rank(minimum) {
		return "", contract.NewProblem(403, "PROJECT_READ_ONLY", "Your project role does not allow this change.")
	}
	return role, nil
}

// AuthorizeProjectWrite retains the credential and project locks until the caller commits tx.
func (r *Repository) AuthorizeProjectWrite(ctx context.Context, tx pgx.Tx, p Principal, project string, minimum Role, now time.Time) (Role, error) {
	user, _, _, err := checkModule(ctx, tx, p, "", now, true)
	if err != nil {
		return "", err
	}
	return authorizeProject(ctx, tx, user, project, minimum)
}

// WithProjectWrite is for short PostgreSQL mutations. Callers prepare external work before opening it.
func (r *Repository) WithProjectWrite(ctx context.Context, p Principal, project string, minimum Role, now time.Time, apply func(pgx.Tx) error) error {
	return pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		if _, err := r.AuthorizeProjectWrite(ctx, tx, p, project, minimum, now); err != nil {
			return err
		}
		return apply(tx)
	})
}

func (r *Repository) UpdateProject(ctx context.Context, p Principal, id string, config ProjectConfig, now time.Time) error {
	config.Name = strings.TrimSpace(config.Name)
	if config.Name == "" || len(config.Name) > 256 || !validProjectAliases(config.Aliases) {
		return contract.NewProblem(400, "INVALID_REQUEST", "Provide a project name and unique nonempty aliases.")
	}
	return r.WithProjectWrite(ctx, p, id, Admin, now, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE aib_cp_projects SET record=$2,updated_at=$3 WHERE id=$1`, id, config, now)
		return err
	})
}

// MemberRemoval is consumed by the session control plane in the same
// transaction to stop work that relied on the removed account's grants.
type MemberRemoval struct {
	ProjectID, UserID string
	Machines, Devices []string
}

type OnMemberRemoval func(context.Context, pgx.Tx, MemberRemoval) error

func (r *Repository) RemoveMember(ctx context.Context, p Principal, project, user string, now time.Time, apply OnMemberRemoval) error {
	return pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		actor, err := r.AuthorizeProjectWrite(ctx, tx, p, project, Admin, now)
		if err != nil {
			return err
		}
		role, err := roleFor(ctx, tx, user, project)
		if err != nil {
			return err
		}
		if rank(role) >= rank(actor) {
			return contract.NewProblem(403, "FORBIDDEN", "This membership cannot be removed by your project role.")
		}
		_, err = tx.Exec(ctx, `DELETE FROM aib_cp_project_members WHERE project_id=$1 AND user_id=$2`, project, user)
		if err != nil {
			return err
		}
		removal := MemberRemoval{ProjectID: project, UserID: user}
		rows, err := tx.Query(ctx, `WITH removed AS (
            DELETE FROM aib_cp_locations l USING aib_cp_machines m
            WHERE l.project_id=$1 AND l.machine_id=m.id AND m.owner_id=$2 RETURNING l.machine_id
        ) SELECT DISTINCT machine_id FROM removed ORDER BY machine_id`, project, user)
		if err != nil {
			return err
		}
		removal.Machines, err = pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `DELETE FROM aib_cp_project_bindings WHERE project_id=$1 AND owner_id=$2 RETURNING device_id`, project, user)
		if err != nil {
			return err
		}
		removal.Devices, err = pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE aib_cp_projects p SET updated_at=$3,record=CASE
            WHEN EXISTS(SELECT 1 FROM aib_cp_machines m WHERE m.id=p.record->>'defaultMachineId' AND m.owner_id=$2)
            THEN p.record-'defaultMachineId' ELSE p.record END WHERE p.id=$1`, project, user, now)
		if err != nil {
			return err
		}
		return apply(ctx, tx, removal)
	})
}

func (r *Repository) SetMemberRole(ctx context.Context, p Principal, project, user string, role Role, now time.Time) error {
	if role != Admin && role != Editor && role != Viewer {
		return contract.NewProblem(400, "INVALID_REQUEST", "Invalid project member role.")
	}
	return pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		actor, err := r.AuthorizeProjectWrite(ctx, tx, p, project, Admin, now)
		if err != nil {
			return err
		}
		previous, err := roleFor(ctx, tx, user, project)
		if err != nil {
			return err
		}
		if rank(previous) >= rank(actor) || rank(role) >= rank(actor) {
			return contract.NewProblem(403, "FORBIDDEN", "This membership cannot be changed by your project role.")
		}
		_, err = tx.Exec(ctx, `UPDATE aib_cp_project_members SET role=$3 WHERE project_id=$1 AND user_id=$2`, project, user, role)
		return err
	})
}

type Location struct {
	ID                   string     `json:"id"`
	ProjectID            string     `json:"projectId"`
	MachineID            string     `json:"machineId"`
	Cwd                  string     `json:"cwd"`
	Name                 string     `json:"name,omitempty"`
	Mode                 string     `json:"mode,omitempty"`
	GitRemoteFingerprint string     `json:"gitRemoteFingerprint,omitempty"`
	SyncStatus           string     `json:"syncStatus,omitempty"`
	SyncError            string     `json:"syncError,omitempty"`
	LastSyncedAt         *time.Time `json:"lastSyncedAt,omitempty"`
	CreatedAt            time.Time  `json:"createdAt"`
}

func (r *Repository) EnsureLocation(ctx context.Context, p Principal, v Location, windows bool, now time.Time) (Location, error) {
	if !contract.EntityID(v.ID).Valid() || !contract.EntityID(v.MachineID).Valid() || v.Cwd == "" {
		return Location{}, contract.NewProblem(400, "INVALID_REQUEST", "A location needs a machine and directory.")
	}
	err := r.WithProjectWrite(ctx, p, v.ProjectID, Admin, now, func(tx pgx.Tx) error {
		// WithProjectWrite holds the project lock across the lookup and insert.
		rows, err := tx.Query(ctx, `select record from aib_cp_locations where project_id=$1 and machine_id=$2 order by id`, v.ProjectID, v.MachineID)
		if err != nil {
			return err
		}
		defer rows.Close()
		target, ok := contract.MachinePath(v.Cwd, windows)
		if !ok {
			return contract.NewProblem(400, "INVALID_REQUEST", "Invalid location directory.")
		}
		for rows.Next() {
			var existing Location
			if err := rows.Scan(&existing); err != nil {
				return err
			}
			if cwd, ok := contract.MachinePath(existing.Cwd, windows); ok && cwd == target {
				v = existing
				return nil
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO aib_cp_locations(id,project_id,machine_id,record,updated_at)
            VALUES($1,$2,$3,$4,$5) ON CONFLICT (id) DO UPDATE SET machine_id=excluded.machine_id,
            record=excluded.record,updated_at=excluded.updated_at WHERE aib_cp_locations.project_id=excluded.project_id`,
			v.ID, v.ProjectID, v.MachineID, v, now)
		if err == nil && tag.RowsAffected() == 0 {
			return notFound(pgx.ErrNoRows)
		}
		return err
	})
	return v, err
}

func (r *Repository) Locations(ctx context.Context, p Principal, project string, now time.Time) ([]Location, error) {
	return projectRecords[Location](ctx, r, p, project, now, `SELECT record FROM aib_cp_locations WHERE project_id=$1 ORDER BY id`)
}

func (r *Repository) RemoveLocation(ctx context.Context, p Principal, project, id string, now time.Time) error {
	return r.WithProjectWrite(ctx, p, project, Admin, now, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM aib_cp_locations WHERE id=$1 AND project_id=$2`, id, project)
		if err == nil && tag.RowsAffected() == 0 {
			return notFound(pgx.ErrNoRows)
		}
		return err
	})
}

type DeviceBinding struct {
	DeviceID string    `json:"deviceId"`
	OwnerID  string    `json:"ownerId,omitempty"`
	Mode     string    `json:"mode"`
	AddedAt  time.Time `json:"addedAt,omitempty"`
}

func (r *Repository) BindDevice(ctx context.Context, p Principal, project string, b DeviceBinding, now time.Time) error {
	if b.Mode != "read_only" && b.Mode != "ask" && b.Mode != "allow" {
		return contract.NewProblem(400, "INVALID_REQUEST", "Invalid project device binding mode.")
	}
	if !contract.EntityID(b.DeviceID).Valid() || b.OwnerID != p.UserID {
		return notFound(pgx.ErrNoRows)
	}
	return r.WithProjectWrite(ctx, p, project, Admin, now, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO aib_cp_project_bindings(project_id,device_id,mode,owner_id,record)
            VALUES($1,$2,$3,$4,jsonb_build_object('addedAt',$5::timestamptz))
            ON CONFLICT(project_id,device_id) DO UPDATE SET mode=excluded.mode`, project, b.DeviceID, b.Mode, b.OwnerID, now)
		return err
	})
}

func (r *Repository) DeviceBindings(ctx context.Context, p Principal, project string, now time.Time) ([]DeviceBinding, error) {
	return projectRecords[DeviceBinding](ctx, r, p, project, now,
		`SELECT record || jsonb_build_object('deviceId',device_id,'mode',mode,'ownerId',owner_id) FROM aib_cp_project_bindings WHERE project_id=$1 ORDER BY device_id`)
}

func (r *Repository) UnbindDevice(ctx context.Context, p Principal, project, device string, now time.Time) error {
	return r.WithProjectWrite(ctx, p, project, Admin, now, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM aib_cp_project_bindings WHERE project_id=$1 AND device_id=$2`, project, device)
		if err == nil && tag.RowsAffected() == 0 {
			return notFound(pgx.ErrNoRows)
		}
		return err
	})
}

func projectRecords[T any](ctx context.Context, r *Repository, p Principal, project string, now time.Time, query string) ([]T, error) {
	var result []T
	err := pgx.BeginTxFunc(ctx, r.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		user, _, _, err := checkModule(ctx, tx, p, "", now, false)
		if err != nil {
			return err
		}
		if _, err := roleFor(ctx, tx, user, project); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, query, project)
		if err != nil {
			return err
		}
		result, err = pgx.CollectRows(rows, pgx.RowTo[T])
		return err
	})
	return result, err
}

type Asset struct {
	ID, OwnerID, ProjectID string
}

type AssetAction int

const (
	ReadAsset AssetAction = iota
	WriteAsset
	DeleteAsset
)

// AuthorizeAsset holds a write authorization through tx. The caller reads the
// asset's owner and scope from its authoritative repository.
func (r *Repository) AuthorizeAsset(ctx context.Context, tx pgx.Tx, p Principal, asset Asset, action AssetAction, now time.Time) error {
	write := action != ReadAsset
	user, _, token, err := checkModule(ctx, tx, p, "files", now, write)
	if err != nil {
		return err
	}
	if p.pat {
		if write && (token.Mode != "write" || action == DeleteAsset && !token.AllowDelete) ||
			!token.AllScopes && !(asset.ProjectID == "" && token.IncludeGlobal || asset.ProjectID != "" && slices.Contains(token.ProjectIDs, asset.ProjectID)) {
			return contract.NewProblem(403, "FORBIDDEN", "This personal access token does not grant the requested asset access.")
		}
	}
	if asset.ProjectID == "" {
		if asset.OwnerID != user {
			return notFound(pgx.ErrNoRows)
		}
		return nil
	}
	if !write {
		_, err = roleFor(ctx, tx, user, asset.ProjectID)
		return err
	}
	role, err := authorizeProject(ctx, tx, user, asset.ProjectID, Editor)
	if err != nil {
		return err
	}
	if asset.OwnerID != user && rank(role) < rank(Admin) {
		return contract.NewProblem(403, "FORBIDDEN", "Only the uploader or a project admin or owner can modify this file.")
	}
	return nil
}

func invalidInvite() error {
	return contract.NewProblem(400, "INVITATION_INVALID", "This invitation is invalid, expired, revoked or already used.")
}

func acceptInvite(ctx context.Context, tx pgx.Tx, user, email, hash string, now time.Time) (string, error) {
	var project string
	err := tx.QueryRow(ctx, `SELECT project_id FROM aib_cp_invitations WHERE token_hash=$1`, hash).Scan(&project)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", invalidInvite()
	}
	if err != nil {
		return "", err
	}
	if err := lockProject(ctx, tx, project); err != nil {
		return "", err
	}
	var role Role
	var restricted *string
	err = tx.QueryRow(ctx, `SELECT role,email FROM aib_cp_invitations WHERE token_hash=$1 AND project_id=$2
        AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>$3)`, hash, project, now).Scan(&role, &restricted)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", invalidInvite()
	}
	if err != nil {
		return "", err
	}
	if restricted != nil && *restricted != email {
		return "", contract.NewProblem(403, "INVITATION_EMAIL", "This invitation is restricted to a different local email address.")
	}
	current, err := roleFor(ctx, tx, user, project)
	var problem *contract.Problem
	if err != nil && !(errors.As(err, &problem) && problem.Status == 404) {
		return "", err
	}
	if rank(current) >= rank(role) {
		return project, nil
	}
	tag, err := tx.Exec(ctx, `INSERT INTO aib_cp_project_members(project_id,user_id,role,joined_at) VALUES($1,$2,$3,$4)
        ON CONFLICT(project_id,user_id) DO UPDATE SET role=excluded.role`, project, user, role, now)
	if err != nil {
		return "", err
	}
	tag, err = tx.Exec(ctx, `UPDATE aib_cp_invitations SET used_count=used_count+1,used_at=$2,updated_at=$2
        WHERE token_hash=$1 AND (max_uses IS NULL OR used_count<max_uses)`, hash, now)
	if err == nil && tag.RowsAffected() == 0 {
		return "", invalidInvite()
	}
	if err != nil {
		return "", err
	}
	_, err = tx.Exec(ctx, `UPDATE aib_cp_projects SET updated_at=$2 WHERE id=$1`, project, now)
	return project, err
}

func (r *Repository) GitPushPolicy(ctx context.Context, user, project string) (string, error) {
	var policy string
	err := r.pool.QueryRow(ctx, `SELECT coalesce(p.record->>'gitPushPolicy','') FROM aib_cp_projects p
		JOIN aib_cp_project_members m ON m.project_id=p.id WHERE p.id=$1 AND m.user_id=$2`, project, user).Scan(&policy)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", notFound(err)
	}
	return policy, err
}
