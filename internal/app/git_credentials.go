package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/url"
	"strings"

	"github.com/ai-builder/controller/internal/api/controlhttp"
	"github.com/ai-builder/controller/internal/capabilities/resources"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control/fleet"
	"github.com/ai-builder/controller/internal/control/identity"
	"github.com/ai-builder/controller/internal/control/sessions"
	"github.com/ai-builder/controller/internal/control/workspaces"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

func (a *App) runtimeGitCredential(ctx context.Context, secret string, in controlhttp.GitCredentialRequest) (map[string]string, error) {
	missing := contract.NewProblem(404, "NOT_FOUND", "No Git credential is available for this host.")
	var result map[string]string
	err := pgutil.Transact(ctx, a.state, func(tx pgx.Tx) error {
		s, err := a.control.Sessions.RuntimeTx(ctx, tx, secret, true)
		if err != nil {
			return err
		}
		if s.ProjectID == "" || s.WorkspaceID == "" {
			return missing
		}
		var p identity.ProjectConfig
		if err := tx.QueryRow(ctx, `SELECT record FROM aib_cp_projects WHERE id=$1 FOR SHARE`, s.ProjectID).Scan(&p); err != nil {
			return err
		}
		var ws workspaces.Workspace
		if err := tx.QueryRow(ctx, `SELECT record FROM aib_cp_workspaces WHERE id=$1 AND project_id=$2 AND machine_id=$3
			AND NOT deleted AND NOT needs_rebuild AND status='ready' FOR SHARE`, s.WorkspaceID, s.ProjectID, s.MachineID).Scan(&ws); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return missing
			}
			return err
		}
		if in.Operation == "push" {
			protected := in.Branch == "" || in.Branch == "main" || in.Branch == "master"
			if p.RepoManifest != nil {
				protected = protected || in.Branch == p.RepoManifest.DefaultBranch
				for _, sub := range p.RepoManifest.Subrepos {
					protected = protected || in.Branch == sub.DefaultBranch
				}
			}
			for _, repo := range ws.Repos {
				protected = protected || in.Branch == repo.BaseBranch
			}
			branchMismatch := ws.Kind == "branch" && ws.BranchName != "" && in.Branch != ws.BranchName
			if s.CaseID != "" || p.GitPushPolicy == "deny" || p.GitPushPolicy != "allow" && (protected || p.GitPushPolicy == "branch_only" && branchMismatch) {
				return contract.NewProblem(403, "GIT_PUSH_DENIED", "Project Git push policy denies this branch.")
			}
		}
		id := p.GitCredentialIDs[in.Host]
		if id == "" && p.GitCredentialID != "" && workspaceKnownHost(p.RepoManifest, ws.Repos, in.Host) {
			id = p.GitCredentialID
		}
		if id == "" {
			return missing
		}
		var rec resources.Record
		err = tx.QueryRow(ctx, `SELECT d.record FROM aib_res_records d JOIN aib_cp_project_members m ON m.project_id=$2 AND m.user_id=d.record->>'ownerId'
			WHERE d.id=$1 AND d.record->>'kind'='credential' AND d.record->>'credentialType' IN('password','api_key')
			AND m.role IN('owner','admin') FOR SHARE OF d,m`, id, s.ProjectID).Scan(&rec)
		if errors.Is(err, pgx.ErrNoRows) {
			return missing
		}
		if err != nil {
			return err
		}
		var owner string
		if err := tx.QueryRow(ctx, `SELECT owner_id FROM aib_cp_machines WHERE id=$1`, s.Target().MachineID).Scan(&owner); err != nil {
			return err
		}
		if owner != rec.OwnerID {
			return contract.NewProblem(403, "CREDENTIAL_MACHINE_MISMATCH", "The bound credential is owned by a different machine owner.")
		}
		content, err := a.resources.ReadInventoryContent(rec)
		if err != nil {
			return err
		}
		username := rec.Username
		if username == "" {
			username = "oauth2"
		}
		result = map[string]string{"username": username, "secret": content.Secret}
		return nil
	})
	return result, err
}

func workspaceKnownHost(manifest *identity.RepoManifest, repos []workspaces.RepoSnapshot, host string) bool {
	matches := func(raw string) bool {
		u, err := url.Parse(raw)
		return err == nil && u.User == nil && (u.Scheme == "https" || u.Scheme == "http") && strings.EqualFold(u.Host, host)
	}
	if manifest != nil {
		if matches(manifest.PrimaryRemoteURL) {
			return true
		}
		for _, repo := range manifest.Subrepos {
			if matches(repo.RemoteURL) {
				return true
			}
		}
	}
	for _, repo := range repos {
		if matches(repo.RemoteURL) {
			return true
		}
	}
	return false
}

// Workspace commands carry only the manifest in PG. Bind credentials to the
// live project, command and Worker at delivery time.
func (a *App) workspaceCredentials(ctx context.Context, n fleet.Node, cmd sessions.Command) error {
	var project, owner string
	var config identity.ProjectConfig
	hash := sha256.Sum256([]byte(n.Token))
	err := pgutil.Transact(ctx, a.state, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT w.project_id,m.owner_id,coalesce(p.record,'{}')
			FROM aib_cp_commands c JOIN aib_cp_machines m ON m.id=c.machine_id
			JOIN aib_cp_workspaces w ON w.id=c.workspace_id AND w.pending_command_id=c.id
			LEFT JOIN aib_cp_projects p ON p.id=w.project_id
			WHERE c.id=$1 AND c.kind='workspace_prepare' AND NOT c.retired AND c.result IS NULL AND NOT w.deleted
				AND m.id=$2 AND m.instance_id=$3 AND c.instance_id=m.instance_id AND NOT m.revoked
				AND m.token_hash=$4
				AND (w.project_id='' OR EXISTS(SELECT 1 FROM aib_cp_project_members p
					WHERE p.project_id=w.project_id AND p.user_id=w.owner_id AND p.role IN('owner','admin','editor')))`,
			cmd.ID, n.MachineID, n.InstanceID, hex.EncodeToString(hash[:])).Scan(&project, &owner, &config)
		if errors.Is(err, pgx.ErrNoRows) {
			return contract.NewProblem(409, "ACK_STALE", "The workspace command is no longer current.")
		}
		if err != nil || project == "" {
			return err
		}
		read := func(id string) (map[string]string, error) {
			var rec resources.Record
			err := tx.QueryRow(ctx, `SELECT r.record FROM aib_res_records r JOIN aib_cp_project_members p
				ON p.project_id=$2 AND p.user_id=r.record->>'ownerId' AND p.role IN('owner','admin')
				WHERE r.id=$1 AND r.record->>'kind'='credential' AND r.record->>'ownerId'=$3
					AND r.record->>'credentialType' IN('password','api_key','ssh_key') FOR SHARE OF r,p`, id, project, owner).Scan(&rec)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, contract.NewProblem(403, "CREDENTIAL_MACHINE_MISMATCH", "The project Git credential is unavailable to this Worker.")
			}
			if err != nil {
				return nil, err
			}
			content, err := a.resources.ReadInventoryContent(rec)
			if err != nil {
				return nil, err
			}
			return map[string]string{"type": rec.CredentialType, "username": rec.Username, "secret": content.Secret}, nil
		}
		if config.GitCredentialID != "" {
			value, err := read(config.GitCredentialID)
			if err != nil {
				return err
			}
			cmd.Payload["gitCredential"] = value
		}
		if len(config.GitCredentialIDs) > 0 {
			byHost := make(map[string]map[string]string, len(config.GitCredentialIDs))
			for host, id := range config.GitCredentialIDs {
				value, err := read(id)
				if err != nil {
					return err
				}
				byHost[host] = value
			}
			cmd.Payload["gitCredentials"] = byHost
		}
		return nil
	})
	return err
}
