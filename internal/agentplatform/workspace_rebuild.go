package agentplatform

import (
	"encoding/json"
	"slices"
	"strings"
)

func workspaceArchiveSession(st *state, w *workspaceRecord) string {
	machine := st.Machines[w.Workspace.MachineID]
	if machine == nil {
		return ""
	}
	var latest *sessionRecord
	for _, id := range sortedKeys(st.Sessions) {
		record := st.Sessions[id]
		session := record.Session
		if session.WorkspaceID != w.Workspace.ID || session.Worktree || !session.PlatformArchived || session.ArchiveUpdatedAt == nil ||
			session.MachineID != w.Workspace.MachineID || session.ProjectID != w.Workspace.ProjectID ||
			!sameDirectory(session.Cwd, w.Workspace.Path, machine.Machine) {
			continue
		}
		if latest == nil || session.ArchiveUpdatedAt.After(*latest.Session.ArchiveUpdatedAt) {
			latest = record
		}
	}
	if latest == nil {
		return ""
	}
	return latest.Session.ID
}

func emptyDirWorkspace(st *state, w *workspaceRecord) bool {
	if w == nil || w.Deleted {
		return false
	}
	m := st.Machines[w.Workspace.MachineID]
	return m != nil && m.Machine.ClusterConfig != nil && m.Machine.ClusterConfig.WorkspaceStorage != "pvc"
}

func workspaceBoundWorker(st *state, w *workspaceRecord) string {
	if !emptyDirWorkspace(st, w) {
		return ""
	}
	// Worktrees and their origins must be colocated on ephemeral storage.
	for depth := 0; w != nil && depth < 128; depth++ {
		if w.WorkerMachineID != "" {
			return w.WorkerMachineID
		}
		w = workspaceByID(st, w.Workspace.ParentWorkspaceID)
	}
	return ""
}

func workspaceDependency(st *state, id string) *commandRecord {
	for i := len(st.Commands) - 1; i >= 0; i-- {
		c := st.Commands[i]
		if c.Command.ID == id && workspaceCommandType(c.Command.Type) {
			return c
		}
	}
	return nil
}

func (s *Server) detachUnavailableWorkspace(st *state, w *workspaceRecord) {
	if !emptyDirWorkspace(st, w) || w.WorkerMachineID == "" {
		return
	}
	if old := st.Machines[w.WorkerMachineID]; old != nil && !old.Machine.Revoked {
		return
	}
	w.WorkerMachineID = ""
	if w.Workspace.Status == "ready" {
		w.Workspace.NeedsRebuild = true
		w.Workspace.Error = ""
	}
	w.Workspace.UpdatedAt = s.now().UTC()
}

func (s *Server) ensureWorkspaceRebuild(st *state, w *workspaceRecord) (string, error) {
	return s.queueWorkspaceRebuild(st, w, 0)
}

func (s *Server) queueWorkspaceRebuild(st *state, w *workspaceRecord, depth int) (string, error) {
	if !emptyDirWorkspace(st, w) {
		return "", nil
	}
	s.detachUnavailableWorkspace(st, w)
	if !w.Workspace.NeedsRebuild {
		return "", nil
	}
	if c := workspaceDependency(st, w.PendingCommandID); c != nil && workspacePending(c) {
		return c.Command.ID, nil
	}
	if depth >= 128 {
		return "", problem(409, "WORKSPACE_LINEAGE_INVALID", "Workspace origin lineage is too deep to rebuild.")
	}
	dependsOn := ""
	kind := "workspace_prepare"
	payload := map[string]any{"rebuild": true}
	archiveSession := workspaceArchiveSession(st, w)
	if archiveSession != "" {
		payload["workspaceArchiveSessionId"] = archiveSession
	}
	if w.Workspace.Kind == "branch" {
		kind = "workspace_derive"
		parent := workspaceByID(st, w.Workspace.ParentWorkspaceID)
		if parent == nil || parent.Workspace.Status != "ready" || parent.Workspace.ProjectID != w.Workspace.ProjectID || parent.Workspace.MachineID != w.Workspace.MachineID {
			return "", problem(409, "WORKSPACE_REBUILD_SOURCE_MISSING", "The workspace origin is unavailable. Restore it before retrying.")
		}
		// Pre-existing managed locations have a logical workspace projection
		// without a persisted prepare receipt. Materialize them as origins.
		if parent.Workspace.SourceLocationID != "" && parent.WorkerMachineID == "" {
			parent.Workspace.NeedsRebuild = true
			persistWorkspace(st, parent)
		}
		var err error
		dependsOn, err = s.queueWorkspaceRebuild(st, parent, depth+1)
		if err != nil {
			return "", err
		}
	} else {
		payload["createDirectory"] = true
		manifest, err := workspaceRebuildManifest(st, w)
		if err != nil && archiveSession == "" {
			return "", err
		}
		if manifest != nil {
			payload["repoManifest"] = manifest
			logical := st.Machines[w.Workspace.MachineID]
			project := Project{}
			if p := st.Projects[w.Workspace.ProjectID]; p != nil {
				project = p.Project
			}
			if err := s.gitCredentialPayload(st, project, logical.Machine.OwnerID, payload); err != nil {
				return "", err
			}
		}
	}
	_, ticket, err := s.queueWorkspaceCommand(st, w, kind, payload, dependsOn)
	if err != nil {
		return "", err
	}
	w.Workspace.Error = ""
	return ticket.(workspaceTicket).CommandID, nil
}

func workspaceRebuildManifest(st *state, w *workspaceRecord) (*RepoManifest, error) {
	if w.BootstrapManifest != nil {
		return w.BootstrapManifest, nil
	}
	// Recover the original manifest for workspaces provisioned before the
	// dedicated metadata field was introduced.
	for i := len(st.Commands) - 1; i >= 0; i-- {
		c := st.Commands[i]
		if c.Command.Type == "workspace_prepare" && c.WorkspaceID == w.Workspace.ID && c.Result != nil && c.Result.OK && c.Command.Payload["repoManifest"] != nil {
			var m RepoManifest
			raw, err := json.Marshal(c.Command.Payload["repoManifest"])
			if err == nil && json.Unmarshal(raw, &m) == nil {
				w.BootstrapManifest = &m
				return &m, nil
			}
		}
	}
	if p := st.Projects[w.Workspace.ProjectID]; p != nil {
		m := p.Project.RepoManifest
		if m != nil && (w.Workspace.SourceLocationID != "" || manifestMatchesWorkspace(m, w.Workspace.Repos)) {
			return m, nil
		}
	}
	if len(w.Workspace.Repos) == 0 && !w.Workspace.HasGit {
		return nil, nil
	}
	m := &RepoManifest{}
	for _, repo := range w.Workspace.Repos {
		if _, _, https := gitProxyRemote(repo.RemoteURL); !https {
			if _, ssh := bootstrapSSHHost(repo.RemoteURL); !ssh {
				return nil, problem(409, "WORKSPACE_REBUILD_SOURCE_MISSING", "A repository has no recoverable remote. Configure the workspace's repository manifest before retrying.")
			}
		}
		if repo.RelPath == "." {
			m.PrimaryRemoteURL, m.DefaultBranch = repo.RemoteURL, repo.Branch
		} else {
			m.Subrepos = append(m.Subrepos, RepoManifestEntry{RelPath: repo.RelPath, RemoteURL: repo.RemoteURL, DefaultBranch: repo.Branch})
		}
	}
	return m, nil
}

func manifestMatchesWorkspace(m *RepoManifest, repos []WorkspaceRepoSnapshot) bool {
	if len(repos) == 0 {
		return false
	}
	entries := len(m.Subrepos)
	if m.PrimaryRemoteURL != "" {
		entries++
	}
	if len(repos) != entries {
		return false
	}
	for _, repo := range repos {
		if repo.RelPath == "." {
			if m.PrimaryRemoteURL == "" || repo.RemoteURL != "" && !strings.EqualFold(repo.RemoteURL, m.PrimaryRemoteURL) {
				return false
			}
		} else if !slices.ContainsFunc(m.Subrepos, func(entry RepoManifestEntry) bool {
			return entry.RelPath == repo.RelPath && (repo.RemoteURL == "" || entry.RemoteURL == repo.RemoteURL)
		}) {
			return false
		}
	}
	return true
}
