package agentplatform

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"time"
)

type WorkspaceRepoSnapshot struct {
	RelPath    string `json:"relPath"`
	RemoteURL  string `json:"remoteUrl,omitempty"`
	Branch     string `json:"branch,omitempty"`
	BaseBranch string `json:"baseBranch,omitempty"`
	BaseCommit string `json:"baseCommit,omitempty"`
	Dirty      bool   `json:"dirty"`
}

type WorkspaceSessionRef struct {
	SessionID       string `json:"sessionId"`
	Title           string `json:"title"`
	Status          string `json:"status"`
	HarnessID       string `json:"harnessId"`
	Role            string `json:"role,omitempty"`
	ParentSessionID string `json:"parentSessionId,omitempty"`
}

type Workspace struct {
	ID                  string                  `json:"id"`
	ProjectID           string                  `json:"projectId"`
	IsPersonal          bool                    `json:"isPersonal,omitempty"`
	IsDefault           bool                    `json:"isDefault,omitempty"`
	MachineID           string                  `json:"machineId"`
	MachineName         string                  `json:"machineName,omitempty"`
	Name                string                  `json:"name"`
	Kind                string                  `json:"kind"`
	Path                string                  `json:"path"`
	SourceLocationID    string                  `json:"sourceLocationId,omitempty"`
	ParentWorkspaceID   string                  `json:"parentWorkspaceId,omitempty"`
	ParentWorkspaceName string                  `json:"parentWorkspaceName,omitempty"`
	OriginPath          string                  `json:"originPath,omitempty"`
	BaseRef             string                  `json:"baseRef,omitempty"`
	BranchName          string                  `json:"branchName,omitempty"`
	Repos               []WorkspaceRepoSnapshot `json:"repos"`
	HasGit              bool                    `json:"hasGit"`
	NeedsRebuild        bool                    `json:"needsRebuild,omitempty"`
	Status              string                  `json:"status"`
	Error               string                  `json:"error,omitempty"`
	ActiveSessions      []WorkspaceSessionRef   `json:"activeSessions"`
	CreatedAt           time.Time               `json:"createdAt"`
	UpdatedAt           time.Time               `json:"updatedAt"`
}

type workspaceRecord struct {
	BootstrapManifest *RepoManifest `json:"bootstrapManifest,omitempty"`
	PendingCommandID  string        `json:"pendingCommandId,omitempty"`
	Workspace         Workspace     `json:"workspace"`
	OwnerID           string        `json:"ownerId"`
	WorkerMachineID   string        `json:"workerMachineId,omitempty"`
	Deleted           bool          `json:"deleted,omitempty"`
}

var workspaceIDPattern = regexp.MustCompile("^ws_[0-9a-f]{32}$")
var branchSlugPattern = regexp.MustCompile("[^a-z0-9_-]+")

func locationWorkspaceID(id string) string {
	return "ws_" + digest([]byte("workspace-location:" + id))[:32]
}

func locationWorkspace(st *state, l *ProjectLocation) *workspaceRecord {
	m, p := st.Machines[l.MachineID], st.Projects[l.ProjectID]
	if m == nil || p == nil || m.Machine.Revoked || l.Mode != "" && l.Mode != "attached" && l.Mode != "managed" {
		return nil
	}
	cwd := l.Cwd
	if l.Mode == "managed" {
		cwd = defaultManagedPrimaryCwd(m.Machine, cwd)
	}
	name := l.Name
	if name == "" {
		name = p.Project.Name
	}
	isDefault := true
	for _, id := range sortedKeys(st.Locations) {
		other := st.Locations[id]
		if other.ProjectID == l.ProjectID && other.MachineID == l.MachineID {
			isDefault = id == l.ID
			break
		}
	}
	return &workspaceRecord{Workspace: Workspace{ID: locationWorkspaceID(l.ID), ProjectID: l.ProjectID, MachineID: l.MachineID, Name: name, Kind: "main", Path: cwd, SourceLocationID: l.ID, IsDefault: isDefault, Status: "ready", CreatedAt: l.CreatedAt, UpdatedAt: l.CreatedAt}, OwnerID: m.Machine.OwnerID}
}

func workspaceByID(st *state, id string) *workspaceRecord {
	if record := st.Workspaces[id]; record != nil {
		if record.Deleted || record.Workspace.SourceLocationID != "" && st.Locations[record.Workspace.SourceLocationID] == nil {
			return nil
		}
		return record
	}
	if !workspaceIDPattern.MatchString(id) {
		return nil
	}
	for _, loc := range st.Locations {
		if locationWorkspaceID(loc.ID) == id {
			return locationWorkspace(st, loc)
		}
	}
	return nil
}

func workspaceIDs(st *state) []string {
	ids := make(map[string]bool, len(st.Workspaces)+len(st.Locations))
	for id := range st.Workspaces {
		ids[id] = true
	}
	for id := range st.Locations {
		ids[locationWorkspaceID(id)] = true
	}
	return sortedKeys(ids)
}

func persistWorkspace(st *state, w *workspaceRecord) {
	if st.Workspaces == nil {
		st.Workspaces = map[string]*workspaceRecord{}
	}
	st.Workspaces[w.Workspace.ID] = w
}

func workspaceAccess(st *state, w *workspaceRecord, user string, write bool) error {
	if w == nil || w.Deleted || w.Workspace.SourceLocationID != "" && st.Locations[w.Workspace.SourceLocationID] == nil {
		return missing()
	}
	m := st.Machines[w.Workspace.MachineID]
	if m == nil || m.Machine.Revoked || m.HiddenClusterID != "" {
		return missing()
	}
	if w.Workspace.ProjectID == "" {
		if w.OwnerID != user || m.Machine.OwnerID != user {
			return missing()
		}
		return nil
	}
	role := projectRole(st, user, w.Workspace.ProjectID)
	if role == "" {
		return missing()
	}
	if write && !editable(role) {
		return problem(403, "PROJECT_READ_ONLY", "This project role cannot modify or run a workspace.")
	}
	return nil
}

func workspaceSessions(st *state, id string) []WorkspaceSessionRef {
	refs := []WorkspaceSessionRef{}
	workspace := workspaceByID(st, id)
	for _, sid := range sortedKeys(st.Sessions) {
		s := st.Sessions[sid].Session
		if (s.WorkspaceID == id || sameLegacyWorkspace(st, workspace, s)) && !terminal(s.Status) && s.ArchivedAt == nil {
			refs = append(refs, WorkspaceSessionRef{s.ID, s.Title, s.Status, s.HarnessID, s.Role, s.ParentSessionID})
		}
	}
	return refs
}

func workspaceView(st *state, w *workspaceRecord) Workspace {
	v := w.Workspace
	if m := st.Machines[v.MachineID]; m != nil {
		v.MachineName = m.Machine.Name
	}
	if p := workspaceByID(st, v.ParentWorkspaceID); p != nil {
		v.ParentWorkspaceName = p.Workspace.Name
	}
	if v.Repos == nil {
		v.Repos = []WorkspaceRepoSnapshot{}
	}
	v.ActiveSessions = []WorkspaceSessionRef{}
	return v
}

func (s *Server) workspaceSessionViews(st *state, refs []WorkspaceSessionRef, viewer string) []WorkspaceSessionRef {
	visible := []WorkspaceSessionRef{}
	for _, ref := range refs {
		if session := st.Sessions[ref.SessionID]; session != nil && s.canReadSession(st, viewer, session.Session) {
			visible = append(visible, ref)
		}
	}
	return visible
}

func (s *Server) workspaceViewFor(st *state, w *workspaceRecord, viewer string) Workspace {
	v := workspaceView(st, w)
	v.ActiveSessions = s.workspaceSessionViews(st, workspaceSessions(st, v.ID), viewer)
	return v
}

func sameLegacyWorkspace(st *state, w *workspaceRecord, session Session) bool {
	if w == nil || session.WorkspaceID != "" || session.Worktree || w.Workspace.Kind != "main" || session.MachineID != w.Workspace.MachineID || session.ProjectID != w.Workspace.ProjectID || systemSession(st, session) {
		return false
	}
	m := st.Machines[session.MachineID]
	return m != nil && sameDirectory(session.Cwd, w.Workspace.Path, m.Machine) && workspaceAccess(st, w, session.OwnerID, false) == nil
}

func sessionWorkspaceView(st *state, session Session) Session {
	w := workspaceByID(st, session.WorkspaceID)
	if w == nil && session.WorkspaceID == "" && !session.Worktree && !systemSession(st, session) {
		w = workspaceAtPath(st, session.OwnerID, session.MachineID, session.ProjectID, session.Cwd, true)
	}
	if w != nil {
		session.WorkspaceID = w.Workspace.ID
		session.WorkspaceName, session.WorkspaceKind = w.Workspace.Name, w.Workspace.Kind
		session.WorkspaceOriginPath, session.WorkspaceBranch = w.Workspace.OriginPath, w.Workspace.BranchName
	}
	return session
}

func workspaceAtPath(st *state, user, machine, project, cwd string, mainOnly bool) *workspaceRecord {
	m := st.Machines[machine]
	if m == nil {
		return nil
	}
	for _, id := range workspaceIDs(st) {
		w := workspaceByID(st, id)
		if w == nil || w.Workspace.MachineID != machine || w.Workspace.ProjectID != project || mainOnly && w.Workspace.Kind != "main" || workspaceAccess(st, w, user, false) != nil {
			continue
		}
		if sameDirectory(w.Workspace.Path, cwd, m.Machine) {
			return w
		}
	}
	return nil
}

type workspaceCreateInput struct {
	ProjectID             string `json:"projectId"`
	MachineID             string `json:"machineId"`
	Kind                  string `json:"kind"`
	Name                  string `json:"name"`
	Path                  string `json:"path,omitempty"`
	ParentWorkspaceID     string `json:"parentWorkspaceId,omitempty"`
	BranchName            string `json:"branchName,omitempty"`
	IncludeUncommitted    bool   `json:"includeUncommitted,omitempty"`
	BootstrapFromManifest bool   `json:"bootstrapFromManifest,omitempty"`
}

func workspaceBranchName(name, branch, id string) (string, error) {
	if branch == "" {
		slug := strings.Trim(branchSlugPattern.ReplaceAllString(strings.ToLower(name), "-"), "-_")
		if slug == "" {
			slug = id[3:15]
		}
		branch = "ws/" + slug
	}
	if !validWorkspaceGitBranch(branch) {
		return "", invalid("Choose a valid Git branch name.")
	}
	return branch, nil
}

func validWorkspaceGitBranch(branch string) bool {
	if !bounded(branch, 240) || branch == "" || branch == "@" || strings.HasPrefix(branch, "-") || strings.HasSuffix(branch, ".") || strings.Contains(branch, "..") || strings.Contains(branch, "@{") || strings.ContainsAny(branch, " ~^:?*[\\\t\r\n") {
		return false
	}
	for _, part := range strings.Split(branch, "/") {
		if part == "" || strings.HasPrefix(part, ".") || strings.HasSuffix(part, ".lock") {
			return false
		}
	}
	return true
}

func workspaceManagedPath(m Machine, project, user string, def bool, id string) string {
	if len(m.Roots) == 0 {
		return ""
	}
	if m.Kind == "kubernetes_cluster" {
		if project != "" {
			if def {
				return machineJoin(m, m.Roots[0], "projects", project, "main")
			}
			return machineJoin(m, m.Roots[0], "projects", project, "workspaces", id)
		}
		if def {
			return machineJoin(m, m.Roots[0], "personal", user, "default")
		}
		return machineJoin(m, m.Roots[0], "personal", user, "workspaces", id)
	}
	if def {
		return machineJoin(m, m.Roots[0], ".aib-workspaces", "personal", user, "default")
	}
	return machineJoin(m, m.Roots[0], ".aib-workspaces", id)
}

func (s *Server) createWorkspace(st *state, r *http.Request, raw []byte) (int, any, error) {
	var in workspaceCreateInput
	if err := decodeBody(raw, &in); err != nil {
		return 0, nil, err
	}
	return s.newWorkspace(st, actor(r).UserID, in, false)
}

func (s *Server) newWorkspace(st *state, user string, in workspaceCreateInput, personalDefault bool) (int, any, error) {
	in.Name = strings.TrimSpace(in.Name)
	if !label(in.Name, 128) || in.Kind != "main" && in.Kind != "branch" {
		return 0, nil, invalid("Enter a workspace name and kind main or branch.")
	}
	var parent *workspaceRecord
	if in.Kind == "branch" {
		if in.Path != "" || in.BootstrapFromManifest {
			return 0, nil, invalid("A branch workspace inherits its machine and allocates its path automatically.")
		}
		parent = workspaceByID(st, in.ParentWorkspaceID)
		if err := workspaceAccess(st, parent, user, true); err != nil {
			return 0, nil, err
		}
		if parent.Workspace.Status != "ready" || !parent.Workspace.NeedsRebuild && workspaceCommandPending(st, parent.Workspace.ID) {
			return 0, nil, workspaceBusy()
		}
		if in.MachineID != "" && in.MachineID != parent.Workspace.MachineID || in.ProjectID != "" && in.ProjectID != parent.Workspace.ProjectID {
			return 0, nil, invalid("A branch workspace must use the parent machine and project.")
		}
		in.MachineID, in.ProjectID = parent.Workspace.MachineID, parent.Workspace.ProjectID
	} else if in.ParentWorkspaceID != "" || in.BranchName != "" || in.IncludeUncommitted {
		return 0, nil, invalid("Branch settings require kind branch.")
	}
	m := st.Machines[in.MachineID]
	if m == nil || m.Machine.Revoked || m.HiddenClusterID != "" {
		return 0, nil, missing()
	}
	if in.ProjectID == "" && m.Machine.OwnerID != user || in.ProjectID != "" && projectRole(st, user, in.ProjectID) == "" {
		return 0, nil, missing()
	}
	if in.ProjectID != "" && in.Kind == "main" && (m.Machine.OwnerID != user || !manageable(projectRole(st, user, in.ProjectID))) {
		return 0, nil, problem(403, "WORKSPACE_BIND_DENIED", "Only the machine owner with project management access can bind a main workspace.")
	}
	if !s.machineAvailable(st, m.Machine) {
		return 0, nil, conflict("The workspace machine is offline.")
	}
	if m.Machine.Kind != "kubernetes_cluster" && !m.Machine.WorkspaceRuntime {
		return 0, nil, problem(422, "NODE_UPDATE_REQUIRED", "Update the Node to provision workspaces.")
	}
	if len(st.Workspaces) >= 10000 {
		return 0, nil, errStateLimit
	}
	id, err := newID("ws_")
	if err != nil {
		return 0, nil, err
	}
	now := s.now().UTC()
	w := &workspaceRecord{Workspace: Workspace{ID: id, ProjectID: in.ProjectID, MachineID: in.MachineID, Name: in.Name, Kind: in.Kind, Path: in.Path, IsPersonal: in.ProjectID == "", IsDefault: personalDefault, Status: "provisioning", CreatedAt: now, UpdatedAt: now}, OwnerID: user}
	kind := "workspace_prepare"
	payload := map[string]any{}
	if parent != nil {
		kind = "workspace_derive"
		w.Workspace.ParentWorkspaceID, w.Workspace.ParentWorkspaceName, w.Workspace.OriginPath = parent.Workspace.ID, parent.Workspace.Name, parent.Workspace.Path
		w.Workspace.Path = workspaceManagedPath(m.Machine, in.ProjectID, user, false, id)
		w.Workspace.BranchName, err = workspaceBranchName(in.Name, in.BranchName, id)
		if err != nil {
			return 0, nil, err
		}
		payload["includeUncommitted"] = in.IncludeUncommitted
	} else {
		if in.ProjectID != "" {
			w.Workspace.IsDefault = true
			for _, existingID := range workspaceIDs(st) {
				existing := workspaceByID(st, existingID)
				if existing != nil && existing.Workspace.ProjectID == in.ProjectID && existing.Workspace.MachineID == in.MachineID && existing.Workspace.Kind == "main" && existing.Workspace.IsDefault {
					w.Workspace.IsDefault = false
					break
				}
			}
		}
		if in.Path == "" {
			if !personalDefault && m.Machine.Kind != "kubernetes_cluster" {
				return 0, nil, invalid("An absolute path is required for a main workspace on a standard Node.")
			}
			w.Workspace.Path = workspaceManagedPath(m.Machine, in.ProjectID, user, w.Workspace.IsDefault, id)
			payload["createDirectory"] = true
		}
		if existing := workspaceAtPath(st, user, in.MachineID, in.ProjectID, w.Workspace.Path, false); existing != nil {
			return 0, nil, problem(409, "WORKSPACE_EXISTS", "A workspace already uses this directory.")
		}
		if in.BootstrapFromManifest {
			p := st.Projects[in.ProjectID]
			if p == nil || p.Project.RepoManifest == nil {
				return 0, nil, invalid("This project has no repository manifest to bootstrap.")
			}
			payload["repoManifest"] = p.Project.RepoManifest
			w.BootstrapManifest = p.Project.RepoManifest
			if err := s.gitCredentialPayload(st, p.Project, m.Machine.OwnerID, payload); err != nil {
				return 0, nil, err
			}
		}
	}
	if !pathAllowed(w.Workspace.Path, m.Machine) {
		return 0, nil, problem(403, "ROOT_DENIED", "Choose a workspace path within the machine roots.")
	}
	if m.Machine.Kind == "kubernetes_cluster" {
		scope := m.Machine
		scope.Roots = []string{machineJoin(m.Machine, m.Machine.Roots[0], "personal", user)}
		if in.ProjectID != "" {
			scope.Roots = []string{machineJoin(m.Machine, m.Machine.Roots[0], "projects", in.ProjectID)}
		}
		if !pathAllowed(w.Workspace.Path, scope) {
			return 0, nil, problem(403, "PROJECT_DIRECTORY_DENIED", "Choose a path in the allocated cluster workspace scope.")
		}
	}
	persistWorkspace(st, w)
	return s.queueWorkspace(st, w, kind, payload)
}

func (s *Server) sessionWorkspaceSelection(st *state, user, id, machine, project string) (*workspaceRecord, error) {
	w := workspaceByID(st, id)
	if err := workspaceAccess(st, w, user, true); err != nil {
		return nil, err
	}
	if machine != "" && machine != w.Workspace.MachineID || project != "" && project != w.Workspace.ProjectID {
		return nil, invalid("The selected machine and project must match the workspace.")
	}
	if w.Workspace.Status != "ready" || !w.Workspace.NeedsRebuild && workspaceCommandPending(st, id) {
		return nil, workspaceBusy()
	}
	m := st.Machines[w.Workspace.MachineID]
	if m.Machine.Kind != "kubernetes_cluster" && !m.Machine.WorkspaceRuntime {
		return nil, problem(422, "NODE_UPDATE_REQUIRED", "Update the Node before opening workspace sessions.")
	}
	s.detachUnavailableWorkspace(st, w)
	return w, nil
}

func (s *Server) workspaceResponse(st *state, w *workspaceRecord, viewer string) map[string]Workspace {
	return map[string]Workspace{"workspace": s.workspaceViewFor(st, w, viewer)}
}

func (s *Server) ensurePersonalWorkspace(st *state, r *http.Request, raw []byte) (int, any, error) {
	var in struct {
		MachineID string `json:"machineId"`
	}
	if err := decodeBody(raw, &in); err != nil {
		return 0, nil, err
	}
	return s.ensurePersonal(st, actor(r).UserID, in.MachineID)
}

func (s *Server) ensurePersonal(st *state, user, machine string) (int, any, error) {
	m := st.Machines[machine]
	if m == nil || m.Machine.OwnerID != user || m.Machine.Revoked || m.HiddenClusterID != "" {
		return 0, nil, missing()
	}
	for _, w := range st.Workspaces {
		if !w.Deleted && w.Workspace.IsPersonal && w.Workspace.IsDefault && w.Workspace.MachineID == machine && w.OwnerID == user {
			if w.Workspace.Status == "error" {
				w.Workspace.Status, w.Workspace.Error = "provisioning", ""
				return s.queueWorkspace(st, w, "workspace_prepare", map[string]any{"createDirectory": true})
			}
			if w.Workspace.Status == "provisioning" {
				for _, c := range st.Commands {
					if workspacePending(c) && c.WorkspaceID == w.Workspace.ID {
						return 202, workspaceTicket{c.Command.ID}, nil
					}
				}
				return 0, nil, workspaceBusy()
			}
			if w.Workspace.Status != "ready" {
				return 0, nil, workspaceBusy()
			}
			return 200, s.workspaceResponse(st, w, user), nil
		}
	}
	return s.newWorkspace(st, user, workspaceCreateInput{MachineID: machine, Kind: "main", Name: "Personal workspace"}, true)
}

func (s *Server) listWorkspaceViews(st *state, user, project, machine string) []Workspace {
	result := []Workspace{}
	for _, id := range workspaceIDs(st) {
		w := workspaceByID(st, id)
		if w == nil || workspaceAccess(st, w, user, false) != nil {
			continue
		}
		v := w.Workspace
		if machine != "" && machine != v.MachineID || project == "personal" && !v.IsPersonal || project != "" && project != "personal" && project != v.ProjectID {
			continue
		}
		result = append(result, s.workspaceViewFor(st, w, user))
	}
	return result
}

func (s *Server) getWorkspace(st *state, r *http.Request, _ []byte) (int, any, error) {
	w := workspaceByID(st, r.PathValue("id"))
	if err := workspaceAccess(st, w, actor(r).UserID, false); err != nil {
		return 0, nil, err
	}
	return 200, s.workspaceResponse(st, w, actor(r).UserID), nil
}

func (s *Server) renameWorkspace(st *state, r *http.Request, raw []byte) (int, any, error) {
	w := workspaceByID(st, r.PathValue("id"))
	if err := workspaceAccess(st, w, actor(r).UserID, true); err != nil {
		return 0, nil, err
	}
	if w.Workspace.Status == "deleting" {
		return 0, nil, workspaceBusy()
	}
	var in struct {
		Name *string `json:"name"`
	}
	if err := decodeBody(raw, &in); err != nil {
		return 0, nil, err
	}
	if in.Name == nil {
		return 200, s.workspaceResponse(st, w, actor(r).UserID), nil
	}
	name := strings.TrimSpace(*in.Name)
	if !label(name, 128) {
		return 0, nil, invalid("Enter a workspace name of at most 128 characters.")
	}
	w.Workspace.Name, w.Workspace.UpdatedAt = name, s.now().UTC()
	persistWorkspace(st, w)
	return 200, s.workspaceResponse(st, w, actor(r).UserID), nil
}

func (s *Server) deleteWorkspace(st *state, r *http.Request, raw []byte) (int, any, error) {
	w := workspaceByID(st, r.PathValue("id"))
	if err := workspaceAccess(st, w, actor(r).UserID, true); err != nil {
		return 0, nil, err
	}
	if w.OwnerID != actor(r).UserID && !manageable(projectRole(st, actor(r).UserID, w.Workspace.ProjectID)) {
		return 0, nil, problem(403, "WORKSPACE_DELETE_DENIED", "Only a workspace owner or project manager can delete this workspace.")
	}
	var body struct{}
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := decodeBody(raw, &body); err != nil {
			return 0, nil, err
		}
	}
	forceValues := r.URL.Query()["force"]
	if len(forceValues) > 1 || len(forceValues) == 1 && forceValues[0] != "true" && forceValues[0] != "false" {
		return 0, nil, invalid("force must be true or false.")
	}
	force := len(forceValues) == 1 && forceValues[0] == "true"
	if workspaceCommandPending(st, w.Workspace.ID) {
		return 0, nil, workspaceBusy()
	}
	active := workspaceSessions(st, w.Workspace.ID)
	if len(active) > 0 && !force {
		return 0, nil, &apiError{status: 409, code: "WORKSPACE_IN_USE", message: "Close active sessions or retry with force.", details: map[string]any{"activeSessionCount": len(active), "activeSessions": s.workspaceSessionViews(st, active, actor(r).UserID)}}
	}
	if w.Workspace.Kind == "branch" {
		for _, id := range workspaceIDs(st) {
			if child := workspaceByID(st, id); child != nil && child.Workspace.ParentWorkspaceID == w.Workspace.ID {
				return 0, nil, problem(409, "WORKSPACE_HAS_CHILDREN", "Delete child workspaces before removing their branch origin.")
			}
		}
	}
	for _, ref := range active {
		record := st.Sessions[ref.SessionID]
		if record.Session.Status == "closing" {
			if failedWorkspaceClose(st, ref.SessionID) != nil {
				if _, err := s.queue(st, record, "close", map[string]any{}); err != nil {
					return 0, nil, err
				}
			}
			continue
		}
		if record.Hibernated || record.WaitingClusterWorker || st.Machines[executionMachineID(record)] == nil || st.Machines[executionMachineID(record)].Machine.Revoked {
			if err := s.stopUnboundSession(st, record, false, "Workspace was deleted."); err != nil {
				return 0, nil, err
			}
			continue
		}
		req := r.Clone(r.Context())
		req.SetPathValue("id", ref.SessionID)
		if _, _, err := s.closeSession(st, req, []byte("{}")); err != nil {
			return 0, nil, err
		}
	}
	s.detachUnavailableWorkspace(st, w)
	if w.Workspace.Kind == "main" || w.Workspace.NeedsRebuild {
		markWorkspaceDeleted(st, w)
		return 200, map[string]any{"deleted": true, "id": w.Workspace.ID}, nil
	}
	w.Workspace.Status, w.Workspace.UpdatedAt = "deleting", s.now().UTC()
	return s.queueWorkspace(st, w, "workspace_delete", map[string]any{"force": force})
}

func markWorkspaceDeleted(st *state, w *workspaceRecord) {
	if w.Workspace.SourceLocationID != "" {
		w.Deleted = true
		persistWorkspace(st, w)
	} else {
		delete(st.Workspaces, w.Workspace.ID)
	}
}

func (s *Server) mergeWorkspace(st *state, r *http.Request, raw []byte) (int, any, error) {
	w := workspaceByID(st, r.PathValue("id"))
	if err := workspaceAccess(st, w, actor(r).UserID, true); err != nil {
		return 0, nil, err
	}
	if w.Workspace.Kind != "branch" {
		return 0, nil, invalid("Merge-back requires a branch workspace.")
	}
	if w.Workspace.Status != "ready" || !w.Workspace.NeedsRebuild &&
		(workspaceCommandPending(st, w.Workspace.ID) || workspaceCommandPending(st, w.Workspace.ParentWorkspaceID)) {
		return 0, nil, workspaceBusy()
	}
	var in struct {
		Strategy      string `json:"strategy,omitempty"`
		IncludeNonGit bool   `json:"includeNonGit,omitempty"`
	}
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := decodeBody(raw, &in); err != nil {
			return 0, nil, err
		}
	}
	if in.Strategy == "" {
		in.Strategy = "ff-only"
	}
	if in.Strategy != "ff-only" && in.Strategy != "merge" {
		return 0, nil, invalid("strategy must be ff-only or merge.")
	}
	return s.queueWorkspace(st, w, "workspace_merge_back", map[string]any{"strategy": in.Strategy, "includeNonGit": in.IncludeNonGit})
}

func workspaceBusy() error {
	return problem(409, "WORKSPACE_BUSY", "Wait for the current workspace operation to finish.")
}

func (s *Server) workspaceRoutes() {
	s.mux.HandleFunc("GET /api/v1/workspaces", s.listWorkspacesHTTP)
	s.route("POST /api/v1/workspaces", "admin", true, s.createWorkspace)
	s.route("POST /api/v1/workspaces/ensure-personal", "admin", true, s.ensurePersonalWorkspace)
	s.route("GET /api/v1/workspaces/{id}", "admin", false, s.getWorkspace)
	s.route("PATCH /api/v1/workspaces/{id}", "admin", true, s.renameWorkspace)
	s.route("DELETE /api/v1/workspaces/{id}", "admin", true, s.deleteWorkspace)
	s.mux.HandleFunc("GET /api/v1/workspaces/{id}/diff", s.workspaceDiffHTTP)
	s.route("POST /api/v1/workspaces/{id}/merge-back", "admin", true, s.mergeWorkspace)
	s.route("GET /api/v1/runtime/workspace", "runtime", false, s.runtimeWorkspace)
	s.route("POST /api/v1/runtime/workspace/fork", "runtime", true, s.forkRuntimeWorkspace)
	s.mux.HandleFunc("POST /api/v1/runtime/git-credential", s.retiredGitCredential)
	s.mux.HandleFunc(runtimeGitProxyPrefix+"{remote...}", s.gitProxyHTTP)
	s.mux.HandleFunc(nodeGitProxyPrefix+"{id}/{commandId}/{remote...}", s.gitProxyHTTP)
	s.mux.HandleFunc(scriptGitProxyPrefix+"{remote...}", s.gitProxyHTTP)
	s.route("POST /api/v1/git-push-approvals", "admin", true, s.approveGitPush)
}

func workspaceSave(st *state, s *Server) error {
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if len(data) > 60<<20 {
		return errStateLimit
	}
	return s.store.save(*st, data)
}
