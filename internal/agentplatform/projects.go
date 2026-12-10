package agentplatform

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

func projectRole(st *state, userID, projectID string) string {
	p := st.Projects[projectID]
	if p == nil {
		return ""
	}
	return p.Members[userID].Role
}
func manageable(role string) bool { return role == "owner" || role == "admin" }
func editable(role string) bool   { return manageable(role) || role == "editor" }

func roleRank(role string) int {
	switch role {
	case "viewer":
		return 1
	case "editor":
		return 2
	case "admin":
		return 3
	case "owner":
		return 4
	default:
		return 0
	}
}

func collaboratorRole(role string) bool {
	return role == "viewer" || role == "editor" || role == "admin"
}

func systemNativeSession(st *state, machineID, nativeID string) bool {
	if nativeID == "" {
		return false
	}
	for _, record := range st.Sessions {
		session := record.Session
		if session.MachineID == machineID && session.NativeSessionID == nativeID && systemSession(st, session) {
			return true
		}
	}
	return false
}

func systemNativeSessionDenied() error {
	return problem(403, "SYSTEM_SESSION_RESTRICTED", "Only site administrators can access system session history outside projects.")
}

func (s *Server) nativeHistoryAccess(st *state, userID, machineID, harnessID, projectID, nativeID string, write bool) error {
	m := st.Machines[machineID]
	if m == nil {
		return missing()
	}
	if systemNativeSession(st, machineID, nativeID) {
		if projectID != "" || !isSiteAdmin(st, userID) {
			return systemNativeSessionDenied()
		}
		return nil
	}
	known := false
	for _, record := range st.Sessions {
		session := record.Session
		if nativeID == "" || session.MachineID != machineID || session.HarnessID != harnessID || session.NativeSessionID != nativeID {
			continue
		}
		known = true
		if session.OwnerID == userID && (session.ProjectID == projectID || m.Machine.OwnerID == userID) {
			return nil
		}
		if session.ProjectID != projectID {
			continue
		}
		share, _ := s.projectShareAccess(st, userID, session, "")
		if share != nil && share.Share.ContentMode == "live" && (!write || share.Share.writable()) {
			return nil
		}
	}
	if !known && m.Machine.OwnerID == userID {
		return nil
	}
	return missing()
}
func sameDirectory(a, b string, m Machine) bool {
	left := m
	left.Roots = []string{a}
	right := m
	right.Roots = []string{b}
	return pathAllowed(a, right) && pathAllowed(b, left)
}
func projectScopeCwd(st *state, machineID, projectID, cwd string) string {
	m := st.Machines[machineID]
	if m == nil {
		return ""
	}
	for _, l := range st.Locations {
		if l.ProjectID == projectID && l.MachineID == machineID {
			if sameDirectory(cwd, l.Cwd, m.Machine) {
				return l.Cwd
			}
			if l.Mode == "managed" && sameDirectory(cwd, defaultManagedPrimaryCwd(m.Machine, l.Cwd), m.Machine) {
				return cwd
			}
		}
	}
	for _, record := range st.Sessions {
		if record.Session.ProjectID == projectID && record.Session.MachineID == machineID && record.Session.WorktreeBranch != "" && sameDirectory(cwd, record.Session.Cwd, m.Machine) && validWorktreeCwd(st, record, cwd) {
			return cwd
		}
	}
	for _, record := range st.Workspaces {
		w := record.Workspace
		if workspaceByID(st, w.ID) != nil && w.Status == "ready" && w.ProjectID == projectID && w.MachineID == machineID && sameDirectory(cwd, w.Path, m.Machine) {
			return w.Path
		}
	}
	if isDefaultManagedPath(m.Machine, projectID, cwd) {
		return cwd
	}
	return ""
}
func jsonFields(raw []byte, target any) error {
	if err := json.Unmarshal(raw, target); err != nil {
		return invalid("Invalid JSON body.")
	}
	return nil
}
func canReadMachine(st *state, userID, machineID string) bool {
	m := st.Machines[machineID]
	if m == nil {
		return false
	}
	if m.Machine.OwnerID == userID {
		return true
	}
	for _, workspace := range st.Workspaces {
		if workspace.Workspace.MachineID == machineID && workspace.Workspace.ProjectID != "" && workspaceAccess(st, workspace, userID, false) == nil {
			return true
		}
	}
	for _, location := range st.Locations {
		if location.MachineID == machineID && projectRole(st, userID, location.ProjectID) != "" {
			return true
		}
	}
	return false
}
func publicMachine(st *state, userID string, machine Machine) Machine {
	machine = machineCatalogRevisions(st, machine)
	if machine.UpdateStatus == "" {
		machine.UpdateStatus = "idle"
	}
	if machine.OwnerID == userID {
		return machine
	}
	machine.ClusterConfig = nil
	machine.ClusterStatus = nil
	machine.K8sNodeConfig = nil
	machine.K8sNodeStatus = nil
	machine.Description = ""
	machine.ControllerURL = ""
	machine.MetadataVersion = 0
	machine.RemoteRelay = nil
	machine.Storage = nil
	machine.StorageRelay = nil
	machine.Roots = []string{}
	seen := map[string]bool{}
	for _, id := range sortedKeys(st.Locations) {
		loc := st.Locations[id]
		if loc.MachineID == machine.ID && projectRole(st, userID, loc.ProjectID) != "" && !seen[loc.Cwd] {
			machine.Roots = append(machine.Roots, loc.Cwd)
			seen[loc.Cwd] = true
		}
	}
	for _, id := range sortedKeys(st.Workspaces) {
		w := st.Workspaces[id]
		if w.Workspace.MachineID == machine.ID && w.Workspace.Status == "ready" && !seen[w.Workspace.Path] && workspaceAccess(st, w, userID, false) == nil {
			machine.Roots = append(machine.Roots, w.Workspace.Path)
			seen[w.Workspace.Path] = true
		}
	}
	return machine
}

func (s *Server) publicMachine(st *state, userID string, machine Machine) Machine {
	machine = publicMachine(st, userID, machine)
	if machine.OwnerID == userID {
		machine.StorageRelay = &StorageRelayStatus{Connected: s.storage.nodeConnected(machine.ID, machine.InstanceID)}
	}
	return machine
}
func (s *Server) executionScope(st *state, userID, machineID, projectID, cwd string, write bool) error {
	m := st.Machines[machineID]
	if m == nil {
		return missing()
	}
	if projectID == "" {
		if m.Machine.OwnerID != userID {
			return missing()
		}
	} else {
		role := projectRole(st, userID, projectID)
		if role == "" {
			return missing()
		}
		if write && !editable(role) {
			return problem(403, "PROJECT_READ_ONLY", "This project role can read history but cannot run or control agents.")
		}
		allowed := false
		if worktree := projectWorktree(st, m.Machine, projectID, cwd, false); worktree != nil {
			if !validWorktreeCwd(st, worktree, cwd) || !s.canReadSession(st, userID, worktree.Session) {
				return problem(403, "PROJECT_DIRECTORY_DENIED", "This project worktree is unavailable to the caller.")
			}
			allowed = true
		}
		for _, location := range st.Locations {
			if location.ProjectID == projectID && location.MachineID == machineID {
				if sameDirectory(cwd, location.Cwd, m.Machine) || location.Mode == "managed" && sameDirectory(cwd, defaultManagedPrimaryCwd(m.Machine, location.Cwd), m.Machine) {
					allowed = true
					break
				}
			}
		}
		if !allowed {
			w := workspaceAtPath(st, userID, machineID, projectID, cwd, true)
			allowed = w != nil && w.Workspace.Status == "ready"
		}
		if !allowed && manageable(role) && m.Machine.OwnerID == userID && !m.Machine.Revoked && isDefaultManagedPath(m.Machine, projectID, cwd) {
			allowed = true
		}
		if !allowed {
			return problem(403, "PROJECT_DIRECTORY_DENIED", "Choose a machine directory explicitly bound to this project.")
		}
	}
	if !pathAllowed(cwd, m.Machine) {
		return problem(403, "ROOT_DENIED", "The directory is outside this machine's allowed roots.")
	}
	return nil
}
func (s *Server) sessionExecutionScope(st *state, session Session) error {
	if session.WorkspaceID != "" {
		if w := workspaceByID(st, session.WorkspaceID); w != nil && w.Workspace.ProjectID == session.ProjectID && w.Workspace.MachineID == session.MachineID {
			if m := st.Machines[session.MachineID]; m != nil && sameDirectory(w.Workspace.Path, session.Cwd, m.Machine) {
				if w.Workspace.Status != "ready" {
					return workspaceBusy()
				}
				return workspaceAccess(st, w, session.OwnerID, true)
			}
		}
	}
	if session.WorkspaceKind == "branch" {
		return problem(409, "WORKSPACE_UNAVAILABLE", "The session's branch workspace is unavailable.")
	}
	return s.executionScope(st, session.OwnerID, session.MachineID, session.ProjectID, session.Cwd, true)
}

func (s *Server) authorizeUserRequest(st *state, r *http.Request, raw []byte, pattern string) error {
	p := actor(r)
	switch pattern {
	case "GET /api/v1/system-settings", "PUT /api/v1/system-settings", "POST /api/v1/machines/{id}/update", "POST /api/v1/machines/update-batch":
		if !isSiteAdmin(st, p.UserID) {
			return siteAdminRequired()
		}
		if pattern == "PUT /api/v1/system-settings" && p.CookieToken == "" {
			return problem(403, "CSRF_INVALID", "Sign in as a site administrator and supply the account CSRF token.")
		}
		return nil
	}
	if pattern == "POST /api/v1/machines/{id}/settings" {
		return machineSettingsAccess(st, p, r.PathValue("id"))
	}
	if pattern == "GET /api/v1/machine-settings/operations/{id}" {
		record := st.MachineSettings[r.PathValue("id")]
		if record == nil || record.OwnerID != p.UserID {
			return missing()
		}
		return machineSettingsAccess(st, p, record.Operation.MachineID)
	}
	personalSync := strings.Contains(pattern, "/api/v1/resource-sync/") || strings.Contains(pattern, "/api/v1/account-sync/") || strings.Contains(pattern, "/api/v1/account-pools") || strings.Contains(pattern, "/api/v1/configurations/{id}/sync-policy")
	if personalSync && (p.Legacy || p.CookieToken == "") {
		return problem(403, "ACCOUNT_REQUIRED", "Personal-resource sync requires an account sign-in.")
	}
	if strings.Contains(pattern, "/api/v1/account-sync/") {
		return accountSyncAccess(st, r, raw)
	}
	if p.UserID == "" {
		return problem(401, "UNAUTHORIZED", "Sign in to continue.")
	}
	if pattern == "GET /api/v1/operations/{id}" || pattern == "POST /api/v1/operations/{id}/cancel" {
		if operation := st.Operations[r.PathValue("id")]; operation != nil && operation.Operation.Kind == "account" {
			if operation.OwnerID != p.UserID {
				return missing()
			}
			if err := accountInspectionAccess(st, p, operation.Operation.MachineID, operation.Operation.ProjectID); err != nil {
				return err
			}
		}
	}
	if strings.Contains(pattern, "/sessions/{id}") {
		record := st.Sessions[r.PathValue("id")]
		if record == nil {
			return missing()
		}
		session := record.Session
		owner := session.OwnerID == p.UserID
		switch pattern {
		case "DELETE /api/v1/sessions/{id}":
			if systemSession(st, session) && !isSiteAdmin(st, p.UserID) {
				return missing()
			}
			if !owner {
				return problem(403, "SESSION_OWNER_REQUIRED", "Only the session owner can permanently delete this session.")
			}
			return nil
		case "GET /api/v1/sessions/{id}/shares", "POST /api/v1/sessions/{id}/shares", "POST /api/v1/sessions/{id}/shares/{shareId}/revoke":
			if !owner {
				return missing()
			}
			return nil
		case "POST /api/v1/sessions/{id}/open-share":
			if owner {
				return nil
			}
			share, exhausted, matched := s.selectProjectShare(st, p.UserID, session, nil)
			if !matched {
				return missing()
			}
			if share == nil && exhausted == nil {
				return shareExpired()
			}
			return nil
		}
		share, err := s.sessionRequestShare(st, r, session)
		if err != nil {
			return err
		}
		switch pattern {
		case "GET /api/v1/sessions/{id}", "GET /api/v1/sessions/{id}/events", "GET /api/v1/sessions/{id}/summary":
			return nil
		case "POST /api/v1/sessions/{id}/messages":
			if !owner && !share.Share.writable() {
				return problem(403, "SHARE_READ_ONLY", "This share does not allow messages.")
			}
		default:
			if !owner {
				return problem(403, "SESSION_OWNER_REQUIRED", "Only the session owner can perform this action.")
			}
			if strings.HasSuffix(pattern, "/auto-approve") {
				return nil
			}
		}
		return s.sessionExecutionScope(st, session)
	}
	if pattern == "POST /api/v1/sessions" {
		var input struct {
			MachineID   string `json:"machineId"`
			ProjectID   string `json:"projectId"`
			Cwd         string `json:"cwd"`
			HarnessID   string `json:"harnessId"`
			ResumeID    string `json:"resumeSessionId"`
			WorkspaceID string `json:"workspaceId"`
		}
		if err := jsonFields(raw, &input); err != nil {
			return err
		}
		if input.WorkspaceID != "" {
			w, err := s.sessionWorkspaceSelection(st, p.UserID, input.WorkspaceID, input.MachineID, input.ProjectID)
			if err != nil {
				return err
			}
			input.MachineID, input.ProjectID, input.Cwd = w.Workspace.MachineID, w.Workspace.ProjectID, w.Workspace.Path
		}
		if (input.ProjectID != "" || !isSiteAdmin(st, p.UserID)) && systemNativeSession(st, input.MachineID, input.ResumeID) {
			return systemNativeSessionDenied()
		}
		if input.WorkspaceID == "" {
			if err := s.executionScope(st, p.UserID, input.MachineID, input.ProjectID, input.Cwd, true); err != nil {
				return err
			}
		}
		if input.ResumeID != "" {
			return s.nativeHistoryAccess(st, p.UserID, input.MachineID, input.HarnessID, input.ProjectID, input.ResumeID, true)
		}
		return nil
	}
	if pattern == "POST /api/v1/machines/{id}/revoke" || pattern == "POST /api/v1/machines/{id}/metadata" {
		m := st.Machines[r.PathValue("id")]
		if m == nil || m.Machine.OwnerID != p.UserID {
			return missing()
		}
	}
	if strings.HasPrefix(pattern, "POST /api/v1/machines/{id}/harnesses/") {
		var input struct {
			ProjectID   string `json:"projectId"`
			Cwd         string `json:"cwd"`
			Kind        string `json:"kind"`
			NativeID    string `json:"nativeSessionId"`
			WarmCluster bool   `json:"warmCluster"`
		}
		if err := jsonFields(raw, &input); err != nil {
			return err
		}
		if m := st.Machines[r.PathValue("id")]; input.WarmCluster && m != nil && m.Machine.OwnerID != p.UserID {
			return problem(403, "CATALOG_WARMUP_FORBIDDEN", "Only the cluster owner can warm a dynamic cluster.")
		}
		if input.Kind == "account" {
			if err := accountInspectionAccess(st, p, r.PathValue("id"), input.ProjectID); err != nil {
				return err
			}
		}
		if err := s.executionScope(st, p.UserID, r.PathValue("id"), input.ProjectID, input.Cwd, false); err != nil {
			return err
		}
		if input.Kind == "native_session" {
			return s.nativeHistoryAccess(st, p.UserID, r.PathValue("id"), r.PathValue("harnessId"), input.ProjectID, input.NativeID, false)
		}
		return nil
	}
	if strings.Contains(pattern, "/projects/{id}") {
		id := r.PathValue("id")
		project := st.Projects[id]
		if project == nil {
			return missing()
		}
		role := projectRole(st, p.UserID, id)
		switch pattern {
		case "POST /api/v1/projects/{id}/locations/{locationId}/remove":
			loc := st.Locations[r.PathValue("locationId")]
			if loc == nil || loc.ProjectID != id {
				return missing()
			}
			if manageable(role) || st.Machines[loc.MachineID].Machine.OwnerID == p.UserID {
				return nil
			}
		case "POST /api/v1/projects/{id}/bound-devices/{deviceId}/remove":
			if manageable(role) || s.ownsProjectDevice(project, r.PathValue("deviceId"), p.UserID) {
				return nil
			}
		case "POST /api/v1/projects/{id}/members/{userId}/remove":
			if manageable(role) || role != "" && p.UserID == r.PathValue("userId") {
				return nil
			}
		case "POST /api/v1/projects/{id}/locations/{locationId}/sync", "POST /api/v1/projects/{id}/events/ingest":
			if editable(role) {
				return nil
			}
			return problem(403, "PROJECT_READ_ONLY", "This role cannot sync repositories or ingest events.")
		case "GET /api/v1/projects/{id}":
			if role != "" {
				return nil
			}
		default:
			if manageable(role) {
				return nil
			}
		}
		if role == "" {
			return missing()
		}
		return problem(403, "PROJECT_READ_ONLY", "This action requires a project manager or ownership of the binding.")
	}
	if pattern == "POST /api/v1/invitations/accept" {
		var input struct {
			InviteToken string `json:"inviteToken"`
		}
		if err := decodeBody(raw, &input); err != nil {
			return err
		}
		hash := digest([]byte(input.InviteToken))
		for _, inv := range st.Invitations {
			if subtle.ConstantTimeCompare([]byte(inv.TokenHash), []byte(hash)) == 1 && max(1, inv.Invitation.MaxUses) == 1 && inv.Invitation.UsedAt != nil && projectRole(st, p.UserID, inv.Invitation.ProjectID) == "" {
				return problem(403, "PROJECT_ACCESS_REVOKED", "This invitation was used and your project membership is no longer active.")
			}
		}
	}
	return nil
}

func (s *Server) projectRoutes() {
	s.gitRoutes()
	s.workspaceRoutes()
	s.route("GET /api/v1/projects", "admin", false, s.listProjects)
	s.route("POST /api/v1/projects", "admin", true, s.createProject)
	s.route("GET /api/v1/projects/{id}", "admin", false, s.getProject)
	s.route("PATCH /api/v1/projects/{id}", "admin", true, s.patchProject)
	s.route("POST /api/v1/projects/{id}/locations", "admin", true, s.addLocation)
	s.route("POST /api/v1/projects/{id}/locations/{locationId}/remove", "admin", true, s.removeLocation)
	s.route("POST /api/v1/projects/{id}/invitations", "admin", true, s.issueInvitation)
	s.route("POST /api/v1/projects/{id}/invitations/{invitationId}/revoke", "admin", true, s.revokeInvitation)
	s.route("PATCH /api/v1/projects/{id}/members/{userId}", "admin", true, s.patchMember)
	s.route("POST /api/v1/projects/{id}/bound-devices", "admin", true, s.bindProjectDevice)
	s.route("POST /api/v1/projects/{id}/bound-devices/{deviceId}/remove", "admin", true, s.removeProjectDevice)
	s.route("POST /api/v1/projects/{id}/members/{userId}/remove", "admin", true, s.removeMember)
	s.route("POST /api/v1/invitations/accept", "admin", true, s.acceptInvitation)
}
func (s *Server) projectFor(st *state, p *projectRecord, userID string) Project {
	result := p.Project
	result.MyRole = projectRole(st, userID, p.Project.ID)
	if id := result.SuperAgentSessionID; id != "" {
		record := st.Sessions[id]
		if record == nil {
			result.SuperAgentSessionID = ""
		} else if record.Session.OwnerID != userID {
			if share, _, _ := s.selectProjectShare(st, userID, record.Session, nil); share == nil {
				result.SuperAgentSessionID = ""
			}
		}
	}
	result.AccountPoolIDs = nil
	if result.MyRole != "" {
		result.AccountPoolIDs = map[string]string{}
		for vendor, id := range p.Project.AccountPoolIDs {
			result.AccountPoolIDs[vendor] = id
		}
	}
	if len(p.Project.GitCredentialIDs) > 0 {
		result.GitCredentialIDs = make(map[string]string, len(p.Project.GitCredentialIDs))
		for host, id := range p.Project.GitCredentialIDs {
			result.GitCredentialIDs[host] = id
		}
	} else {
		result.GitCredentialIDs = nil
	}
	return result
}
func (s *Server) listProjects(st *state, r *http.Request, _ []byte) (int, any, error) {
	items := []Project{}
	for _, id := range sortedKeys(st.Projects) {
		if projectRole(st, actor(r).UserID, id) != "" {
			items = append(items, s.projectFor(st, st.Projects[id], actor(r).UserID))
		}
	}
	return 200, map[string]any{"projects": items}, nil
}
func (s *Server) createProject(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct {
		DefaultAutoApprove bool              `json:"defaultAutoApprove,omitempty"`
		DefaultWorktree    bool              `json:"defaultWorktree,omitempty"`
		MemoryLibraryIDs   []string          `json:"memoryLibraryIds,omitempty"`
		GitPushPolicy      string            `json:"gitPushPolicy,omitempty"`
		GitCredentialID    string            `json:"gitCredentialId,omitempty"`
		GitCredentialIDs   map[string]string `json:"gitCredentialIds,omitempty"`
		Name               string            `json:"name"`
		Description        string            `json:"description,omitempty"`
		RepoManifest       *RepoManifest     `json:"repoManifest,omitempty"`
		InitialLocations   []locationInput   `json:"initialLocations,omitempty"`
	}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	if !label(strings.TrimSpace(input.Name), 128) {
		return 0, nil, invalid("Enter a project name of at most 128 characters.")
	}
	if !bounded(input.Description, 4096) || len(input.InitialLocations) > 256 {
		return 0, nil, invalid("Invalid description or too many initial locations.")
	}
	if err := validateRepoManifest(input.RepoManifest); err != nil {
		return 0, nil, err
	}
	if err := s.validateGitCredential(actor(r).UserID, input.GitCredentialID); err != nil {
		return 0, nil, err
	}
	gitCredentialIDs, err := s.validateGitCredentialMap(actor(r).UserID, input.GitCredentialIDs)
	if err != nil {
		return 0, nil, err
	}
	libraryIDs, err := s.validateProjectMemoryLibraries(actor(r).UserID, input.MemoryLibraryIDs, nil)
	if err != nil {
		return 0, nil, err
	}
	if len(st.Projects) >= 10000 {
		return 0, nil, errStateLimit
	}
	id, err := newID("project_")
	if err != nil {
		return 0, nil, err
	}
	now := s.now().UTC()
	p := &projectRecord{Project: Project{ID: id, Name: strings.TrimSpace(input.Name), OwnerID: actor(r).UserID, CreatedAt: now, UpdatedAt: now}, Members: map[string]membership{actor(r).UserID: {Role: "owner", JoinedAt: now}}}
	p.Project.Description, p.Project.RepoManifest = input.Description, input.RepoManifest
	p.Project.DefaultAutoApprove = input.DefaultAutoApprove
	p.Project.DefaultWorktree = input.DefaultWorktree
	if !validGitPushPolicy(input.GitPushPolicy) {
		return 0, nil, invalid("Invalid gitPushPolicy.")
	}
	p.Project.GitPushPolicy = input.GitPushPolicy
	p.Project.GitCredentialID = input.GitCredentialID
	p.Project.GitCredentialIDs = gitCredentialIDs
	p.Project.MemoryLibraryIDs = libraryIDs
	st.Projects[id] = p
	for _, input := range input.InitialLocations {
		input = managedLocationInput(st, id, input)
		if err := validateLocation(st, actor(r).UserID, input); err != nil {
			return 0, nil, err
		}
		if _, err := s.insertLocation(st, id, input); err != nil {
			return 0, nil, err
		}
	}
	if len(input.InitialLocations) > 0 {
		p.Project.DefaultMachineID = input.InitialLocations[0].MachineID
	}
	return 201, s.projectFor(st, p, actor(r).UserID), nil
}
func (s *Server) getProject(st *state, r *http.Request, _ []byte) (int, any, error) {
	p := st.Projects[r.PathValue("id")]
	if p == nil {
		return 0, nil, missing()
	}
	members := []any{}
	locations := []ProjectLocation{}
	invitations := []invitationView{}
	for _, id := range sortedKeys(p.Members) {
		u := st.Users[id]
		if u != nil {
			m := p.Members[id]
			members = append(members, map[string]any{"user": u.User, "role": m.Role, "joinedAt": m.JoinedAt})
		}
	}
	for _, id := range sortedKeys(st.Locations) {
		if st.Locations[id].ProjectID == p.Project.ID {
			locations = append(locations, locationView(st, *st.Locations[id]))
		}
	}
	if manageable(projectRole(st, actor(r).UserID, p.Project.ID)) {
		for _, id := range sortedKeys(st.Invitations) {
			inv := st.Invitations[id]
			if inv.Invitation.ProjectID != p.Project.ID {
				continue
			}
			view := invitationView{Invitation: inv.Invitation}
			if len(inv.TokenCipher) > 0 && inv.Invitation.active(s.now()) {
				token, err := s.store.unseal(inv.TokenCipher)
				if err != nil {
					return 0, nil, err
				}
				view.InviteToken = string(token)
			}
			invitations = append(invitations, view)
		}
	}
	return 200, ProjectDetail{Project: s.projectFor(st, p, actor(r).UserID), Members: members, Locations: locations, Invitations: invitations, BoundDevices: s.projectDeviceViews(st, p), MemoryLibraries: s.projectMemoryLibraries(st, p.Project, actor(r).UserID)}, nil
}
func (s *Server) addLocation(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input locationInput
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	input = managedLocationInput(st, r.PathValue("id"), input)
	if err := validateLocation(st, actor(r).UserID, input); err != nil {
		return 0, nil, err
	}
	loc, err := s.insertLocation(st, r.PathValue("id"), input)
	if err != nil {
		return 0, nil, err
	}
	return 201, locationView(st, *loc), nil
}

func (s *Server) removeLocation(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct{}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	loc := st.Locations[r.PathValue("locationId")]
	if loc == nil {
		return 0, nil, missing()
	}
	for _, session := range st.Sessions {
		if session.Session.ProjectID == loc.ProjectID && session.Session.MachineID == loc.MachineID && !terminal(session.Session.Status) {
			scope := st.Machines[loc.MachineID].Machine
			scope.Roots = []string{loc.Cwd}
			if pathAllowed(session.Session.Cwd, scope) {
				return 0, nil, conflict("Close active sessions using this environment before removing it.")
			}
		}
	}
	delete(st.Locations, loc.ID)
	return 200, map[string]bool{"ok": true}, nil
}
func (s *Server) issueInvitation(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct {
		Role             string `json:"role"`
		Email            string `json:"email,omitempty"`
		ExpiresInSeconds int    `json:"expiresInSeconds,omitempty"`
		Permanent        bool   `json:"permanent,omitempty"`
		MaxUses          int    `json:"maxUses,omitempty"`
		UnlimitedUses    bool   `json:"unlimitedUses,omitempty"`
	}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	if !collaboratorRole(input.Role) {
		return 0, nil, invalid("Invitation role must be viewer, editor or admin.")
	}
	if input.Email != "" {
		email, err := normalizedEmail(input.Email)
		if err != nil {
			return 0, nil, err
		}
		input.Email = email
	}
	now := s.now().UTC()
	expires, err := shareExpiry(now, input.Permanent, input.ExpiresInSeconds)
	if err != nil {
		return 0, nil, err
	}
	if input.UnlimitedUses {
		input.MaxUses = 0
	} else if input.MaxUses == 0 {
		input.MaxUses = 1
	} else if input.MaxUses < 1 || input.MaxUses > 100000 {
		return 0, nil, invalid("maxUses must be between 1 and 100000.")
	}
	if len(st.Invitations) >= 10000 {
		return 0, nil, errStateLimit
	}
	id, err := newID("invitation_")
	if err != nil {
		return 0, nil, err
	}
	token, err := newID("invite_")
	if err != nil {
		return 0, nil, err
	}
	cipher, err := s.store.seal([]byte(token))
	if err != nil {
		return 0, nil, err
	}
	inv := Invitation{ID: id, ProjectID: r.PathValue("id"), Role: input.Role, Email: input.Email, CreatedAt: now, ExpiresAt: expires, Permanent: input.Permanent, MaxUses: input.MaxUses, UnlimitedUses: input.UnlimitedUses}
	st.Invitations[id] = &invitationRecord{Invitation: inv, TokenHash: digest([]byte(token)), TokenCipher: cipher}
	return 201, map[string]any{"invitation": inv, "inviteToken": token}, nil
}
func (i Invitation) valid(now time.Time) bool {
	return i.RevokedAt == nil && (i.Permanent || i.ExpiresAt != nil && !i.ExpiresAt.IsZero() && now.Before(*i.ExpiresAt))
}

func (i Invitation) hasUses() bool {
	return i.UnlimitedUses || i.UsedCount < max(1, i.MaxUses)
}

func (i Invitation) active(now time.Time) bool {
	return i.valid(now) && i.hasUses()
}

func invalidInvitation() error {
	return problem(400, "INVITATION_INVALID", "This invitation is invalid, expired, revoked or already used.")
}

func (i *Invitation) use(now time.Time) {
	i.UsedCount++
	if !i.UnlimitedUses && i.UsedCount >= max(1, i.MaxUses) {
		i.UsedAt = &now
	}
}

func (s *Server) invitationByToken(st *state, token string) (*invitationRecord, error) {
	inv, err := s.findInvitation(st, token)
	if err != nil {
		return nil, err
	}
	if !inv.Invitation.hasUses() {
		return nil, invalidInvitation()
	}
	return inv, nil
}

func (s *Server) findInvitation(st *state, token string) (*invitationRecord, error) {
	if len(token) > 256 || len(token) < 32 {
		return nil, invalidInvitation()
	}
	hash := digest([]byte(token))
	for _, inv := range st.Invitations {
		if subtle.ConstantTimeCompare([]byte(inv.TokenHash), []byte(hash)) == 1 {
			if !inv.Invitation.valid(s.now()) || st.Projects[inv.Invitation.ProjectID] == nil {
				break
			}
			return inv, nil
		}
	}
	return nil, invalidInvitation()
}
func (s *Server) revokeInvitation(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct{}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	inv := st.Invitations[r.PathValue("invitationId")]
	if inv == nil || inv.Invitation.ProjectID != r.PathValue("id") {
		return 0, nil, missing()
	}
	now := s.now().UTC()
	inv.Invitation.RevokedAt = &now
	return 200, map[string]bool{"ok": true}, nil
}
func (s *Server) acceptInvitation(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct {
		InviteToken string `json:"inviteToken"`
	}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	inv, err := s.findInvitation(st, input.InviteToken)
	if err != nil {
		return 0, nil, err
	}
	user := st.Users[actor(r).UserID]
	if user == nil {
		return 0, nil, problem(403, "ACCOUNT_REQUIRED", "Create or sign in to an account before joining a project.")
	}
	if inv.Invitation.Email != "" && inv.Invitation.Email != user.User.Email {
		return 0, nil, problem(403, "INVITATION_EMAIL", "This invitation is restricted to a different local email address.")
	}
	p := st.Projects[inv.Invitation.ProjectID]
	member, exists := p.Members[user.User.ID]
	if exists && roleRank(member.Role) >= roleRank(inv.Invitation.Role) {
		return 200, map[string]any{"project": s.projectFor(st, p, user.User.ID)}, nil
	}
	if !inv.Invitation.hasUses() {
		return 0, nil, invalidInvitation()
	}
	now := s.now().UTC()
	if !exists {
		member.JoinedAt = now
	}
	member.Role = inv.Invitation.Role
	p.Members[user.User.ID] = member
	p.Project.UpdatedAt = now
	inv.Invitation.use(now)
	return 200, map[string]any{"project": s.projectFor(st, p, user.User.ID)}, nil
}
func (s *Server) patchMember(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct {
		Role string `json:"role"`
	}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	if !collaboratorRole(input.Role) {
		return 0, nil, invalid("Member role must be viewer, editor or admin.")
	}
	p := st.Projects[r.PathValue("id")]
	id := r.PathValue("userId")
	if id == p.Project.OwnerID {
		return 0, nil, conflict("The project owner's role cannot change.")
	}
	member, exists := p.Members[id]
	if !exists {
		return 0, nil, missing()
	}
	member.Role = input.Role
	p.Members[id] = member
	p.Project.UpdatedAt = s.now().UTC()
	return 200, map[string]bool{"ok": true}, nil
}

func (s *Server) removeMember(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct{}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	p := st.Projects[r.PathValue("id")]
	id := r.PathValue("userId")
	if id == p.Project.OwnerID {
		return 0, nil, conflict("The project owner cannot be removed.")
	}
	if _, exists := p.Members[id]; !exists {
		return 0, nil, missing()
	}
	machines := map[string]bool{}
	locations := map[string]bool{}
	for locationID, loc := range st.Locations {
		if loc.ProjectID == p.Project.ID && st.Machines[loc.MachineID].Machine.OwnerID == id {
			machines[loc.MachineID] = true
			locations[locationID] = true
			delete(st.Locations, locationID)
		}
	}
	stopping := map[string]*sessionRecord{}
	for sessionID, record := range st.Sessions {
		if record.Session.ProjectID == p.Project.ID && !terminal(record.Session.Status) &&
			(machines[record.Session.MachineID] || record.Session.OwnerID == id) {
			stopping[sessionID] = record
		}
	}
	stoppingIDs := sortedKeys(stopping)
	for _, sessionID := range stoppingIDs {
		if err := s.cancelSessionPoolSwitch(st, stopping[sessionID]); err != nil {
			return 0, nil, err
		}
	}
	closing := map[string]bool{}
	for _, c := range st.Commands {
		if c.Result != nil || c.Retired {
			continue
		}
		if newLoc, _ := c.Command.Payload["locationId"].(string); c.Command.Type == "repo_sync" && locations[newLoc] {
			c.Retired = true
		}
		if stopping[c.Command.SessionID] != nil {
			if c.Command.Type == "close" {
				closing[c.Command.SessionID] = true
			} else {
				c.Retired = true
			}
		}
	}
	for _, sessionID := range stoppingIDs {
		record := stopping[sessionID]
		reason := "The session owner left the project; execution was stopped."
		if machines[record.Session.MachineID] {
			reason = "The machine owner left the project; execution was stopped."
		}
		if err := s.stopUnboundSession(st, record, closing[sessionID], reason); err != nil {
			return 0, nil, err
		}
	}
	removedDevices := s.removeMemberDevices(p, id)
	if len(removedDevices) != 0 {
		if err := s.denyUnboundDevicePermissions(st, p.Project.ID, removedDevices); err != nil {
			return 0, nil, err
		}
	}
	if m := st.Machines[p.Project.DefaultMachineID]; m != nil && m.Machine.OwnerID == id {
		p.Project.DefaultMachineID = ""
	}
	delete(p.Members, id)
	p.Project.UpdatedAt = s.now().UTC()
	return 200, map[string]bool{"ok": true}, nil
}

func (s *Server) stopUnboundSession(st *state, record *sessionRecord, hadClose bool, reason string) error {
	m := st.Machines[executionMachineID(record)]
	if !hadClose && !record.Hibernated && !record.WaitingClusterWorker && m != nil && !m.Machine.Revoked && m.Machine.InstanceID == record.InstanceID {
		if _, err := s.queue(st, record, "close", map[string]any{}); err != nil {
			return err
		}
	}
	record.Session.Status = "interrupted"
	s.appendSessionCancellation(record)
	if err := s.denyDevicePermissions(st, record); err != nil {
		return err
	}
	record.WaitingClusterWorker = false
	record.PendingClusterMessage = nil
	record.RuntimeTokenHash = ""
	record.PendingPermissions = map[string][]string{}
	record.TempDeviceGrants = nil
	record.Session.Error = reason
	record.Session.UpdatedAt = s.now().UTC()
	return s.systemEvent(record, "status", record.Session.Error, map[string]any{"status": "interrupted"})
}
