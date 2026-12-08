package agentplatform

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

func machineJoin(m Machine, parts ...string) string {
	for i := range parts {
		parts[i] = strings.ReplaceAll(parts[i], "\\", "/")
	}
	p := path.Join(parts...)
	if len(parts) > 0 && strings.HasPrefix(parts[0], "//") {
		p = "/" + p
	}
	if m.OS == "windows" {
		return strings.ReplaceAll(p, "/", "\\")
	}
	return p
}

func defaultManagedRoot(m Machine, project string) string {
	if len(m.Roots) == 0 || project == "" {
		return ""
	}
	return machineJoin(m, m.Roots[0], ".aib-workspaces", "projects", project)
}

func defaultManagedPrimaryCwd(m Machine, managedRoot string) string {
	return machineJoin(m, managedRoot, "base")
}

func isDefaultManagedPath(m Machine, project, cwd string) bool {
	root := defaultManagedRoot(m, project)
	if root == "" || cwd == "" {
		return false
	}
	return sameDirectory(cwd, root, m) || sameDirectory(cwd, defaultManagedPrimaryCwd(m, root), m)
}

func managedLocationInput(st *state, project string, input locationInput) locationInput {
	if m := st.Machines[input.MachineID]; input.Mode == "managed" && input.Cwd == "" && m != nil && len(m.Machine.Roots) > 0 {
		input.Cwd = defaultManagedRoot(m.Machine, project)
	}
	return input
}

func matchedLocation(st *state, session Session) *ProjectLocation {
	m := st.Machines[session.MachineID]
	if m == nil {
		return nil
	}
	for _, id := range sortedKeys(st.Locations) {
		l := st.Locations[id]
		if l.ProjectID == session.ProjectID && l.MachineID == session.MachineID {
			if sameDirectory(l.Cwd, session.Cwd, m.Machine) || l.Mode == "managed" && sameDirectory(defaultManagedPrimaryCwd(m.Machine, l.Cwd), session.Cwd, m.Machine) {
				return l
			}
		}
	}
	return nil
}

// A child can inherit an existing worktree, while its project binding remains
// the original location. Follow only directories already reported by the Node.
func worktreeLocation(st *state, session Session) *ProjectLocation {
	m := st.Machines[session.MachineID]
	if m == nil {
		return nil
	}
	for i := 0; i <= len(st.Sessions); i++ {
		if loc := matchedLocation(st, session); loc != nil {
			return loc
		}
		source := ""
		for _, record := range st.Sessions {
			if record.Session.MachineID == session.MachineID && record.Session.ProjectID == session.ProjectID && (record.Session.WorktreeBranch != "" || record.WorktreeCleaned) && record.WorktreeSourceCwd != "" && sameDirectory(session.Cwd, record.Session.Cwd, m.Machine) {
				source = record.WorktreeSourceCwd
				break
			}
		}
		if source == "" {
			return nil
		}
		session.Cwd = source
	}
	return nil
}

func (p Project) hasGitCredentials() bool {
	return p.GitCredentialID != "" || len(p.GitCredentialIDs) > 0
}

func normalizeGitCredentialHost(raw string) (string, error) {
	host := strings.ToLower(strings.TrimSpace(raw))
	if host == "" || len(host) > 255 || strings.ContainsAny(host, " \t\r\n\x00/?#@\\") || strings.Contains(host, "://") {
		return "", invalid("gitCredentialIds keys must be valid host or host:port names.")
	}
	u, err := url.Parse("https://" + host)
	if err != nil || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", invalid("gitCredentialIds keys must be valid host or host:port names.")
	}
	name := u.Hostname()
	if name == "" {
		return "", invalid("gitCredentialIds keys must be valid host or host:port names.")
	}
	if net.ParseIP(name) == nil && !validDNSSubdomain(name) {
		return "", invalid("gitCredentialIds keys must be valid host or host:port names.")
	}
	if portStr := u.Port(); portStr != "" {
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return "", invalid("gitCredentialIds host port must be between 1 and 65535.")
		}
	}
	return strings.ToLower(u.Host), nil
}

// The public device credential is stored as kind "credential" by the inventory.
func (s *Server) validateGitCredential(owner, id string, otherOwners ...string) error {
	if id == "" {
		return nil
	}
	s.resources.mu.Lock()
	defer s.resources.mu.Unlock()
	r := s.resources.state.Records[id]
	if r.OwnerID != owner && !slices.Contains(otherOwners, r.OwnerID) {
		return invalid("gitCredentialId must reference a device credential owned by the caller or project owner.")
	}
	return validateGitCredentialResource(r)
}

func (s *Server) validateGitCredentialMap(owner string, ids map[string]string, otherOwners ...string) (map[string]string, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	if len(ids) > 32 {
		return nil, invalid("At most 32 host-scoped Git credentials are supported.")
	}
	normalized := make(map[string]string, len(ids))
	seen := make(map[string]bool, len(ids))
	for _, rawHost := range sortedKeys(ids) {
		credID := strings.TrimSpace(ids[rawHost])
		host, err := normalizeGitCredentialHost(rawHost)
		if err != nil {
			return nil, err
		}
		if seen[host] {
			return nil, invalid("Duplicate host key in gitCredentialIds: " + host)
		}
		seen[host] = true
		if credID == "" {
			continue
		}
		if err := s.validateGitCredential(owner, credID, otherOwners...); err != nil {
			return nil, err
		}
		normalized[host] = credID
	}
	if len(normalized) == 0 {
		return nil, nil
	}
	return normalized, nil
}

func validateGitCredentialResource(r personalResource) error {
	if r.Kind != "credential" && r.Kind != "device_credential" {
		return invalid("gitCredentialId must reference a device credential.")
	}
	if r.CredentialType != "ssh_key" && r.CredentialType != "password" && r.CredentialType != "api_key" {
		return invalid("Git requires an ssh_key, password or api_key credential.")
	}
	return nil
}

type gitBootstrapCredential struct {
	Type     string `json:"type"`
	Username string `json:"username,omitempty"`
	Secret   string `json:"secret"`
}

func (s *Server) resolveGitCredentialLocked(st *state, p Project, machineOwnerID, credID string) (map[string]any, error) {
	r := s.resources.state.Records[credID]
	if !manageable(projectRole(st, r.OwnerID, p.ID)) {
		return nil, invalid("The bound Git credential must belong to a current project manager.")
	}
	if err := validateGitCredentialResource(r); err != nil {
		return nil, err
	}
	if r.OwnerID != machineOwnerID {
		return nil, problem(403, "CREDENTIAL_MACHINE_MISMATCH", "项目仓库凭据归属于其他管理者，无法下发到当前机器。")
	}
	content, err := s.readInventoryContent(r)
	if err != nil {
		return nil, err
	}
	return map[string]any{"type": r.CredentialType, "username": r.Username, "secret": content.Secret}, nil
}

// Bootstrap may use a key in a short-lived Node SSH agent. HTTPS credentials
// are resolved and used exclusively by the Controller Git proxy.
func (s *Server) gitCredentialPayload(st *state, p Project, machineOwnerID string, payload map[string]any) error {
	manifest, _ := payload["repoManifest"].(*RepoManifest)
	s.resources.mu.Lock()
	defer s.resources.mu.Unlock()
	keys := map[string]any{}
	for _, remote := range gitManifestRemotes(manifest) {
		host, _, https := gitProxyRemote(remote)
		ssh := false
		if !https {
			host, ssh = bootstrapSSHHost(remote)
			if !ssh {
				continue
			}
		} else {
			payload["gitBootstrapProxy"] = true
		}
		id := p.GitCredentialIDs[host]
		if id == "" {
			id = p.GitCredentialID
		}
		if id == "" {
			continue
		}
		credential := s.resources.state.Records[id]
		if https && credential.CredentialType == "ssh_key" && p.GitCredentialIDs[host] == "" {
			continue
		}
		if !manageable(projectRole(st, credential.OwnerID, p.ID)) {
			return invalid("The bound Git credential must belong to a current project manager.")
		}
		if err := validateGitCredentialResource(credential); err != nil {
			return err
		}
		if credential.OwnerID != machineOwnerID {
			return problem(403, "CREDENTIAL_MACHINE_MISMATCH", "The execution machine and Git credential must have the same owner.")
		}
		if ssh {
			if credential.CredentialType != "ssh_key" {
				return invalid("SSH Git bootstrap requires an SSH key.")
			}
			key, err := s.resolveGitCredentialLocked(st, p, machineOwnerID, id)
			if err != nil {
				return err
			}
			keys[host] = key
		} else if credential.CredentialType == "ssh_key" {
			return invalid("HTTPS Git bootstrap requires an HTTPS credential.")
		}
	}
	if len(keys) > 0 {
		payload["gitCredentials"] = keys
	}
	return nil
}

func bootstrapSSHHost(remote string) (string, bool) {
	if u, err := url.Parse(remote); err == nil && u.Scheme == "ssh" && u.Host != "" {
		host, err := normalizeGitCredentialHost(u.Host)
		return host, err == nil
	}
	if addr, _, ok := strings.Cut(remote, ":"); ok && strings.HasPrefix(addr, "git@") {
		host, err := normalizeGitCredentialHost(strings.TrimPrefix(addr, "git@"))
		return host, err == nil
	}
	return "", false
}

func (s *Server) queueRepoSync(st *state, loc *ProjectLocation) (Command, error) {
	p := st.Projects[loc.ProjectID]
	m := st.Machines[loc.MachineID]
	if loc.Mode != "managed" || p == nil || p.Project.RepoManifest == nil {
		return Command{}, invalid("Repository sync requires a managed location and repoManifest.")
	}
	if !s.machineAvailable(st, m.Machine) || !m.Machine.AIBRuntime {
		return Command{}, conflict("Repository sync requires an online runtime Node.")
	}
	payload := map[string]any{"cwd": loc.Cwd, "locationId": loc.ID, "repoManifest": p.Project.RepoManifest}
	// queue also seals credential material; this synthetic record carries no session.
	record := &sessionRecord{Session: Session{MachineID: loc.MachineID}, InstanceID: m.Machine.InstanceID}
	if m.Machine.Kind == "kubernetes_cluster" {
		worker := s.clusterQueryWorker(st, m.Machine.ID, loc.Cwd)
		if worker == nil {
			return Command{}, conflict("No cluster Worker is online for repository synchronization.")
		}
		record.WorkerMachineID = worker.Machine.ID
		record.InstanceID = worker.Machine.InstanceID
	}
	if err := s.gitCredentialPayload(st, p.Project, st.Machines[executionMachineID(record)].Machine.OwnerID, payload); err != nil {
		return Command{}, err
	}
	c, err := s.queue(st, record, "repo_sync", payload)
	if err == nil {
		loc.SyncStatus, loc.SyncError = "syncing", ""
	}
	return c, err
}

func (s *Server) worktreeOpenPayload(st *state, record *sessionRecord, payload map[string]any) error {
	m := st.Machines[record.Session.MachineID]
	loc := worktreeLocation(st, record.Session)
	if !record.Session.Worktree {
		if loc == nil || loc.Mode != "managed" {
			return nil
		}
		if !m.Machine.AIBRuntime {
			return problem(422, "NODE_UPDATE_REQUIRED", "Update this Node before using managed project workspaces.")
		}
		payload["locationMode"] = "managed"
		if p := st.Projects[loc.ProjectID]; p != nil && p.Project.RepoManifest != nil {
			payload["repoManifest"] = p.Project.RepoManifest
			return s.gitCredentialPayload(st, p.Project, st.Machines[executionMachineID(record)].Machine.OwnerID, payload)
		}
		return nil
	}
	if !m.Machine.AIBRuntime {
		return problem(422, "NODE_UPDATE_REQUIRED", "Update this Node before creating worktrees.")
	}
	payload["worktree"], payload["locationMode"] = true, "attached"
	execution := st.Machines[executionMachineID(record)]
	if record.WorktreeIfGit && execution != nil && execution.Machine.WorktreeIfGit && (loc == nil || loc.Mode != "managed") {
		payload["worktreeIfGit"] = true
	}
	if loc != nil {
		payload["locationMode"] = loc.Mode
		if p := st.Projects[loc.ProjectID]; p != nil {
			if p.Project.RepoManifest != nil {
				payload["repoManifest"] = p.Project.RepoManifest
			}
			if loc.Mode == "managed" {
				return s.gitCredentialPayload(st, p.Project, st.Machines[executionMachineID(record)].Machine.OwnerID, payload)
			}
		}
	}
	return nil
}

func expectedWorktreeCwd(st *state, record *sessionRecord) string {
	m := st.Machines[record.Session.MachineID].Machine
	source := record.WorktreeSourceCwd
	if source == "" {
		return ""
	}
	session := record.Session
	session.Cwd = source
	if loc := matchedLocation(st, session); loc != nil && loc.Mode == "managed" {
		return machineJoin(m, source, "worktrees", session.ID)
	}
	for _, root := range m.Roots {
		if sameDirectory(root, source, m) {
			return machineJoin(m, source, ".aib-worktrees", session.ID)
		}
	}
	p := strings.ReplaceAll(source, "\\", "/")
	return machineJoin(m, path.Dir(p), ".aib-worktrees", path.Base(p)+"-"+session.ID)
}

func projectWorktree(st *state, machine Machine, projectID, cwd string, descendants bool) *sessionRecord {
	for _, record := range st.Sessions {
		session := record.Session
		if session.ProjectID != projectID || session.MachineID != machine.ID || session.WorktreeBranch == "" && !record.WorktreeCleaned {
			continue
		}
		if descendants {
			scope := machine
			scope.Roots = []string{session.Cwd}
			if pathAllowed(cwd, scope) {
				return record
			}
		} else if sameDirectory(cwd, session.Cwd, machine) {
			return record
		}
	}
	return nil
}

func validWorktreeCwd(st *state, record *sessionRecord, cwd string) bool {
	m := st.Machines[record.Session.MachineID].Machine
	expected := expectedWorktreeCwd(st, record)
	if expected == "" || !pathAllowed(cwd, m) || !sameDirectory(expected, cwd, m) {
		return false
	}
	if record.Session.ProjectID != "" {
		source := record.Session
		source.Cwd = record.WorktreeSourceCwd
		return worktreeLocation(st, source) != nil
	}
	return true
}

func (s *Server) gitRoutes() {
	s.route("POST /api/v1/projects/{id}/locations/{locationId}/sync", "admin", true, s.syncLocation)
	s.mux.HandleFunc("POST /api/v1/sessions/{id}/worktree/cleanup", s.cleanupWorktreeHTTP)
	s.mux.HandleFunc("POST /api/v1/sessions/{id}/diff", s.gitDiffHTTP)
	s.mux.HandleFunc("POST /api/v1/sessions/{id}/git-diff", s.gitDiffHTTP)
	s.mux.HandleFunc("POST /api/v1/projects/{id}/locations/{locationId}/diff", s.gitDiffHTTP)
}

func (s *Server) syncLocation(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct{}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	if !editable(projectRole(st, actor(r).UserID, r.PathValue("id"))) {
		return 0, nil, problem(403, "PROJECT_READ_ONLY", "This role cannot sync repositories.")
	}
	loc := st.Locations[r.PathValue("locationId")]
	if loc == nil || loc.ProjectID != r.PathValue("id") {
		return 0, nil, missing()
	}
	c, err := s.queueRepoSync(st, loc)
	return 202, map[string]any{"commandId": c.ID, "location": loc}, err
}

func (s *Server) cleanupWorktree(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct {
		Force bool `json:"force,omitempty"`
	}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	record := st.Sessions[r.PathValue("id")]
	if !record.Session.Worktree || record.Session.WorktreeBranch == "" {
		return 0, nil, conflict("This session has no ready worktree.")
	}
	if sessionBusy(record.Session.Status) {
		return 0, nil, conflict("Stop the current reply before cleaning up its worktree.")
	}
	m := st.Machines[executionMachineID(record)]
	if !machineOnline(m.Machine, s.now()) {
		return 0, nil, conflict("The machine is offline.")
	}
	if !terminal(record.Session.Status) && !record.Hibernated {
		command, err := s.queue(st, record, "reclaim", map[string]any{})
		if err != nil {
			return 0, nil, err
		}
		if m.HiddenClusterID != "" {
			record.ClusterReclaimCommandID = command.ID
		} else {
			record.Hibernated = true
		}
	}
	c, err := s.queueWorktreeCleanup(st, record, map[string]any{"cwd": record.Session.Cwd, "branch": record.Session.WorktreeBranch, "force": input.Force})
	return 202, map[string]any{"commandId": c.ID}, err
}

func (s *Server) cleanupWorktreeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		writeError(w, invalid("Unable to read cleanup request."))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	waiter := make(chan commandResult, 1)
	commandID := ""
	err = func() error {
		s.store.mu.Lock()
		defer s.store.mu.Unlock()
		if err := s.authorize(&s.store.state, r, "admin"); err != nil {
			return err
		}
		if err := s.authorizeUserRequest(&s.store.state, r, raw, "POST /api/v1/sessions/{id}/worktree/cleanup"); err != nil {
			return err
		}
		next, err := cloneState(s.store.state)
		if err != nil {
			return err
		}
		_, response, err := s.cleanupWorktree(&next, r, raw)
		if err != nil {
			return err
		}
		if err := s.saveRuntimeState(next); err != nil {
			return err
		}
		commandID = response.(map[string]any)["commandId"].(string)
		if s.cleanupWaiters == nil {
			s.cleanupWaiters = map[string]chan commandResult{}
		}
		s.cleanupWaiters[commandID] = waiter
		return nil
	}()
	if err != nil {
		writeError(w, err)
		return
	}
	defer func() {
		s.store.mu.Lock()
		delete(s.cleanupWaiters, commandID)
		s.store.mu.Unlock()
	}()
	select {
	case result := <-waiter:
		s.store.mu.Lock()
		err := s.authorize(&s.store.state, r, "admin")
		if err == nil {
			err = s.authorizeUserRequest(&s.store.state, r, raw, "POST /api/v1/sessions/{id}/worktree/cleanup")
		}
		s.store.mu.Unlock()
		if err != nil {
			writeError(w, err)
		} else if !result.OK {
			message := result.Error
			if message == "" {
				message = "Node rejected worktree cleanup."
			}
			writeError(w, problem(409, "WORKTREE_DIRTY", message))
		} else {
			writeJSON(w, 200, map[string]any{"ok": true, "commandId": commandID})
		}
	case <-ctx.Done():
		writeError(w, problem(504, "WORKTREE_CLEANUP_TIMEOUT", "Node did not confirm worktree cleanup within 10 seconds."))
	}
}

func (s *Server) notifyWorktreeCleanup(st *state, r *http.Request) {
	id := r.PathValue("commandId")
	if waiter := s.cleanupWaiters[id]; waiter != nil {
		for _, c := range st.Commands {
			if c.Command.ID == id && c.Command.Type == "worktree_cleanup" && c.Result != nil && !c.Retired && c.InstanceID == st.Machines[c.Command.MachineID].Machine.InstanceID {
				select {
				case waiter <- *c.Result:
				default:
				}
				return
			}
		}
	}
}

func (s *Server) queueWorktreeCleanup(st *state, record *sessionRecord, payload map[string]any) (Command, error) {
	target := *record
	target.InstanceID = st.Machines[executionMachineID(record)].Machine.InstanceID
	return s.queue(st, &target, "worktree_cleanup", payload)
}

func (s *Server) diffTarget(st *state, r *http.Request, user string) (string, string, error) {
	if location := r.PathValue("locationId"); location != "" {
		l := st.Locations[location]
		if l == nil || l.ProjectID != r.PathValue("id") || projectRole(st, user, l.ProjectID) == "" {
			return "", "", missing()
		}
		cwd := l.Cwd
		if l.Mode == "managed" {
			cwd = machineJoin(st.Machines[l.MachineID].Machine, cwd, "base")
		}
		return l.MachineID, cwd, nil
	}
	record := st.Sessions[r.PathValue("id")]
	if record == nil {
		return "", "", missing()
	}
	if record.Session.OwnerID != user {
		share, err := s.projectShareAccess(st, user, record.Session, r.Header.Get(shareViewHeader))
		if err != nil {
			return "", "", err
		}
		if share.Share.ContentMode != "live" {
			return "", "", missing()
		}
	}
	return record.Session.MachineID, record.Session.Cwd, nil
}

func (s *Server) gitDiffHTTP(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	waiter := make(chan probeOutcome, 1)
	var commandID, machine, cwd string
	err := func() error {
		s.store.mu.Lock()
		defer s.store.mu.Unlock()
		st := &s.store.state
		p, err := s.authenticate(st, r)
		if err != nil {
			return err
		}
		machine, cwd, err = s.diffTarget(st, r, p.UserID)
		if err != nil {
			return err
		}
		m := st.Machines[machine]
		if !s.machineAvailable(st, m.Machine) || !m.Machine.AIBRuntime {
			return conflict("Git diff requires an online runtime Node.")
		}
		if !pathAllowed(cwd, m.Machine) {
			return problem(403, "ROOT_DENIED", "Directory is outside machine roots.")
		}
		next, err := cloneState(*st)
		if err != nil {
			return err
		}
		record := &sessionRecord{Session: Session{MachineID: machine}, InstanceID: m.Machine.InstanceID}
		if m.Machine.Kind == "kubernetes_cluster" {
			worker := s.clusterQueryWorker(st, m.Machine.ID, cwd)
			if source := st.Sessions[r.PathValue("id")]; r.PathValue("locationId") == "" && source != nil && source.Session.MachineID == m.Machine.ID {
				if bound := st.Machines[source.WorkerMachineID]; bound != nil && !bound.Draining && machineOnline(bound.Machine, s.now()) {
					worker = bound
				}
			}
			if worker == nil {
				return conflict("No cluster Worker is online for Git diff.")
			}
			record.WorkerMachineID = worker.Machine.ID
			record.InstanceID = worker.Machine.InstanceID
		}
		command, err := s.queue(&next, record, "git_diff", map[string]any{"cwd": cwd})
		if err != nil {
			return err
		}
		raw, err := json.Marshal(next)
		if err != nil {
			return err
		}
		if len(raw) > 60<<20 {
			return errStateLimit
		}
		if err := s.store.save(next, raw); err != nil {
			return err
		}
		if s.diffWaiters == nil {
			s.diffWaiters = map[string]chan probeOutcome{}
		}
		commandID = command.ID
		s.diffWaiters[commandID] = waiter
		return nil
	}()
	if err != nil {
		writeError(w, err)
		return
	}
	defer func() {
		s.store.mu.Lock()
		defer s.store.mu.Unlock()
		delete(s.diffWaiters, commandID)
		for _, command := range s.store.state.Commands {
			if command.Command.ID != commandID || command.Result != nil || command.Retired {
				continue
			}
			next, err := cloneState(s.store.state)
			if err == nil {
				for _, c := range next.Commands {
					if c.Command.ID == commandID {
						c.Retired = true
						break
					}
				}
				var raw []byte
				raw, err = json.Marshal(next)
				if err == nil {
					err = s.store.save(next, raw)
				}
			}
			if err != nil {
				slog.Error("retire Git diff waiter", "error", err)
			}
			break
		}
	}()
	select {
	case result := <-waiter:
		err := func() error {
			s.store.mu.Lock()
			defer s.store.mu.Unlock()
			p, err := s.authenticate(&s.store.state, r)
			if err != nil {
				return err
			}
			m, c, err := s.diffTarget(&s.store.state, r, p.UserID)
			if err != nil {
				return err
			}
			if m != machine || c != cwd || s.store.state.Machines[m].Machine.Revoked {
				return missing()
			}
			return nil
		}()
		if err != nil {
			writeError(w, err)
			return
		}
		if result.Error != "" {
			writeError(w, problem(422, "GIT_DIFF_FAILED", result.Error))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		_, _ = w.Write(result.Data)
	case <-ctx.Done():
		writeError(w, problem(504, "GIT_DIFF_TIMEOUT", "Git diff did not complete within 10 seconds."))
	}
}

func (s *Server) notifyGitDiff(st *state, r *http.Request, raw []byte) {
	waiter := s.diffWaiters[r.PathValue("commandId")]
	if waiter == nil {
		return
	}
	var result struct {
		OK      bool            `json:"ok"`
		Error   string          `json:"error"`
		GitDiff json.RawMessage `json:"gitDiff"`
	}
	if json.Unmarshal(raw, &result) != nil {
		return
	}
	for _, c := range st.Commands {
		if c.Command.ID == r.PathValue("commandId") && c.Command.Type == "git_diff" && c.Result != nil && !c.Retired && c.InstanceID == st.Machines[c.Command.MachineID].Machine.InstanceID {
			out := probeOutcome{Data: result.GitDiff, Error: result.Error}
			if !result.OK && out.Error == "" {
				out.Error = "Node could not inspect Git changes."
			}
			select {
			case waiter <- out:
			default:
			}
			return
		}
	}
}
