package agentplatform

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"
	"unicode"
)

const (
	runtimeGitProxyPrefix = "/api/v1/runtime/git-proxy/"
	nodeGitProxyPrefix    = "/api/v1/node/git-proxy/"
	scriptGitProxyPrefix  = "/api/v1/runtime/script-git-proxy/"
	gitUploadPack         = "git-upload-pack"
	gitReceivePack        = "git-receive-pack"
)

type gitProxyTarget struct {
	host, repo, service string
	discovery           bool
}

func parseGitProxyTarget(r *http.Request) (gitProxyTarget, error) {
	var target gitProxyTarget
	host, rest, ok := strings.Cut(r.PathValue("remote"), "/")
	if !ok {
		return target, missing()
	}
	host, err := normalizeGitCredentialHost(host)
	if err != nil {
		return target, err
	}
	target.host = host
	switch {
	case r.Method == http.MethodGet && strings.HasSuffix(rest, "/info/refs"):
		target.repo, target.discovery = strings.TrimSuffix(rest, "/info/refs"), true
		// Smart HTTP discovery accepts exactly one service argument.
		target.service, ok = strings.CutPrefix(r.URL.RawQuery, "service=")
		if !ok {
			return target, missing()
		}
	case r.Method == http.MethodPost:
		idx := strings.LastIndexByte(rest, '/')
		if idx < 0 {
			return target, missing()
		}
		target.repo, target.service = rest[:idx], rest[idx+1:]
		if r.URL.RawQuery != "" || r.URL.ForceQuery {
			if target.service == gitReceivePack {
				return target, gitPushDenied()
			}
			return target, missing()
		}
		contentType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if contentType != "application/x-"+target.service+"-request" {
			return target, problem(415, "GIT_CONTENT_TYPE", "Expected a Git Smart HTTP request.")
		}
	default:
		return target, missing()
	}
	if !validGitProxyRepo(target.repo) || (target.service != gitUploadPack && target.service != gitReceivePack) {
		return target, missing()
	}
	return target, nil
}

func validGitProxyRepo(repo string) bool {
	return repo != "" && len(repo) <= 2048 && repo == path.Clean(repo) && !strings.HasPrefix(repo, "/") && repo != "." &&
		!slices.Contains(strings.Split(repo, "/"), "..") && !strings.ContainsAny(repo, "\\%?#;") && !strings.ContainsFunc(repo, unicode.IsControl)
}

func gitProxyRemote(raw string) (host, repo string, ok bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", "", false
	}
	host, err = normalizeGitCredentialHost(u.Host)
	repo = strings.TrimPrefix(strings.TrimSuffix(u.Path, "/"), "/")
	return host, repo, err == nil && validGitProxyRepo(repo)
}

func gitManifestRemotes(m *RepoManifest) []string {
	if m == nil {
		return nil
	}
	remotes := []string{m.PrimaryRemoteURL}
	for _, repo := range m.Subrepos {
		remotes = append(remotes, repo.RemoteURL)
	}
	return remotes
}

func sessionGitRemotes(st *state, project Project, workspace *workspaceRecord) []string {
	remotes := gitManifestRemotes(project.RepoManifest)
	// Branch workspaces use the source repository remote. Only follow lineage
	// inside the same project and machine.
	for depth := 0; workspace != nil && depth < 128; depth++ {
		if workspace.Workspace.Kind == "main" {
			for _, repo := range workspace.Workspace.Repos {
				remotes = append(remotes, repo.RemoteURL)
			}
		}
		parent := workspaceByID(st, workspace.Workspace.ParentWorkspaceID)
		if parent == nil || parent.Workspace.MachineID != workspace.Workspace.MachineID || parent.Workspace.ProjectID != workspace.Workspace.ProjectID {
			break
		}
		workspace = parent
	}
	return remotes
}

func gitProxyMatches(target gitProxyTarget, remotes []string) bool {
	for _, remote := range remotes {
		host, repo, ok := gitProxyRemote(remote)
		if ok && host == target.host && repo == target.repo {
			return true
		}
	}
	return false
}

func gitProxyHosts(remotes []string) []string {
	hosts := map[string]bool{}
	for _, remote := range remotes {
		if host, _, ok := gitProxyRemote(remote); ok {
			hosts[host] = true
			u, _ := url.Parse(remote)
			hosts[u.Host] = true
		}
	}
	return sortedKeys(hosts)
}

type gitProxyAccess struct {
	project     Project
	machine     Machine
	sessionID   string
	ownerID     string
	workspaceID string
	policy      string
	branch      string
	bases       []string
}

func (s *Server) sessionGitProxyAccess(st *state, r *http.Request, target gitProxyTarget) (gitProxyAccess, error) {
	source := runtimeSource(st, r)
	if source == nil || terminal(source.Session.Status) || source.Hibernated || source.WaitingClusterWorker {
		return gitProxyAccess{}, memoryUnauthorized()
	}
	if source.AutomationScopes != nil && !allowsModule(*source.AutomationScopes, "sessions") {
		return gitProxyAccess{}, runtimeModuleDenied()
	}
	session := source.Session
	if err := s.sessionExecutionScope(st, session); err != nil {
		return gitProxyAccess{}, err
	}
	m := st.Machines[executionMachineID(source)]
	if m == nil || m.Machine.Revoked {
		return gitProxyAccess{}, memoryUnauthorized()
	}
	a := gitProxyAccess{machine: m.Machine, sessionID: session.ID, ownerID: session.OwnerID, policy: workspaceGitPushPolicy(st, session.ProjectID)}
	if p := st.Projects[session.ProjectID]; p != nil {
		a.project = p.Project
		a.bases = gitManifestProtectedBranches(p.Project.RepoManifest, target)
	}
	w := workspaceByID(st, sessionWorkspaceView(st, session).WorkspaceID)
	if w != nil {
		if w.Workspace.Status != "ready" {
			return a, workspaceBusy()
		}
		a.workspaceID = w.Workspace.ID
		if w.Workspace.Kind == "branch" && w.Workspace.HasGit {
			a.branch = w.Workspace.BranchName
		}
		for _, repo := range w.Workspace.Repos {
			a.bases = append(a.bases, repo.BaseBranch)
		}
	}
	if !gitProxyMatches(target, sessionGitRemotes(st, a.project, w)) {
		return a, problem(403, "GIT_REMOTE_DENIED", "This HTTPS Git repository is outside the session workspace and project manifest.")
	}
	return a, nil
}

func (s *Server) nodeGitProxyAccess(st *state, r *http.Request, target gitProxyTarget) (gitProxyAccess, error) {
	if err := s.authorize(st, r, "node"); err != nil {
		return gitProxyAccess{}, err
	}
	m := st.Machines[r.PathValue("id")]
	if target.service != gitUploadPack {
		return gitProxyAccess{}, gitPushDenied()
	}
	for _, c := range st.Commands {
		if c.Command.ID != r.PathValue("commandId") || c.Command.MachineID != m.Machine.ID || c.InstanceID != m.Machine.InstanceID || c.Retired || c.Result != nil {
			continue
		}
		var projectID string
		switch c.Command.Type {
		case "workspace_prepare", "workspace_derive":
			if w := workspaceByID(st, c.WorkspaceID); w != nil {
				projectID = w.Workspace.ProjectID
			}
		case "open":
			if session := st.Sessions[c.Command.SessionID]; session != nil && !terminal(session.Session.Status) && session.Session.ArchivedAt == nil && s.sessionExecutionScope(st, session.Session) == nil {
				projectID = session.Session.ProjectID
			}
		case "repo_sync":
			locationID, _ := c.Command.Payload["locationId"].(string)
			if loc := st.Locations[locationID]; loc != nil {
				projectID = loc.ProjectID
			}
		}
		record := st.Projects[projectID]
		var manifest RepoManifest
		raw, err := json.Marshal(c.Command.Payload["repoManifest"])
		if err == nil && json.Unmarshal(raw, &manifest) == nil && gitProxyMatches(target, gitManifestRemotes(&manifest)) {
			// Personal rebuilds may use an anonymous remote. No credential
			// binding can be resolved when there is no project.
			if record != nil {
				return gitProxyAccess{project: record.Project, machine: m.Machine, policy: "deny"}, nil
			}
			if projectID == "" && workspaceByID(st, c.WorkspaceID) != nil {
				return gitProxyAccess{machine: m.Machine, policy: "deny"}, nil
			}
		}
		break
	}
	return gitProxyAccess{}, problem(403, "GIT_REMOTE_DENIED", "This repository is outside an active Git bootstrap command on this Node.")
}

func (s *Server) scriptGitProxyAccess(st *state, r *http.Request, target gitProxyTarget) (gitProxyAccess, error) {
	if target.service != gitUploadPack {
		return gitProxyAccess{}, gitPushDenied()
	}
	secret, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || !strings.HasPrefix(secret, scriptTokenPrefix) {
		return gitProxyAccess{}, memoryUnauthorized()
	}
	run, err := s.activeScriptIdentity(r.Context(), st, secret, "")
	if err != nil {
		return gitProxyAccess{}, err
	}
	if run.Status != "starting" || !run.payloadSent {
		return gitProxyAccess{}, missing()
	}
	launch, err := loadScriptRun(r.Context(), s.scripts.pg, run.ID, false)
	if err != nil {
		return gitProxyAccess{}, scriptDBError(err)
	}
	p, worker, logical := st.Projects[run.ProjectID], st.Machines[run.WorkerMachineID], st.Machines[run.MachineID]
	var definition ScriptDetail
	if p == nil || worker == nil || logical == nil || launch.Status != "starting" ||
		launch.instance != run.instance || json.Unmarshal(launch.definition, &definition) != nil || definition.ExecMode != "repo" ||
		!scriptMachineAllowed(st, definition, run.authorizedBy, run.MachineID) {
		return gitProxyAccess{}, missing()
	}
	workspace, ok := scriptMachineWorkspace(st, definition, logical, worker)
	if !ok || workspace.LocationMode != "managed" || !gitProxyMatches(target, gitManifestRemotes(workspace.RepoManifest)) {
		return gitProxyAccess{}, missing()
	}
	return gitProxyAccess{project: p.Project, machine: worker.Machine, policy: "deny"}, nil
}

func (s *Server) gitProxyAuthorization(st *state, a gitProxyAccess, target gitProxyTarget) (username, password string, err error) {
	id := a.project.GitCredentialIDs[target.host]
	// A discovered remote is writable by a local process. Only a manager's
	// manifest or explicit host binding can authorize sending a secret.
	if id == "" && gitProxyMatches(target, gitManifestRemotes(a.project.RepoManifest)) {
		id = a.project.GitCredentialID
	}
	s.resources.mu.Lock()
	defer s.resources.mu.Unlock()
	if id == "" && a.project.ID == "" && a.ownerID != "" && a.ownerID == a.machine.OwnerID {
		for _, candidate := range s.resources.state.Records {
			if candidate.OwnerID == a.ownerID && candidate.ProjectID == "" && strings.EqualFold(candidate.Name, target.host) &&
				validateGitCredentialResource(candidate) == nil && candidate.CredentialType != "ssh_key" {
				if id != "" {
					return "", "", problem(409, "GIT_CREDENTIAL_AMBIGUOUS", "Keep one personal HTTPS Git credential for this host.")
				}
				id = candidate.ID
			}
		}
	}
	if id == "" {
		return "", "", nil
	}
	credential := s.resources.state.Records[id]
	// A project-wide SSH key may coexist with anonymous HTTPS repositories.
	if credential.CredentialType == "ssh_key" && a.project.GitCredentialIDs[target.host] == "" {
		return "", "", nil
	}
	if validateGitCredentialResource(credential) != nil || credential.CredentialType == "ssh_key" || credential.OwnerID != a.machine.OwnerID ||
		a.project.ID != "" && !manageable(projectRole(st, credential.OwnerID, a.project.ID)) {
		return "", "", problem(403, "GIT_CREDENTIAL_UNAVAILABLE", "Configure an HTTPS Git credential owned by the execution machine's owner and current project manager.")
	}
	content, err := s.readInventoryContent(credential)
	if err != nil {
		return "", "", err
	}
	username = credential.Username
	if username == "" {
		username = "oauth2"
	}
	if content.Secret == "" || strings.ContainsAny(username, ":") || strings.ContainsAny(username+content.Secret, "\x00\r\n") {
		return "", "", problem(403, "GIT_CREDENTIAL_UNAVAILABLE", "Configure a valid HTTPS Git credential for this repository.")
	}
	return username, content.Secret, nil
}

func (s *Server) gitProxyHTTP(w http.ResponseWriter, r *http.Request) {
	target, err := parseGitProxyTarget(r)
	if err != nil {
		writeError(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Minute)
	defer cancel()
	push := target.service == gitReceivePack
	node := strings.HasPrefix(r.URL.Path, nodeGitProxyPrefix)

	checkAccess := func() (gitProxyAccess, error) {
		if node {
			return s.nodeGitProxyAccess(&s.store.state, r, target)
		}
		if strings.HasPrefix(r.URL.Path, scriptGitProxyPrefix) {
			return s.scriptGitProxyAccess(&s.store.state, r, target)
		}
		return s.sessionGitProxyAccess(&s.store.state, r, target)
	}
	s.store.mu.Lock()
	a, err := checkAccess()
	if err == nil && push {
		switch a.policy {
		case "allow":
		case "branch_only", "approve":
			if !a.allowedWorkspaceRef("refs/heads/" + a.branch) {
				err = gitPushDenied()
			} else if a.policy == "approve" && s.matchingGitApproval(&s.store.state, a, target, nil) == "" {
				err = gitApprovalRequired()
			}
		default:
			err = gitPushDenied()
		}
	}
	var username, password string
	if err == nil {
		username, password, err = s.gitProxyAuthorization(&s.store.state, a, target)
	}
	s.store.mu.Unlock()
	if push {
		// Record the ultimate outcome below, including preflight rejections.
		defer func() {
			slog.Info("Git push proxy", "sessionId", a.sessionID, "host", target.host, "repository", target.repo,
				"policy", a.policy, "discovery", target.discovery, "proxied", err == nil)
		}()
	}
	if err != nil {
		writeError(w, err)
		return
	}

	var body io.Reader
	var updates []gitRefUpdate
	encoding := r.Header.Get("Content-Encoding")
	size := r.ContentLength
	if !target.discovery {
		if size > 1<<30 {
			err = problem(413, "GIT_BODY_TOO_LARGE", "The Git request exceeds 1 GiB.")
			writeError(w, err)
			return
		}
		body = http.MaxBytesReader(w, r.Body, 1<<30)
		if encoding != "" && encoding != "gzip" && encoding != "identity" {
			err = problem(415, "GIT_CONTENT_ENCODING", "Git supports identity or gzip request bodies.")
			writeError(w, err)
			return
		}
	}
	if push && !target.discovery && a.policy != "allow" {
		var commandBody = body
		var compressedPrefix bytes.Buffer
		if encoding == "gzip" {
			// Git servers receive the original gzip stream and Content-Length.
			// Bound compressed read-ahead while looking for the command flush.
			var reader *gzip.Reader
			reader, err = gzip.NewReader(io.LimitReader(io.TeeReader(body, &compressedPrefix), 2<<20))
			if err != nil {
				writeError(w, invalid("Invalid gzip Git request."))
				return
			}
			defer reader.Close()
			commandBody = reader
		}
		var checked io.Reader
		checked, updates, err = checkedGitPush(commandBody, a)
		if err == nil {
			err = s.checkUpstreamDefault(ctx, target, a.branch, username, password)
		}
		if err != nil {
			writeError(w, err)
			return
		}
		if encoding == "gzip" {
			body = io.MultiReader(&compressedPrefix, body)
		} else {
			body = checked
		}
		// Recheck authorization after reading untrusted request bytes and doing
		// network preflight. Atomically consume any approval before forwarding.
		s.store.mu.Lock()
		current, checkErr := checkAccess()
		err = checkErr
		if err == nil && (current.workspaceID != a.workspaceID || current.branch != a.branch || current.policy != a.policy || !slices.Equal(current.bases, a.bases)) {
			err = gitPushDenied()
		}
		if err == nil {
			currentUser, currentPassword, credentialErr := s.gitProxyAuthorization(&s.store.state, current, target)
			err = credentialErr
			if err == nil && (currentUser != username || currentPassword != password) {
				err = problem(409, "GIT_CREDENTIAL_CHANGED", "Git credentials changed during push authorization. Retry the push.")
			}
		}
		if err == nil && a.policy == "approve" {
			err = gitApprovalRequired()
			if len(updates) == 1 {
				if id := s.matchingGitApproval(&s.store.state, current, target, &updates[0]); id != "" {
					var next state
					next, err = cloneState(s.store.state)
					if err == nil {
						delete(next.GitPushApprovals, id)
						err = s.saveRuntimeState(next)
					}
				}
			}
		}
		s.store.mu.Unlock()
		if err != nil {
			writeError(w, err)
			return
		}
	}
	response, err := s.gitRoundTrip(ctx, target, r.Method, r.Header.Get("Git-Protocol"), username, password, encoding, body, size)
	if err != nil {
		writeError(w, err)
		return
	}
	defer response.Body.Close()
	w.Header().Set("Content-Type", response.Header.Get("Content-Type"))
	w.WriteHeader(http.StatusOK)
	if _, err = io.Copy(w, response.Body); err != nil {
		// Do not turn a truncated binary stream into a successful Git response.
		panic(http.ErrAbortHandler)
	}
}
