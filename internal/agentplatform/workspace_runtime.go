package agentplatform

import (
	"io"
	"log/slog"
	"net/http"
	"strings"
)

func validGitPushPolicy(value string) bool {
	switch value {
	case "", "approve", "branch_only", "allow", "deny":
		return true
	}
	return false
}

func workspaceGitPushPolicy(st *state, projectID string) string {
	if p := st.Projects[projectID]; p != nil && p.Project.GitPushPolicy != "" {
		return p.Project.GitPushPolicy
	}
	return "approve"
}

func runtimeWorkspaceSource(st *state, r *http.Request, write bool) (*sessionRecord, *workspaceRecord, error) {
	source := runtimeSource(st, r)
	if source == nil || terminal(source.Session.Status) {
		return nil, nil, memoryUnauthorized()
	}
	w := workspaceByID(st, sessionWorkspaceView(st, source.Session).WorkspaceID)
	if err := workspaceAccess(st, w, source.Session.OwnerID, write); err != nil {
		return nil, nil, err
	}
	if w.Workspace.ProjectID != source.Session.ProjectID || w.Workspace.MachineID != source.Session.MachineID || w.Workspace.Status != "ready" {
		return nil, nil, workspaceBusy()
	}
	return source, w, nil
}

func (s *Server) runtimeWorkspace(st *state, r *http.Request, _ []byte) (int, any, error) {
	source, w, err := runtimeWorkspaceSource(st, r, false)
	if err != nil {
		return 0, nil, err
	}
	return 200, map[string]any{"workspace": s.workspaceViewFor(st, w, source.Session.OwnerID), "gitPushPolicy": workspaceGitPushPolicy(st, w.Workspace.ProjectID)}, nil
}

func (s *Server) forkRuntimeWorkspace(st *state, r *http.Request, raw []byte) (int, any, error) {
	source, w, err := runtimeWorkspaceSource(st, r, true)
	if err != nil {
		return 0, nil, err
	}
	var in struct {
		Name               string `json:"name"`
		Branch             string `json:"branch,omitempty"`
		BranchName         string `json:"branchName,omitempty"`
		IncludeUncommitted bool   `json:"includeUncommitted,omitempty"`
	}
	if err := decodeBody(raw, &in); err != nil {
		return 0, nil, err
	}
	if in.Branch != "" && in.BranchName != "" && in.Branch != in.BranchName {
		return 0, nil, invalid("Provide one Git branch name.")
	}
	if in.BranchName == "" {
		in.BranchName = in.Branch
	}
	if source.AutomationScopes != nil && in.IncludeUncommitted {
		return 0, nil, runtimeModuleDenied()
	}
	return s.newWorkspace(st, source.Session.OwnerID, workspaceCreateInput{Kind: "branch", Name: in.Name, BranchName: in.BranchName, ParentWorkspaceID: w.Workspace.ID, IncludeUncommitted: in.IncludeUncommitted}, false)
}

func isProtectedGitBranch(branch string, p Project, w *workspaceRecord) bool {
	b := strings.TrimPrefix(strings.TrimSpace(branch), "refs/heads/")
	if b == "" || b == "main" || b == "master" {
		return true
	}
	if p.RepoManifest != nil {
		if p.RepoManifest.DefaultBranch != "" && b == p.RepoManifest.DefaultBranch {
			return true
		}
		for _, sr := range p.RepoManifest.Subrepos {
			if sr.DefaultBranch != "" && b == sr.DefaultBranch {
				return true
			}
		}
	}
	if w != nil {
		for _, repo := range w.Workspace.Repos {
			if repo.BaseBranch != "" && b == repo.BaseBranch {
				return true
			}
		}
	}
	return false
}

func sessionKnownGitHost(st *state, p Project, w *workspaceRecord, host string) bool {
	if p.GitCredentialIDs[host] != "" {
		return true
	}
	for _, remote := range gitManifestRemotes(p.RepoManifest) {
		if h, _, ok := gitRemoteHost(remote); ok && h == host {
			return true
		}
	}
	for cur, depth := w, 0; cur != nil && depth < 32; depth++ {
		for _, repo := range cur.Workspace.Repos {
			if h, _, ok := gitRemoteHost(repo.RemoteURL); ok && h == host {
				return true
			}
		}
		if cur.Workspace.ParentWorkspaceID == "" {
			break
		}
		cur = workspaceByID(st, cur.Workspace.ParentWorkspaceID)
	}
	return false
}

func (s *Server) runtimeGitCredentialHTTP(w http.ResponseWriter, r *http.Request) {
	if ct := r.Header.Get("Content-Type"); ct != "" && !strings.HasPrefix(strings.ToLower(ct), "application/json") {
		writeError(w, problem(415, "UNSUPPORTED_MEDIA_TYPE", "Send a JSON request body."))
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		writeError(w, invalid("Unable to read JSON request body."))
		return
	}
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	if err := s.authorize(&s.store.state, r, "runtime"); err != nil {
		writeError(w, err)
		return
	}
	if err := s.authorizeRuntimeRequest(&s.store.state, r); err != nil {
		writeError(w, err)
		return
	}
	status, body, err := s.runtimeGitCredential(&s.store.state, r, raw)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, status, body)
}

func (s *Server) runtimeGitCredential(st *state, r *http.Request, raw []byte) (int, any, error) {
	source := runtimeSource(st, r)
	if source == nil || terminal(source.Session.Status) || source.Hibernated || source.WaitingClusterWorker {
		return 0, nil, memoryUnauthorized()
	}
	if source.AutomationScopes != nil && !allowsModule(*source.AutomationScopes, "sessions") {
		return 0, nil, runtimeModuleDenied()
	}
	if err := s.sessionExecutionScope(st, source.Session); err != nil {
		return 0, nil, err
	}
	m := st.Machines[executionMachineID(source)]
	if m == nil || m.Machine.Revoked {
		return 0, nil, memoryUnauthorized()
	}
	var in struct {
		Protocol  string `json:"protocol,omitempty"`
		Host      string `json:"host"`
		Path      string `json:"path,omitempty"`
		Operation string `json:"operation,omitempty"`
		Branch    string `json:"branch,omitempty"`
	}
	if err := decodeBody(raw, &in); err != nil {
		return 0, nil, err
	}
	if in.Protocol != "" && in.Protocol != "https" && in.Protocol != "http" {
		return 0, nil, invalid("Git credential helper supports http/https protocols.")
	}
	host, err := normalizeGitCredentialHost(in.Host)
	if err != nil {
		return 0, nil, err
	}
	op := strings.ToLower(strings.TrimSpace(in.Operation))
	if op == "" {
		op = "fetch"
	}
	if op != "fetch" && op != "push" {
		return 0, nil, invalid("operation must be fetch or push.")
	}
	var project Project
	if p := st.Projects[source.Session.ProjectID]; p != nil {
		project = p.Project
	}
	w := workspaceByID(st, sessionWorkspaceView(st, source.Session).WorkspaceID)
	policy := workspaceGitPushPolicy(st, source.Session.ProjectID)
	if op == "push" {
		branch := strings.TrimPrefix(strings.TrimSpace(in.Branch), "refs/heads/")
		switch policy {
		case "deny":
			slog.Info("Git credential push denied", "sessionId", source.Session.ID, "host", host, "policy", policy)
			return 0, nil, problem(403, "GIT_PUSH_DENIED", "Project gitPushPolicy denies Git push.")
		case "branch_only":
			if isProtectedGitBranch(branch, project, w) || (w != nil && w.Workspace.Kind == "branch" && w.Workspace.BranchName != "" && branch != w.Workspace.BranchName) {
				slog.Info("Git credential push denied for branch", "sessionId", source.Session.ID, "host", host, "branch", branch, "policy", policy)
				return 0, nil, problem(403, "GIT_PUSH_DENIED", "Project gitPushPolicy only allows pushing non-protected workspace branches.")
			}
		case "approve":
			if isProtectedGitBranch(branch, project, w) {
				slog.Info("Git credential push denied for protected branch", "sessionId", source.Session.ID, "host", host, "branch", branch, "policy", policy)
				return 0, nil, problem(403, "GIT_PUSH_DENIED", "Pushing to a protected branch is blocked by gitPushPolicy.")
			}
		case "allow":
		}
	}
	credID := ""
	if project.ID != "" {
		credID = project.GitCredentialIDs[host]
		if credID == "" && project.GitCredentialID != "" && sessionKnownGitHost(st, project, w, host) {
			credID = project.GitCredentialID
		}
	}
	if credID == "" {
		return 0, nil, missing()
	}
	s.resources.mu.Lock()
	defer s.resources.mu.Unlock()
	cred, err := s.resolveGitCredentialLocked(st, project, m.Machine.OwnerID, credID)
	if err != nil {
		return 0, nil, err
	}
	if cred["type"] == "ssh_key" {
		return 0, nil, missing()
	}
	username, _ := cred["username"].(string)
	if username == "" {
		username = "oauth2"
	}
	secret, _ := cred["secret"].(string)
	if op == "push" {
		slog.Info("Git credential issued for push", "sessionId", source.Session.ID, "host", host, "policy", policy)
	}
	return 200, map[string]any{"username": username, "secret": secret}, nil
}
