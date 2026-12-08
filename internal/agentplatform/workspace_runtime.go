package agentplatform

import "net/http"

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

func (s *Server) retiredGitCredential(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, missing())
		return
	}
	writeError(w, problem(410, "GIT_CREDENTIAL_RETIRED", "Use native Git through the AI Builder Smart HTTP proxy."))
}
