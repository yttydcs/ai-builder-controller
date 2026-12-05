package agentplatform

import (
	"net/http"
	"slices"
	"strings"
)

type assetUpload struct {
	Name          string `json:"name"`
	ContentBase64 string `json:"contentBase64"`
	SessionID     string `json:"sessionId,omitempty"`
	ProjectID     string `json:"projectId,omitempty"`
}

type assetAccess struct {
	userID        string
	token         *MemoryToken
	session       *sessionRecord
	scriptProject *string
	credentialKey string
}

// authorizeAssets runs with the Controller state locked so the membership and
// session checks stay current through the resource transaction.
func (s *Server) authorizeAssets(st *state, r *http.Request) (assetAccess, error) {
	if token, ok, err := s.authenticatePAT(r, "files"); ok {
		if err != nil {
			return assetAccess{}, err
		}
		if st.Users[token.OwnerID] == nil {
			return assetAccess{}, memoryUnauthorized()
		}
		if r.Method == "POST" && (token.Token.Mode != "write" ||
			strings.HasSuffix(r.URL.Path, "/delete") && !token.Token.AllowDelete) {
			return assetAccess{}, problem(403, "FORBIDDEN", "This personal access token does not grant the requested file write or delete permission.")
		}
		return assetAccess{userID: token.OwnerID, token: &token.Token, credentialKey: token.Token.ID + ":"}, nil
	}
	if secret, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok && strings.HasPrefix(secret, scriptTokenPrefix) {
		run, err := s.activeScriptIdentity(r.Context(), st, secret, "files")
		if err != nil {
			return assetAccess{}, err
		}
		return assetAccess{userID: run.TriggeredByUser, scriptProject: &run.ProjectID, credentialKey: run.ID + ":"}, nil
	}
	if secret, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok && strings.HasPrefix(secret, "asess_") {
		session, err := runtimeSession(st, secret)
		if err != nil {
			return assetAccess{}, err
		}
		if !allowsModule(sessionAutomationScopes(session), "files") {
			return assetAccess{}, runtimeModuleDenied()
		}
		return assetAccess{userID: session.Session.OwnerID, session: session, credentialKey: session.RuntimeTokenHash + ":"}, nil
	}
	p, err := s.authenticate(st, r)
	if err != nil {
		return assetAccess{}, err
	}
	if p.Legacy || p.CookieToken == "" {
		return assetAccess{}, problem(403, "ACCOUNT_REQUIRED", "Sign in with a personal account to access files.")
	}
	return assetAccess{userID: p.UserID}, nil
}

func (a assetAccess) authorizeScope(st *state, projectID string, write bool) error {
	if projectID != "" && !safeID(projectID) {
		return invalid("projectId must be a valid project identifier.")
	}
	if a.session != nil && a.session.Session.ProjectID != projectID || a.scriptProject != nil && *a.scriptProject != projectID {
		return problem(403, "RUNTIME_SCOPE_DENIED", "Session tokens can only access files in their session scope.")
	}
	if t := a.token; t != nil && !t.AllScopes {
		allowed := t.IncludeGlobal
		if projectID != "" {
			allowed = slices.Contains(t.ProjectIDs, projectID)
		}
		if !allowed {
			return problem(403, "FORBIDDEN", "This personal access token does not grant access to the requested file scope.")
		}
	}
	if projectID != "" {
		role := projectRole(st, a.userID, projectID)
		if role == "" {
			return missing()
		}
		if write && !editable(role) {
			return problem(403, "PROJECT_READ_ONLY", "Your project role only allows reading files.")
		}
	}
	return nil
}

func (a assetAccess) authorizeRecord(st *state, record personalResource, write bool) error {
	if record.Kind != "asset" || !safeID(record.ID) {
		return missing()
	}
	if record.ProjectID == "" {
		if !write && a.session != nil && a.session.Session.ProjectID != "" && sessionContainsAttachment(a.session, record.ID) {
			return nil
		}
		if record.OwnerID != a.userID {
			return missing()
		}
	}
	if err := a.authorizeScope(st, record.ProjectID, write); err != nil {
		return err
	}
	if write && record.ProjectID != "" && record.OwnerID != a.userID && !manageable(projectRole(st, a.userID, record.ProjectID)) {
		return problem(403, "FORBIDDEN", "Only the uploader or a project admin or owner can modify this file.")
	}
	return nil
}
