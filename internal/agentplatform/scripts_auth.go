package agentplatform

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
)

const scriptTokenPrefix = "asrun_"

type moduleIdentity struct {
	userID        string
	project       *string
	token         *MemoryToken
	run           *ScriptRun
	session       *sessionRecord
	credentialKey string
}

func (s *Server) scriptToken(run ScriptRun) string {
	mac := hmac.New(sha256.New, []byte(s.adminHash))
	fmt.Fprintf(mac, "script-runtime-v1\x00%s\x00%s\x00%s\x00%d\x00%s", run.ID, run.ProjectID, run.TriggeredByUser, run.HopCount, run.instance)
	if run.allowedScopes != nil {
		mac.Write([]byte("\x00" + strings.Join(run.allowedScopes, ",")))
	}
	return scriptTokenPrefix + run.ID + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *Server) activeScriptIdentity(ctx context.Context, st *state, secret, module string) (ScriptRun, error) {
	id, _, ok := strings.Cut(strings.TrimPrefix(secret, scriptTokenPrefix), ".")
	if s.scripts == nil || !ok || !validScriptID(id, "srun_") || len(secret) > 256 {
		return ScriptRun{}, memoryUnauthorized()
	}
	run, err := scanScriptRun(s.scripts.pg.QueryRow(ctx, "SELECT "+scriptRunMetadataFields+" FROM aib_script_runs WHERE id=$1", id))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ScriptRun{}, memoryUnauthorized()
		}
		return ScriptRun{}, scriptDBError(err)
	}
	m := st.Machines[run.WorkerMachineID]
	if (run.Status != "starting" && run.Status != "running") || run.deadline == nil || !s.now().Before(*run.deadline) ||
		st.Users[run.TriggeredByUser] == nil || m == nil || m.Machine.Revoked || m.Machine.InstanceID != run.instance ||
		!scriptRunAuthority(st, run) || !hmac.Equal([]byte(secret), []byte(s.scriptToken(run))) {
		return ScriptRun{}, memoryUnauthorized()
	}
	if module != "" && !allowsModule(run.allowedScopes, module) {
		return ScriptRun{}, runtimeModuleDenied()
	}
	return run, nil
}

func (s *Server) scopedModuleIdentity(st *state, r *http.Request, module string) (moduleIdentity, error) {
	if token, ok, err := s.authenticatePAT(r, module); ok {
		if err != nil {
			return moduleIdentity{}, err
		}
		if st.Users[token.OwnerID] == nil {
			return moduleIdentity{}, memoryUnauthorized()
		}
		return moduleIdentity{userID: token.OwnerID, token: &token.Token, credentialKey: token.Token.ID}, nil
	}
	header := r.Header.Get("Authorization")
	if secret, ok := strings.CutPrefix(header, "Bearer "); ok {
		switch {
		case strings.HasPrefix(secret, scriptTokenPrefix):
			run, err := s.activeScriptIdentity(r.Context(), st, secret, module)
			if err != nil {
				return moduleIdentity{}, err
			}
			return moduleIdentity{userID: run.TriggeredByUser, project: &run.ProjectID, run: &run, credentialKey: run.ID}, nil
		case strings.HasPrefix(secret, "asess_"):
			record, err := runtimeSession(st, secret)
			if err != nil {
				return moduleIdentity{}, err
			}
			if !allowsModule(sessionAutomationScopes(record), module) {
				return moduleIdentity{}, runtimeModuleDenied()
			}
			return moduleIdentity{userID: record.Session.OwnerID, project: &record.Session.ProjectID, session: record, credentialKey: record.Session.ID}, nil
		}
	}
	p, err := s.authenticate(st, r)
	if err != nil {
		return moduleIdentity{}, err
	}
	if p.Legacy || p.CookieToken == "" {
		return moduleIdentity{}, problem(403, "ACCOUNT_REQUIRED", "Sign in with a personal account to use "+module+".")
	}
	return moduleIdentity{userID: p.UserID}, nil
}

func (a moduleIdentity) allowedScopes() []string {
	if a.token != nil {
		return a.token.Scopes
	}
	if a.run != nil {
		return a.run.allowedScopes
	}
	return sessionAutomationScopes(a.session)
}

func sessionAutomationScopes(record *sessionRecord) []string {
	if record == nil || record.AutomationScopes == nil {
		return nil
	}
	return *record.AutomationScopes
}

func automationScopePointer(scopes []string) *[]string {
	if scopes == nil {
		return nil
	}
	return &scopes
}

func allowsModule(scopes []string, module string) bool {
	return scopes == nil || slices.Contains(scopes, module)
}

// A null scope list preserves account authority. An empty list grants no modules.
func intersectModuleScopes(a, b []string) []string {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	out := []string{}
	for _, scope := range a {
		if slices.Contains(b, scope) {
			out = append(out, scope)
		}
	}
	return out
}

func runtimeModuleDenied() error {
	return problem(403, "RUNTIME_SCOPE_DENIED", "The automation credential does not grant access to this module.")
}

func (a moduleIdentity) scope(project string) bool {
	if a.project != nil && *a.project != project {
		return false
	}
	if a.token == nil || a.token.AllScopes {
		return true
	}
	if project == "" {
		return a.token.IncludeGlobal
	}
	return slices.Contains(a.token.ProjectIDs, project)
}

func (a moduleIdentity) scriptRole(st *state, owner, project string) string {
	if !a.scope(project) {
		return ""
	}
	if project == "" {
		if owner == a.userID {
			return "owner"
		}
		return ""
	}
	return projectRole(st, a.userID, project)
}

func (a moduleIdentity) systemRuntime(st *state) bool {
	return a.session != nil && systemSession(st, a.session.Session) || a.run != nil && a.run.Scope == "system"
}

func (a moduleIdentity) systemAssetAccess(st *state) bool {
	return a.token == nil && isSiteAdmin(st, a.userID) &&
		(a.session == nil && a.run == nil || a.systemRuntime(st))
}

func (a moduleIdentity) scriptAccess(st *state, scope, owner, project string) (string, error) {
	role := a.messageRole(st, scope, owner, project)
	if role == "" {
		if scope == "system" {
			return "", siteAdminRequired()
		}
		return "", missing()
	}
	return role, nil
}

func (a moduleIdentity) canWrite() bool { return a.token == nil || a.token.Mode == "write" }

func scriptRunAuthority(st *state, r ScriptRun) bool {
	if st.Users[r.TriggeredByUser] == nil || st.Users[r.authorizedBy] == nil {
		return false
	}
	if r.Scope == "system" {
		return r.ProjectID == "" && isSiteAdmin(st, r.TriggeredByUser) && isSiteAdmin(st, r.authorizedBy)
	}
	if r.ProjectID == "" {
		return r.TriggeredByUser == r.ownerID && r.authorizedBy == r.ownerID
	}
	return editable(projectRole(st, r.TriggeredByUser, r.ProjectID)) && editable(projectRole(st, r.authorizedBy, r.ProjectID))
}

func scriptSensitive(st *state, d ScriptDetail) bool {
	if p := st.Projects[d.ProjectID]; d.ExecMode == "repo" && p != nil && p.Project.hasGitCredentials() {
		return true
	}
	return slices.ContainsFunc(d.EnvVars, func(e scriptEnv) bool { return e.IsSecret })
}

func (a moduleIdentity) canEditScriptExecution(st *state, d ScriptDetail) bool {
	role := a.messageRole(st, d.Scope, d.OwnerID, d.ProjectID)
	if !a.canWrite() || !editable(role) {
		return false
	}
	if manageable(role) || !scriptSensitive(st, d) {
		return true
	}
	if d.OwnerID != a.userID {
		return false
	}
	if p := st.Projects[d.ProjectID]; d.ExecMode == "repo" && p != nil && p.Project.hasGitCredentials() {
		return false
	}
	for _, env := range d.EnvVars {
		if env.IsSecret && env.SecretOwner != a.userID {
			return false
		}
	}
	return true
}

func scriptForbidden() error {
	return problem(403, "SCRIPT_FORBIDDEN", "Your current script access does not permit this action.")
}

func eventAutomationScopes(event, target []string) []string {
	scopes := intersectModuleScopes(event, target)
	if scopes == nil {
		return []string{"memory", "files", "tables", "messages", "scripts", "sessions"}
	}
	return scopes
}
