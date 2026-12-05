package agentplatform

import (
	"context"
	"net/http"
	"strings"
	"time"
)

func (s *Server) runtimeMemoryAccess(header string) (*memoryAccess, error) {
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	record, err := runtimeSession(&s.store.state, strings.TrimPrefix(header, "Bearer "))
	if err != nil {
		return nil, err
	}
	if !allowsModule(sessionAutomationScopes(record), "memory") {
		return nil, runtimeModuleDenied()
	}
	return s.runtimeMemorySnapshotLocked(record), nil
}
func (s *Server) runtimeMemorySnapshotLocked(record *sessionRecord) *memoryAccess {
	return s.scopedRuntimeMemoryLocked(record.Session.OwnerID, record.Session.ProjectID, record.Session.ID, record.RuntimeTokenHash, true)
}

func (s *Server) scriptMemoryAccess(r *http.Request) (*memoryAccess, error) {
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	return s.scriptMemoryAccessLocked(r.Context(), strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
}

func (s *Server) scriptMemoryAccessLocked(ctx context.Context, secret string) (*memoryAccess, error) {
	run, err := s.activeScriptIdentity(ctx, &s.store.state, secret, "memory")
	if err != nil {
		return nil, err
	}
	a := s.scopedRuntimeMemoryLocked(run.TriggeredByUser, run.ProjectID, run.ID, digest([]byte(secret)), run.ProjectID == "")
	a.runtimeScriptToken = secret
	return a, nil
}

func (s *Server) scopedRuntimeMemoryLocked(user, project, id, hash string, includeGlobal bool) *memoryAccess {
	roles, names := map[string]string{}, map[string]string{}
	projectLibraries := map[string][]string{}
	for id, p := range s.store.state.Projects {
		if role := p.Members[user].Role; role != "" {
			roles[id], names[id] = role, p.Project.Name
			projectLibraries[id] = append([]string(nil), p.Project.MemoryLibraryIDs...)
		}
	}
	projects := []string{}
	if id := project; id != "" {
		roles[id] = projectRole(&s.store.state, user, id)
		names[id] = s.store.state.Projects[id].Project.Name
		projects = append(projects, id)
	}
	token := &memoryTokenRecord{OwnerID: user, Hash: hash, Token: MemoryToken{ID: id + "_" + hash, Mode: "write", Scopes: []string{"memory"}, IncludeGlobal: includeGlobal, ProjectIDs: projects}}
	access := &memoryAccess{userID: user, token: token, roles: roles, names: names, projectLibraries: projectLibraries, generation: s.authGeneration.Load(), runtimeSessionID: id}
	s.memories.mu.Lock()
	access.refreshLibraryRoles(s.memories.state.Libraries)
	s.memories.mu.Unlock()
	return access
}
func (s *Server) refreshRuntimeMemoryAccess(a *memoryAccess) (*memoryAccess, error) {
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	if a.runtimeScriptToken != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		return s.scriptMemoryAccessLocked(ctx, a.runtimeScriptToken)
	}
	r := s.store.state.Sessions[a.runtimeSessionID]
	if r == nil || r.RuntimeTokenHash == "" || r.RuntimeTokenHash != a.token.Hash || r.Session.ArchivedAt != nil || r.Session.Status == "closing" || s.store.state.Users[r.Session.OwnerID] == nil || s.store.state.Machines[r.Session.MachineID].Machine.Revoked || r.Session.ProjectID != "" && projectRole(&s.store.state, r.Session.OwnerID, r.Session.ProjectID) == "" {
		return nil, memoryUnauthorized()
	}
	if !allowsModule(sessionAutomationScopes(r), "memory") {
		return nil, runtimeModuleDenied()
	}
	return s.runtimeMemorySnapshotLocked(r), nil
}
