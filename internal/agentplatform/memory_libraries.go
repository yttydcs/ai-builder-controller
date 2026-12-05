package agentplatform

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

func memoryLibraryText(value string, min, max int) (string, error) {
	for _, r := range value {
		if unicode.IsControl(r) {
			return "", invalid("Memory library names and descriptions must be single-line text without control characters.")
		}
	}
	value = strings.TrimSpace(value)
	if !utf8.ValidString(value) || utf8.RuneCountInString(value) < min || utf8.RuneCountInString(value) > max {
		return "", invalid("Memory library names require 1..120 characters and descriptions allow 0..240 characters.")
	}
	return value, nil
}

func containsMemoryLibrary(ids []string, id string) bool {
	for _, candidate := range ids {
		if candidate == id {
			return true
		}
	}
	return false
}

func memoryRecallTarget(projectID, libraryID string) error {
	if projectID != "" && (libraryID != "" || !safeID(projectID)) {
		return invalid("Select either projectId or libraryId with a valid identifier.")
	}
	if libraryID != "" && !validMemoryLibraryID(libraryID) {
		return invalid("libraryId must be a memlib_ identifier.")
	}
	return nil
}

func (a *memoryAccess) scopeRole(scope, projectID, libraryID string) string {
	if scope == "library" {
		return a.libraryRoles[libraryID]
	}
	return a.roles[projectID]
}

// Called under memories.mu, using only the earlier Controller snapshot.
func (a *memoryAccess) refreshLibraryRoles(libraries map[string]MemoryLibrary) {
	a.libraryRoles = map[string]string{}
	for id, library := range libraries {
		if library.OwnerID == a.userID {
			a.libraryRoles[id] = "owner"
		}
	}
	for projectID, ids := range a.projectLibraries {
		role := a.roles[projectID]
		if role == "" {
			continue
		}
		if editable(role) {
			role = "editor"
		}
		for _, id := range ids {
			if _, exists := libraries[id]; !exists {
				continue
			}
			if a.libraryRoles[id] == "owner" || a.libraryRoles[id] == "editor" {
				continue
			}
			a.libraryRoles[id] = role
		}
	}
}

func (s *Server) memoryLibraryScope(a *memoryAccess, library MemoryLibrary) MemoryScopeInfo {
	write, del := a.capabilities("library", "", library.ID)
	info := MemoryScopeInfo{Scope: "library", LibraryID: library.ID, Name: library.Name, Description: library.Description, Role: a.libraryRoles[library.ID], CanWrite: write, CanDelete: del}
	for _, item := range s.memories.state.Items {
		if item.Scope == "library" && item.LibraryID == library.ID {
			countMemoryStatus(&info, item.Status)
		}
	}
	return info
}

func (s *Server) memoryLibrariesPayload(a *memoryAccess) any {
	libraries := []MemoryLibrary{}
	for id, library := range s.memories.state.Libraries {
		if a.libraryRoles[id] != "" {
			libraries = append(libraries, library)
		}
	}
	sort.Slice(libraries, func(i, j int) bool {
		if libraries[i].Name != libraries[j].Name {
			return libraries[i].Name < libraries[j].Name
		}
		return libraries[i].ID < libraries[j].ID
	})
	return map[string]any{"libraries": libraries}
}

type memoryLibraryInput struct {
	Name        *string `json:"name"`
	Description *string `json:"description,omitempty"`
}

func (s *Server) memorySaveLibrary(m *memoryMutation, a *memoryAccess, id string, input memoryLibraryInput) (int, any, error) {
	if !a.cookie {
		return 0, nil, memoryAccountRequired("Sign in to manage memory libraries.")
	}
	library, exists := m.next.Libraries[id]
	creating := id == ""
	if !creating && (!exists || library.OwnerID != a.userID) {
		return 0, nil, missing()
	}
	if creating && input.Name == nil {
		return 0, nil, invalid("A memory library name is required.")
	}
	var err error
	if input.Name != nil {
		library.Name, err = memoryLibraryText(*input.Name, 1, 120)
		if err != nil {
			return 0, nil, err
		}
	}
	if input.Description != nil {
		library.Description, err = memoryLibraryText(*input.Description, 0, 240)
		if err != nil {
			return 0, nil, err
		}
	}
	now := s.now().UTC()
	m.action = memoryActionLibraryUpdate
	if creating {
		count := 0
		for _, lib := range m.next.Libraries {
			if lib.OwnerID == a.userID {
				count++
			}
		}
		if count >= 200 {
			return 0, nil, problem(507, "MEMORY_QUOTA", "At most 200 memory libraries can be owned by an account.")
		}
		id, err = newID("memlib_")
		if err != nil {
			return 0, nil, err
		}
		library.ID, library.OwnerID, library.CreatedAt = id, a.userID, now
		m.action = memoryActionLibraryCreate
	}
	library.UpdatedAt = now
	m.libraryID = id
	m.next.Libraries[id] = library
	if creating {
		a.libraryRoles[id] = "owner"
		return 201, map[string]any{"library": library, "scope": s.memoryLibraryScope(a, library)}, nil
	}
	return 200, map[string]any{"library": library}, nil
}

// Project endpoints already hold store.mu (and authFence for mutations).
// This direction is safe; memory operations never acquire store.mu.
func (s *Server) validateProjectMemoryLibraries(userID string, ids, previous []string) ([]string, error) {
	s.memories.mu.Lock()
	defer s.memories.mu.Unlock()
	result := []string{}
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		if !validMemoryLibraryID(id) {
			return nil, invalid("memoryLibraryIds must contain memlib_ identifiers.")
		}
		library, ok := s.memories.state.Libraries[id]
		if !ok || library.OwnerID != userID && !containsMemoryLibrary(previous, id) {
			return nil, problem(403, "MEMORY_SCOPE_DENIED", "New project bindings must refer to memory libraries owned by you.")
		}
		seen[id] = true
		result = append(result, id)
	}
	if len(result) > 32 {
		return nil, invalid("A project can bind at most 32 additional memory libraries.")
	}
	return result, nil
}

func (s *Server) projectMemoryLibraries(st *state, p Project, userID string) []MemoryScopeInfo {
	a := &memoryAccess{userID: userID, roles: map[string]string{}, projectLibraries: map[string][]string{}}
	for id, project := range st.Projects {
		if role := project.Members[userID].Role; role != "" {
			a.roles[id] = role
			a.projectLibraries[id] = project.Project.MemoryLibraryIDs
		}
	}
	s.memories.mu.Lock()
	defer s.memories.mu.Unlock()
	a.refreshLibraryRoles(s.memories.state.Libraries)
	write, del := a.capabilities("project", p.ID)
	info := MemoryScopeInfo{Scope: "project", ProjectID: p.ID, Name: p.Name + " 默认记忆库", Role: a.roles[p.ID], CanWrite: write, CanDelete: del}
	for _, item := range s.memories.state.Items {
		if item.Scope == "project" && item.ProjectID == p.ID {
			countMemoryStatus(&info, item.Status)
		}
	}
	result := []MemoryScopeInfo{info}
	for _, id := range p.MemoryLibraryIDs {
		if library, ok := s.memories.state.Libraries[id]; ok {
			result = append(result, s.memoryLibraryScope(a, library))
		}
	}
	return result
}

// Keep authFence across both durable commits: binding changes cannot interleave
// after unbinding and before removing the library. A failed memory commit leaves
// an owned, unbound library which the same request can safely retry.
func (s *Server) memoryDeleteLibrary(a *memoryAccess, r *http.Request, raw []byte) (int, []byte, error) {
	var input struct{}
	if err := decodeMemoryBody(raw, &input); err != nil {
		return 0, nil, err
	}
	if !a.cookie {
		return 0, nil, memoryAccountRequired("Sign in to delete memory libraries.")
	}
	key := r.Header.Get("Idempotency-Key")
	if !validUUID(key) {
		return 0, nil, invalid("Idempotency-Key must be a stable UUID.")
	}
	hash := digest(append([]byte(r.Method+" "+r.URL.Path+"\n"), raw...))
	id := r.PathValue("id")
	s.authFence.Lock()
	defer s.authFence.Unlock()
	s.memories.mu.Lock()
	replayKey, _ := memoryReplayKey(a, key)
	if replay, ok := s.memories.state.Replays[replayKey]; ok && s.now().Before(replay.Expires) {
		if replay.Hash != hash {
			s.memories.mu.Unlock()
			return 0, nil, problem(409, "IDEMPOTENCY_CONFLICT", "This Idempotency-Key was already used for another memory request.")
		}
		written, err := s.memoryReplayResponse(a, replayKey, replay)
		s.memories.mu.Unlock()
		return written.status, written.body, err
	}
	library, ok := s.memories.state.Libraries[id]
	s.memories.mu.Unlock()
	if !ok || library.OwnerID != a.userID {
		return 0, nil, missing()
	}
	if err := s.unbindMemoryLibrary(id); err != nil {
		return 0, nil, err
	}
	s.memories.mu.Lock()
	defer s.memories.mu.Unlock()
	written, err := s.memoryMutateLocked(a, key, hash, func(a *memoryAccess, m *memoryMutation) (int, any, error) {
		delete(m.next.Libraries, id)
		removed := map[string]bool{}
		for itemID, item := range m.next.Items {
			if item.Scope != "library" || item.LibraryID != id {
				continue
			}
			removed[itemID] = true
			delete(m.next.Items, itemID)
			delete(m.content, itemID)
			m.retired = append(m.retired, item.BlobID)
			for _, revision := range item.History {
				m.retired = append(m.retired, revision.BlobID)
			}
		}
		for key, replay := range m.next.Replays {
			if removed[replay.ItemID] || replay.LibraryID == id {
				delete(m.next.Replays, key)
			}
		}
		m.action, m.libraryID = memoryActionLibraryDelete, id
		return 200, map[string]bool{"ok": true}, nil
	})
	return written.status, written.body, err
}

func (s *Server) unbindMemoryLibrary(id string) error {
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	next, err := cloneState(s.store.state)
	if err != nil {
		return err
	}
	changed := false
	for _, project := range next.Projects {
		if !containsMemoryLibrary(project.Project.MemoryLibraryIDs, id) {
			continue
		}
		ids := []string{}
		for _, bound := range project.Project.MemoryLibraryIDs {
			if bound != id {
				ids = append(ids, bound)
			}
		}
		project.Project.MemoryLibraryIDs = ids
		project.Project.UpdatedAt = s.now().UTC()
		changed = true
	}
	if !changed {
		s.authGeneration.Add(1)
		return nil
	}
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if len(raw) > maxStateBytes {
		return errStateLimit
	}
	if err := s.store.save(next, raw); err != nil {
		return err
	}
	s.authGeneration.Add(1)
	return nil
}
