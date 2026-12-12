package knowledge

import (
	"context"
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

func ContainsLibrary(ids []string, id string) bool {
	for _, candidate := range ids {
		if candidate == id {
			return true
		}
	}
	return false
}

func RecallTarget(projectID, libraryID string) error {
	if projectID != "" && (libraryID != "" || !validID(projectID)) {
		return invalid("Select either projectId or libraryId with a valid identifier.")
	}
	if libraryID != "" && !ValidLibraryID(libraryID) {
		return invalid("libraryId must be a memlib_ identifier.")
	}
	return nil
}

func (a *Access) scopeRole(scope, projectID, libraryID string) string {
	if scope == "library" {
		return a.LibraryRoles[libraryID]
	}
	return a.Roles[projectID]
}

// Called under memories.mu, using only the earlier Controller snapshot.
func (a *Access) refreshLibraryRoles(libraries map[string]MemoryLibrary) {
	a.LibraryRoles = map[string]string{}
	for id, library := range libraries {
		if library.OwnerID == a.UserID {
			a.LibraryRoles[id] = "owner"
		}
	}
	for projectID, ids := range a.ProjectLibraries {
		role := a.Roles[projectID]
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
			if a.LibraryRoles[id] == "owner" || a.LibraryRoles[id] == "editor" {
				continue
			}
			a.LibraryRoles[id] = role
		}
	}
}

func (s *Service) memoryLibraryScope(a *Access, library MemoryLibrary) MemoryScopeInfo {
	write, del := a.capabilities("library", "", library.ID)
	info := MemoryScopeInfo{Scope: "library", LibraryID: library.ID, Name: library.Name, Description: library.Description, Role: a.LibraryRoles[library.ID], CanWrite: write, CanDelete: del}
	for _, item := range s.memories.state.Items {
		if item.Scope == "library" && item.LibraryID == library.ID {
			countMemoryStatus(&info, item.Status)
		}
	}
	return info
}

func (s *Service) Libraries(a *Access) any {
	libraries := []MemoryLibrary{}
	for id, library := range s.memories.state.Libraries {
		if a.LibraryRoles[id] != "" {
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

type LibraryInput struct {
	Name        *string `json:"name"`
	Description *string `json:"description,omitempty"`
}

func (s *Service) SaveLibrary(m *Mutation, a *Access, id string, input LibraryInput) (int, any, error) {
	if !a.Cookie {
		return 0, nil, AccountRequired("Sign in to manage memory libraries.")
	}
	library, exists := m.next.Libraries[id]
	creating := id == ""
	if !creating && (!exists || library.OwnerID != a.UserID) {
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
			if lib.OwnerID == a.UserID {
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
		library.ID, library.OwnerID, library.CreatedAt = id, a.UserID, now
		m.action = memoryActionLibraryCreate
	}
	library.UpdatedAt = now
	m.libraryID = id
	m.next.Libraries[id] = library
	if creating {
		a.LibraryRoles[id] = "owner"
		return 201, map[string]any{"library": library, "scope": s.memoryLibraryScope(a, library)}, nil
	}
	return 200, map[string]any{"library": library}, nil
}

// Project endpoints already hold store.mu (and authFence for mutations).
// This direction is safe; memory operations never acquire store.mu.
func (s *Service) ValidateProjectBindings(userID string, ids, previous []string) ([]string, error) {
	s.memories.mu.Lock()
	defer s.memories.mu.Unlock()
	result := []string{}
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		if !ValidLibraryID(id) {
			return nil, invalid("memoryLibraryIds must contain memlib_ identifiers.")
		}
		library, ok := s.memories.state.Libraries[id]
		if !ok || library.OwnerID != userID && !ContainsLibrary(previous, id) {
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

// Keep authFence across both durable commits: binding changes cannot interleave
// after unbinding and before removing the library. A failed memory commit leaves
// an owned, unbound library which the same request can safely retry.
func (s *Service) DeleteLibrary(a *Access, ctx context.Context, id, key, hash string) (int, []byte, error) {
	if !a.Cookie {
		return 0, nil, AccountRequired("Sign in to delete memory libraries.")
	}
	s.control.Fence.Lock()
	defer s.control.Fence.Unlock()
	s.memories.mu.Lock()
	replayKey, _ := memoryReplayKey(a, key)
	replay, err := s.memories.lookupReplay(ctx, a.UserID, replayKey, hash, s.now())
	if err != nil {
		s.memories.mu.Unlock()
		return 0, nil, err
	}
	if replay != nil {
		written, err := s.memoryReplayResponse(a, replayKey, *replay)
		s.memories.mu.Unlock()
		return written.status, written.body, err
	}
	library, ok := s.memories.state.Libraries[id]
	s.memories.mu.Unlock()
	if !ok || library.OwnerID != a.UserID {
		return 0, nil, missing()
	}
	if err := s.control.UnbindLibrary(id); err != nil {
		return 0, nil, err
	}
	s.memories.mu.Lock()
	defer s.memories.mu.Unlock()
	written, err := s.memoryMutateLocked(ctx, a, key, hash, func(a *Access, m *Mutation) (int, any, error) {
		delete(m.next.Libraries, id)
		for itemID, item := range m.next.Items {
			if item.Scope != "library" || item.LibraryID != id {
				continue
			}
			delete(m.next.Items, itemID)
			delete(m.content, itemID)
			m.retired = append(m.retired, item.BlobID)
			for _, revision := range item.History {
				m.retired = append(m.retired, revision.BlobID)
			}
		}
		m.purge = append(m.purge, map[string]string{"libraryId": id})
		m.action, m.libraryID = memoryActionLibraryDelete, id
		return 200, map[string]bool{"ok": true}, nil
	})
	return written.status, written.body, err
}
