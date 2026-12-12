package knowledge

import (
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Control struct {
	Fence           *sync.RWMutex
	Generation      func() uint64
	Refresh         func(*Access) (*Access, error)
	ReadableSession func(user, session string) (ownerID, projectID string, allowed bool)
	UnbindLibrary   func(id string) error
	PublishActivity func(session string, activity contract.ResourceActivity)
}

type ReplayLedger interface {
	Lookup(context.Context, string, string, string, time.Time) (*Receipt, error)
	Commit(context.Context, pgx.Tx, string, *Receipt, []map[string]string) error
}

type Service struct {
	memories *memoryStore
	now      func() time.Time
	control  Control
}

func Open(pg *pgxpool.Pool, aead cipher.AEAD, now func() time.Time, limits MemoryLimits, control Control, ledger ReplayLedger) (*Service, error) {
	store, err := openMemoryStore(pg, aead, now, limits, ledger)
	if err != nil {
		return nil, err
	}
	return &Service{memories: store, now: now, control: control}, nil
}

func (s *Service) RefreshRoles(a *Access) {
	s.memories.mu.Lock()
	defer s.memories.mu.Unlock()
	a.refreshLibraryRoles(s.memories.state.Libraries)
}

func (s *Service) Item(id string) (MemoryItemSummary, string, bool) {
	s.memories.mu.Lock()
	defer s.memories.mu.Unlock()
	item, ok := s.memories.state.Items[id]
	return memorySummary(item), s.memories.content[id], ok
}

func (s *Service) ProjectLibraries(a *Access, projectID, name string, boundIDs []string) []MemoryScopeInfo {
	s.memories.mu.Lock()
	defer s.memories.mu.Unlock()
	a.refreshLibraryRoles(s.memories.state.Libraries)
	write, del := a.capabilities("project", projectID)
	info := MemoryScopeInfo{Scope: "project", ProjectID: projectID, Name: name + " 默认记忆库", Role: a.Roles[projectID], CanWrite: write, CanDelete: del}
	for _, item := range s.memories.state.Items {
		if item.Scope == "project" && item.ProjectID == projectID {
			countMemoryStatus(&info, item.Status)
		}
	}
	result := []MemoryScopeInfo{info}
	for _, id := range boundIDs {
		if library, ok := s.memories.state.Libraries[id]; ok {
			result = append(result, s.memoryLibraryScope(a, library))
		}
	}
	return result
}

func (s *Service) ProvisionIntegrationToken(owner string) (string, string, error) {
	m := s.memories
	m.mu.Lock()
	defer m.mu.Unlock()
	active := 0
	for _, record := range m.state.Tokens {
		if record.OwnerID == owner && record.Token.RevokedAt == nil {
			active++
		}
	}
	if active >= m.limits.MaxTokensPerUser {
		return "", "", nil
	}
	id, err := newID("memtok_")
	if err != nil {
		return "", "", err
	}
	secret, err := newID("amem_")
	if err != nil {
		return "", "", err
	}
	token := MemoryToken{
		ID: id, Name: "平台内置共享记忆", Prefix: secret[:memoryTokenPrefixLength], Mode: "write",
		Scopes: []string{"memory"}, AllScopes: true, IncludeGlobal: true, ProjectIDs: []string{}, CreatedAt: s.now().UTC(),
	}
	next := cloneMemoryState(m.state)
	next.Tokens[id] = TokenRecord{Token: token, OwnerID: owner, Hash: digest([]byte(secret))}
	if err := m.save(next, nil); err != nil {
		return "", "", err
	}
	return id, secret, nil
}

func (s *Service) DiscardIntegrationToken(id string) error {
	m := s.memories
	m.mu.Lock()
	defer m.mu.Unlock()
	next := cloneMemoryState(m.state)
	delete(next.Tokens, id)
	return m.save(next, nil)
}

func memoryActivity(action string, item ItemRecord) *contract.ResourceActivity {
	meta := map[string]any{"version": item.Version}
	if action != "deleted" {
		meta["summary"] = item.Summary
	}
	if action == "updated" {
		meta["prevVersion"] = item.Version - 1
	}
	return &contract.ResourceActivity{Kind: "memory", Action: action, ID: item.ID, Title: item.Title, Scope: item.Scope, ProjectID: item.ProjectID, Meta: meta}
}

func validID(id string) bool    { return contract.EntityID(id).Valid() }
func editable(role string) bool { return role == "owner" || role == "admin" || role == "editor" }
func validHash(hash string) bool {
	_, err := hex.DecodeString(hash)
	return len(hash) == sha256.Size*2 && err == nil
}
func label(value string, limit int) bool {
	return strings.TrimSpace(value) != "" && utf8.ValidString(value) && utf8.RuneCountInString(value) <= limit && !strings.ContainsFunc(value, unicode.IsControl)
}
func digest(value []byte) string {
	sum := sha256.Sum256(value)
	return hex.EncodeToString(sum[:])
}
func newID(prefix string) (string, error) {
	var data [16]byte
	if _, err := rand.Read(data[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(data[:]), nil
}
func problem(status int, code contract.ErrorCode, message string) error {
	return contract.NewProblem(status, code, message)
}
func invalid(message string) error                   { return problem(400, "INVALID_ARGUMENT", message) }
func conflict(message string) error                  { return problem(409, "STATE_CONFLICT", message) }
func missing() error                                 { return problem(404, "NOT_FOUND", "The requested resource does not exist.") }
func sortedKeys[T any](values map[string]T) []string { return slices.Sorted(maps.Keys(values)) }

// ReferenceItem checks visibility before returning bounded prompt material.
func (s *Service) ReferenceItem(access *Access, id string) (MemoryItemSummary, string, error) {
	s.memories.mu.Lock()
	defer s.memories.mu.Unlock()
	item, ok := s.memories.state.Items[id]
	access.refreshLibraryRoles(s.memories.state.Libraries)
	if !ok || !access.canRead(item) {
		return MemoryItemSummary{}, "", missing()
	}
	return memorySummary(item), s.memories.content[id], nil
}
