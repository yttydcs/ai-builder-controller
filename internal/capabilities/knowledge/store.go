package knowledge

import (
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// memoryStore owns the shared-memory projection and its encrypted PG blobs.
type memoryStore struct {
	mu       sync.Mutex
	ledger   ReplayLedger
	pg       *pgxpool.Pool
	pgShadow *pgMemoryShadow
	cipher   cipher.AEAD
	limits   MemoryLimits
	state    memoryState
	// content caches the current Markdown body of every item; historical
	// revisions stay encrypted in PostgreSQL and are decrypted on demand.
	content map[string]string
	index   *SearchIndex
	graph   *memoryGraphIndex
	// tokensByHash keeps authentication O(1) without scanning the manifest.
	tokensByHash map[string]string
	touchDirty   bool
	lastFlush    time.Time
}

func openMemoryStore(pg *pgxpool.Pool, aead cipher.AEAD, now func() time.Time, limits MemoryLimits, ledger ReplayLedger) (*memoryStore, error) {
	s := &memoryStore{
		pg: pg, ledger: ledger, cipher: aead, limits: limits, state: emptyMemoryState(),
		content: map[string]string{}, index: NewSearchIndex(), tokensByHash: map[string]string{}, lastFlush: now(),
	}
	if err := s.loadPG(); err != nil {
		return nil, err
	}
	if err := s.loadContent(); err != nil {
		return nil, err
	}
	if err := s.gcOrphanBlobsPG(); err != nil {
		slog.Warn("memory orphan blob GC failed", "error", err)
	}
	s.reindexAll()
	s.rebuildTokenIndex()
	return s, nil
}

// sealReplay authenticates and encrypts a replay response body. The replay key is
// bound as additional authenticated data, so a receipt copied to another
// credential fails to decrypt instead of leaking a previous response.
func (s *memoryStore) sealReplay(replayKey string, body []byte) ([]byte, error) {
	nonce := make([]byte, s.cipher.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return s.cipher.Seal(nonce, nonce, body, []byte(replayKey)), nil
}

func (s *memoryStore) openReplay(replayKey string, sealed []byte) ([]byte, error) {
	n := s.cipher.NonceSize()
	if len(sealed) < n+s.cipher.Overhead() {
		return nil, errors.New("invalid sealed memory replay receipt")
	}
	body, err := s.cipher.Open(nil, sealed[:n], sealed[n:], []byte(replayKey))
	if err != nil {
		return nil, errors.New("sealed memory replay receipt failed authentication")
	}
	return body, nil
}

func (s *memoryStore) encryptedSize(plain int) int64 {
	return int64(plain) + int64(s.cipher.NonceSize()+s.cipher.Overhead())
}

func (s *memoryStore) validate() error {
	if s.state.Version != memoryManifestVersion || s.state.Items == nil || s.state.Tokens == nil {
		return errors.New("unsupported or incomplete memory manifest; existing data was preserved")
	}
	if len(s.state.Items) > s.limits.MaxTotalItems {
		return errors.New("memory manifest exceeds the configured limits; existing data was preserved")
	}
	perLibraryOwner := map[string]int{}
	for id, library := range s.state.Libraries {
		if id != library.ID || !ValidLibraryID(id) || !validID(library.OwnerID) || library.CreatedAt.IsZero() || library.UpdatedAt.Before(library.CreatedAt) {
			return errors.New("invalid persisted memory library")
		}
		if _, err := memoryLibraryText(library.Name, 1, 120); err != nil {
			return err
		}
		if _, err := memoryLibraryText(library.Description, 0, 240); err != nil {
			return err
		}
		perLibraryOwner[library.OwnerID]++
		if perLibraryOwner[library.OwnerID] > 200 {
			return errors.New("persisted memory library count exceeds the per-user limit")
		}
	}
	perScope := map[string]int{}
	for id, item := range s.state.Items {
		if item.ID != id || !validID(id) || !strings.HasPrefix(id, "mem_") {
			return errors.New("invalid persisted memory item id")
		}
		if ValidateScope(item.Scope, item.ProjectID, item.LibraryID) != nil || !ValidStatus(item.Status) {
			return errors.New("invalid persisted memory scope or status")
		}
		if !validID(item.OwnerID) || !validID(item.CreatedBy) || !validID(item.UpdatedBy) || item.SourceSessionID != "" && !validID(item.SourceSessionID) {
			return errors.New("invalid persisted memory ownership")
		}
		if _, err := memoryTitle(item.Title); err != nil {
			return errors.New("invalid persisted memory title")
		}
		if _, err := memorySummaryText(item.Summary); err != nil {
			return errors.New("invalid persisted memory summary")
		}
		if tags, err := NormalizeTags(item.Tags); err != nil || len(tags) != len(item.Tags) {
			return errors.New("invalid persisted memory tags")
		}
		if aliases, err := NormalizeAliases(item.Aliases); err != nil || !slices.Equal(aliases, item.Aliases) {
			return fmt.Errorf("invalid persisted aliases for memory item %q", id)
		}
		if err := ValidateSortOrder(item.SortOrder); err != nil {
			return fmt.Errorf("invalid persisted sort order for memory item %q: %w", id, err)
		}
		if err := validateMemoryAncestry(s.state.Items, item); err != nil {
			return fmt.Errorf("invalid persisted hierarchy for memory item %q: %w", id, err)
		}
		if item.Version < 1 || item.Size < 1 || item.Size > s.limits.MaxContentBytes || !validHash(item.Hash) || !validID(item.BlobID) || item.CreatedAt.IsZero() || item.UpdatedAt.IsZero() || item.UpdatedAt.Before(item.CreatedAt) {
			return errors.New("invalid persisted memory item metadata")
		}
		if len(item.History) > s.limits.MaxHistoryPerItem {
			return errors.New("persisted memory history exceeds the configured limit")
		}
		seen := map[int]bool{}
		for _, revision := range item.History {
			if revision.Version < 1 || revision.Version >= item.Version || seen[revision.Version] || revision.Size < 1 || revision.Size > s.limits.MaxContentBytes || !validHash(revision.Hash) || !validID(revision.BlobID) || revision.SavedAt.IsZero() || !validID(revision.UpdatedBy) {
				return errors.New("invalid persisted memory revision")
			}
			if _, err := memoryTitle(revision.Title); err != nil {
				return errors.New("invalid persisted memory revision title")
			}
			if tags, err := NormalizeTags(revision.Tags); err != nil || len(tags) != len(revision.Tags) {
				return errors.New("invalid persisted memory revision tags")
			}
			seen[revision.Version] = true
		}
		if item.Scope == "library" {
			if _, ok := s.state.Libraries[item.LibraryID]; !ok {
				return errors.New("persisted memory library is missing")
			}
		}
		perScope[memoryScopeKey(item.Scope, item.ProjectID, item.OwnerID, item.LibraryID)]++
	}
	for key, count := range perScope {
		if count > s.limits.MaxItemsPerScope {
			return fmt.Errorf("persisted memory scope %q exceeds the configured item limit", key)
		}
	}
	perUser := map[string]int{}
	for id, record := range s.state.Tokens {
		token := record.Token
		if token.ID != id || !validID(id) || !strings.HasPrefix(id, "memtok_") || !validID(record.OwnerID) || !validHash(record.Hash) || len(token.Prefix) != memoryTokenPrefixLength || !label(token.Name, 128) || token.CreatedAt.IsZero() {
			return errors.New("invalid persisted memory token")
		}
		if token.Mode != "read" && token.Mode != "write" {
			return errors.New("invalid persisted memory token mode")
		}
		if scopes, err := NormalizePATScopes(token.Scopes); err != nil || !slices.Equal(scopes, token.Scopes) {
			return errors.New("invalid persisted personal access token scopes")
		}
		seen := map[string]bool{}
		for _, projectID := range token.ProjectIDs {
			if !validID(projectID) || seen[projectID] {
				return errors.New("invalid persisted memory token scope allowlist")
			}
			seen[projectID] = true
		}
		if token.RevokedAt == nil {
			perUser[record.OwnerID]++
		}
	}
	for owner, count := range perUser {
		if count > s.limits.MaxTokensPerUser {
			return fmt.Errorf("persisted memory token count for %q exceeds the configured limit", owner)
		}
	}
	return nil
}

func memoryScopeKey(scope, projectID, ownerID string, libraryIDs ...string) string {
	if scope == "library" {
		return "library:" + LibraryID(libraryIDs)
	}
	if scope == "global" {
		// Global memory is private to its owning account, so the quota partition
		// must be per account instead of one shared "global" bucket.
		return "global:" + ownerID
	}
	return "project:" + projectID
}

// loadContent decrypts every current item body so the inverted index and the
// L1 search results stay consistent across restarts. In PostgreSQL mode all
// current item blobs are fetched in a single batched query (avoiding N+1 SQL).
func (s *memoryStore) loadContent() error {
	blobIDs := make([]string, 0, len(s.state.Items))
	for _, item := range s.state.Items {
		if item.BlobID != "" {
			blobIDs = append(blobIDs, item.BlobID)
		}
	}
	rawByID, err := s.readBlobsPG(blobIDs)
	if err != nil {
		return fmt.Errorf("read persisted memory content: %w", err)
	}
	n := s.cipher.NonceSize()
	for id, item := range s.state.Items {
		raw, ok := rawByID[item.BlobID]
		if !ok || int64(len(raw)) != s.encryptedSize(item.Size) || len(raw) < n {
			return errors.New("read persisted memory content: memory content is missing or incomplete")
		}
		content, err := s.cipher.Open(nil, raw[:n], raw[n:], []byte(item.BlobID))
		if err != nil || len(content) != item.Size || digest(content) != item.Hash {
			return errors.New("read persisted memory content: memory content authentication failed; restore the original owner secret and matching memory backup")
		}
		s.content[id] = string(content)
	}
	return nil
}

func (s *memoryStore) writeBlob(content []byte) (string, error) {
	id, err := newID("blob_")
	if err != nil {
		return "", err
	}
	nonce := make([]byte, s.cipher.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	data := s.cipher.Seal(nonce, nonce, content, []byte(id))
	if err := s.writeBlobPG(id, data); err != nil {
		return "", err
	}
	return id, nil
}

func (s *memoryStore) readBlob(id string, size int, hash string) ([]byte, error) {
	raw, err := s.readBlobPG(id)
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) != s.encryptedSize(size) {
		return nil, errors.New("memory content is missing or incomplete")
	}
	n := s.cipher.NonceSize()
	if len(raw) < n {
		return nil, errors.New("invalid memory ciphertext")
	}
	content, err := s.cipher.Open(nil, raw[:n], raw[n:], []byte(id))
	if err != nil || len(content) != size || digest(content) != hash {
		return nil, errors.New("memory content authentication failed; restore the original owner secret and matching memory backup")
	}
	return content, nil
}

func (s *memoryStore) removeBlob(id string) {
	if id == "" {
		return
	}
	s.removeBlobPG(id)
}

// removeUnreferenced deletes blobs whose last manifest reference was retired.
func (s *memoryStore) removeUnreferenced(ids ...string) {
	for _, id := range ids {
		if id == "" {
			continue
		}
		referenced := false
		for _, item := range s.state.Items {
			if item.BlobID == id {
				referenced = true
				break
			}
			for _, revision := range item.History {
				if revision.BlobID == id {
					referenced = true
					break
				}
			}
			if referenced {
				break
			}
		}
		if !referenced {
			s.removeBlob(id)
		}
	}
}

func cloneMemoryContent(original map[string]string) map[string]string {
	next := make(map[string]string, len(original)+1)
	for id, content := range original {
		next[id] = content
	}
	return next
}

func cloneMemoryState(original memoryState) memoryState {
	next := memoryState{Libraries: make(map[string]MemoryLibrary, len(original.Libraries)), Version: original.Version, Items: make(map[string]ItemRecord, len(original.Items)+1), Tokens: make(map[string]TokenRecord, len(original.Tokens)+1)}
	for id, library := range original.Libraries {
		next.Libraries[id] = library
	}
	for id, item := range original.Items {
		item.Aliases = slices.Clone(item.Aliases)
		if item.Tags != nil {
			item.Tags = append([]string(nil), item.Tags...)
		}
		if item.History != nil {
			item.History = append([]RevisionRecord(nil), item.History...)
		}
		next.Items[id] = item
	}
	for id, record := range original.Tokens {
		if record.Token.ProjectIDs != nil {
			record.Token.ProjectIDs = append([]string(nil), record.Token.ProjectIDs...)
		}
		next.Tokens[id] = record
	}
	return next
}

// pruneRevokedTokens bounds revoked credential tombstones so long-lived
// installations cannot permanently bloat the manifest with dead tokens.
func (s *memoryStore) pruneRevokedTokens(next *memoryState, ownerID string, now time.Time) {
	cutoff := now.Add(-memoryRevokedTokenRetention)
	for id, record := range next.Tokens {
		if record.OwnerID != ownerID || record.Token.RevokedAt == nil {
			continue
		}
		if record.Token.RevokedAt.Before(cutoff) {
			delete(next.Tokens, id)
		}
	}
	type entry struct {
		id        string
		revokedAt time.Time
	}
	revoked := []entry{}
	for id, record := range next.Tokens {
		if record.OwnerID == ownerID && record.Token.RevokedAt != nil {
			revoked = append(revoked, entry{id: id, revokedAt: *record.Token.RevokedAt})
		}
	}
	if len(revoked) <= memoryMaxRevokedPerUser {
		return
	}
	sort.Slice(revoked, func(i, j int) bool {
		if !revoked[i].revokedAt.Equal(revoked[j].revokedAt) {
			return revoked[i].revokedAt.Before(revoked[j].revokedAt)
		}
		return revoked[i].id < revoked[j].id
	})
	for _, candidate := range revoked[:len(revoked)-memoryMaxRevokedPerUser] {
		delete(next.Tokens, candidate.id)
	}
}

func (s *memoryStore) rebuildTokenIndex() {
	tokens := make(map[string]string, len(s.state.Tokens))
	for id, record := range s.state.Tokens {
		tokens[record.Hash] = id
	}
	s.tokensByHash = tokens
}

// touchToken records token usage in memory. Persisting it is deliberately
// optional and throttled so read-only token traffic never blocks on disk I/O.
func (s *memoryStore) touchToken(id string, now time.Time) {
	record, ok := s.state.Tokens[id]
	if !ok {
		return
	}
	stamp := now.UTC()
	record.Token.LastUsedAt = &stamp
	s.state.Tokens[id] = record
	s.touchDirty = true
}

func (s *memoryStore) flushTouched(now time.Time) {
	if !s.touchDirty || now.Sub(s.lastFlush) < time.Minute {
		return
	}
	if err := s.save(s.state, nil); err != nil {
		slog.Warn("persist memory token usage", "error", err)
		return
	}
	s.touchDirty = false
	s.lastFlush = now
}
