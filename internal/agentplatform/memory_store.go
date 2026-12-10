package agentplatform

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// memoryStore owns the private shared-memory domain. It mirrors the personal
// resource storage pattern (locked private directory, AES-GCM blobs, atomic
// manifest) but never touches the Controller state file or its schema.
type memoryStore struct {
	mu        sync.Mutex
	directory string
	lock      *os.File
	pg        *pgxpool.Pool
	pgShadow  *pgMemoryShadow
	cipher    cipher.AEAD
	limits    MemoryLimits
	state     memoryState
	// content caches the current Markdown body of every item; historical
	// revisions stay encrypted on disk and are decrypted on demand.
	content map[string]string
	index   *memorySearchIndex
	graph   *memoryGraphIndex
	// tokensByHash keeps authentication O(1) without scanning the manifest.
	tokensByHash map[string]string
	touchDirty   bool
	lastFlush    time.Time
	// syncDir syncs a directory after atomic rename on POSIX systems; tests may
	// override it to inject deterministic directory sync failures on any OS.
	syncDir func(path string) error
}

func defaultMemorySyncDir(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

func openMemoryStore(cfg Config) (*memoryStore, error) {
	return openMemoryStoreWithSync(cfg, defaultMemorySyncDir)
}

func openMemoryStoreWithSync(cfg Config, syncDir func(path string) error) (*memoryStore, error) {
	if syncDir == nil {
		syncDir = defaultMemorySyncDir
	}
	directory := cfg.MemoryDirectory
	if directory == "" {
		directory = cfg.StateFile + ".memories"
	}
	if !filepath.IsAbs(directory) {
		return nil, errors.New("AI_BUILDER_MEMORY_DIR must be an absolute, dedicated private directory")
	}
	blobDirectory := filepath.Join(directory, "blobs")
	for _, target := range []string{directory, blobDirectory} {
		if err := os.MkdirAll(target, 0700); err != nil {
			return nil, err
		}
		info, err := os.Lstat(target)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("memory storage must use real private directories, not links")
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
			return nil, errors.New("memory directory permissions must be 0700")
		}
	}
	lock, err := os.OpenFile(filepath.Join(directory, "memories.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := lockFile(lock); err != nil {
		lock.Close()
		return nil, fmt.Errorf("shared memory already owned by another controller: %w", err)
	}
	success := false
	defer func() {
		if !success {
			lock.Close()
		}
	}()
	aead, err := resolveDomainAEAD(cfg, "ai-builder-memories-v1:")
	if err != nil {
		return nil, err
	}
	now := time.Now
	if cfg.Now != nil {
		now = cfg.Now
	}
	store := &memoryStore{
		directory:    directory,
		lock:         lock,
		pg:           cfg.pgPool,
		cipher:       aead,
		limits:       defaultMemoryLimits(),
		state:        emptyMemoryState(),
		content:      map[string]string{},
		index:        newMemorySearchIndex(),
		tokensByHash: map[string]string{},
		lastFlush:    now(),
		syncDir:      syncDir,
	}
	manifest := filepath.Join(directory, "manifest.json")
	migrated := false
	manifestSynced := false
	loadLegacyFile := func() (memoryState, []byte, bool, error) {
		info, err := os.Lstat(manifest)
		if errors.Is(err, os.ErrNotExist) {
			return store.state, nil, false, nil
		}
		if err != nil {
			return memoryState{}, nil, false, err
		}
		if !info.Mode().IsRegular() || info.Size() > maxMemoryManifest || runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
			return memoryState{}, nil, false, errors.New("memory manifest must be a private regular file at most 32MiB")
		}
		raw, err := os.ReadFile(manifest)
		if err != nil {
			return memoryState{}, nil, false, err
		}
		var header struct {
			Version int `json:"version"`
		}
		if err := json.Unmarshal(raw, &header); err != nil {
			return memoryState{}, nil, false, fmt.Errorf("invalid memory manifest; existing data was preserved: %w", err)
		}
		switch header.Version {
		case memoryManifestVersion:
			if err := strictDecode(raw, &store.state); err != nil {
				return memoryState{}, nil, false, fmt.Errorf("invalid memory manifest; existing data was preserved: %w", err)
			}
		case 1:
			var v1 struct {
				Version int                          `json:"version"`
				Items   map[string]memoryItemRecord  `json:"items"`
				Tokens  map[string]memoryTokenRecord `json:"tokens"`
				Replays map[string]json.RawMessage   `json:"replays"`
			}
			if err := strictDecode(raw, &v1); err != nil {
				return memoryState{}, nil, false, fmt.Errorf("invalid v1 memory manifest; existing data was preserved: %w", err)
			}
			if v1.Items == nil || v1.Tokens == nil {
				return memoryState{}, nil, false, errors.New("incomplete v1 memory manifest; existing data was preserved")
			}
			sanitizedBackup, err := json.Marshal(struct {
				Version int                          `json:"version"`
				Items   map[string]memoryItemRecord  `json:"items"`
				Tokens  map[string]memoryTokenRecord `json:"tokens"`
				Replays map[string]memoryReplay      `json:"replays"`
			}{
				Version: 1,
				Items:   v1.Items,
				Tokens:  v1.Tokens,
				Replays: map[string]memoryReplay{},
			})
			if err != nil {
				return memoryState{}, nil, false, fmt.Errorf("encode sanitized v1 backup: %w", err)
			}
			backupName := fmt.Sprintf("manifest.v1-%s.bak.enc", digest(raw)[:16])
			backupPath := filepath.Join(directory, backupName)
			if _, statErr := os.Lstat(backupPath); errors.Is(statErr, os.ErrNotExist) {
				nonce := make([]byte, store.cipher.NonceSize())
				if _, err := rand.Read(nonce); err != nil {
					return memoryState{}, nil, false, fmt.Errorf("encrypt v1 backup nonce: %w", err)
				}
				sealedBackup := store.cipher.Seal(nonce, nonce, sanitizedBackup, []byte(backupName))
				if err := memoryAtomicWrite(directory, backupPath, sealedBackup); err != nil {
					return memoryState{}, nil, false, fmt.Errorf("backup v1 memory manifest before migration: %w", err)
				}
				if err := store.syncDirectory(directory); err != nil {
					return memoryState{}, nil, false, fmt.Errorf("sync v1 memory manifest backup before migration: %w", err)
				}
			}
			store.state = memoryState{
				Version:   memoryManifestVersion,
				Libraries: map[string]MemoryLibrary{},
				Items:     v1.Items,
				Tokens:    v1.Tokens,
				Replays:   map[string]memoryReplay{},
			}
			migrated = true
		default:
			return memoryState{}, nil, false, fmt.Errorf("unsupported memory manifest version %d; existing data was preserved", header.Version)
		}
		if store.state.Libraries == nil {
			store.state.Libraries = map[string]MemoryLibrary{}
		}
		for id, item := range store.state.Items {
			if item.Status == "draft" {
				item.Status = "archived"
				store.state.Items[id] = item
			}
		}
		for id, record := range store.state.Tokens {
			normalizeLegacyMemoryToken(&record.Token)
			store.state.Tokens[id] = record
		}
		if err := store.validate(); err != nil {
			return memoryState{}, nil, false, err
		}
		return store.state, raw, true, nil
	}

	if cfg.pgPool != nil {
		if err := store.loadOrMigratePG(cfg.pgPool, loadLegacyFile); err != nil {
			return nil, err
		}
		manifestSynced = true
	} else {
		_, _, hasFile, err := loadLegacyFile()
		if err != nil {
			return nil, err
		}
		if !hasFile {
			synced, saveErr := store.save(store.state, store.content, true)
			if saveErr != nil {
				return nil, saveErr
			}
			manifestSynced = synced
		}
	}
	pruned := store.pruneReplays(now())
	if migrated || pruned {
		synced, saveErr := store.save(store.state, store.content, true)
		if saveErr != nil {
			return nil, saveErr
		}
		manifestSynced = synced
	}
	if err := store.loadContent(); err != nil {
		return nil, err
	}
	if cfg.pgPool == nil {
		if !manifestSynced {
			if err := store.syncDirectory(directory); err != nil {
				slog.Error("memory manifest directory sync failed on startup; skipping unreferenced blob GC until a durable sync succeeds", "error", err)
			} else {
				manifestSynced = true
			}
		}
		if err := store.recoverFiles(manifestSynced); err != nil {
			return nil, err
		}
	} else {
		if err := store.gcOrphanBlobsPG(); err != nil {
			slog.Warn("memory PG orphan blob GC failed on startup", "error", err)
		}
	}
	store.reindexAll()
	store.rebuildTokenIndex()
	success = true
	return store, nil
}

func (s *memoryStore) close() error { return s.lock.Close() }

func (s *memoryStore) blobPath(id string) string {
	return filepath.Join(s.directory, "blobs", id+".bin")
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
	if s.state.Version != memoryManifestVersion || s.state.Items == nil || s.state.Tokens == nil || s.state.Replays == nil {
		return errors.New("unsupported or incomplete memory manifest; existing data was preserved")
	}
	if len(s.state.Items) > s.limits.MaxTotalItems || len(s.state.Replays) > memoryMaxControlReplays {
		return errors.New("memory manifest exceeds the configured limits; existing data was preserved")
	}
	perLibraryOwner := map[string]int{}
	for id, library := range s.state.Libraries {
		if id != library.ID || !validMemoryLibraryID(id) || !safeID(library.OwnerID) || library.CreatedAt.IsZero() || library.UpdatedAt.Before(library.CreatedAt) {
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
		if item.ID != id || !safeID(id) || !strings.HasPrefix(id, "mem_") {
			return errors.New("invalid persisted memory item id")
		}
		if memoryScope(item.Scope, item.ProjectID, item.LibraryID) != nil || !memoryStatus(item.Status) {
			return errors.New("invalid persisted memory scope or status")
		}
		if !safeID(item.OwnerID) || !safeID(item.CreatedBy) || !safeID(item.UpdatedBy) || item.SourceSessionID != "" && !safeID(item.SourceSessionID) {
			return errors.New("invalid persisted memory ownership")
		}
		if _, err := memoryTitle(item.Title); err != nil {
			return errors.New("invalid persisted memory title")
		}
		if _, err := memorySummaryText(item.Summary); err != nil {
			return errors.New("invalid persisted memory summary")
		}
		if tags, err := memoryTags(item.Tags); err != nil || len(tags) != len(item.Tags) {
			return errors.New("invalid persisted memory tags")
		}
		if aliases, err := memoryAliases(item.Aliases); err != nil || !slices.Equal(aliases, item.Aliases) {
			return fmt.Errorf("invalid persisted aliases for memory item %q", id)
		}
		if err := validateMemorySortOrder(item.SortOrder); err != nil {
			return fmt.Errorf("invalid persisted sort order for memory item %q: %w", id, err)
		}
		if err := validateMemoryAncestry(s.state.Items, item); err != nil {
			return fmt.Errorf("invalid persisted hierarchy for memory item %q: %w", id, err)
		}
		if item.Version < 1 || item.Size < 1 || item.Size > s.limits.MaxContentBytes || !validHash(item.Hash) || !safeID(item.BlobID) || item.CreatedAt.IsZero() || item.UpdatedAt.IsZero() || item.UpdatedAt.Before(item.CreatedAt) {
			return errors.New("invalid persisted memory item metadata")
		}
		if len(item.History) > s.limits.MaxHistoryPerItem {
			return errors.New("persisted memory history exceeds the configured limit")
		}
		seen := map[int]bool{}
		for _, revision := range item.History {
			if revision.Version < 1 || revision.Version >= item.Version || seen[revision.Version] || revision.Size < 1 || revision.Size > s.limits.MaxContentBytes || !validHash(revision.Hash) || !safeID(revision.BlobID) || revision.SavedAt.IsZero() || !safeID(revision.UpdatedBy) {
				return errors.New("invalid persisted memory revision")
			}
			if _, err := memoryTitle(revision.Title); err != nil {
				return errors.New("invalid persisted memory revision title")
			}
			if tags, err := memoryTags(revision.Tags); err != nil || len(tags) != len(revision.Tags) {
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
		if token.ID != id || !safeID(id) || !strings.HasPrefix(id, "memtok_") || !safeID(record.OwnerID) || !validHash(record.Hash) || len(token.Prefix) != memoryTokenPrefixLength || !label(token.Name, 128) || token.CreatedAt.IsZero() {
			return errors.New("invalid persisted memory token")
		}
		if token.Mode != "read" && token.Mode != "write" {
			return errors.New("invalid persisted memory token mode")
		}
		if scopes, err := normalizePATScopes(token.Scopes); err != nil || !slices.Equal(scopes, token.Scopes) {
			return errors.New("invalid persisted personal access token scopes")
		}
		seen := map[string]bool{}
		for _, projectID := range token.ProjectIDs {
			if !safeID(projectID) || seen[projectID] {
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
	for key, replay := range s.state.Replays {
		if !safeID(replay.OwnerID) || !strings.HasPrefix(key, replay.ActorKey+":") || !memoryReplayAction(replay.Action) || !validHash(replay.Hash) || replay.Status < 200 || replay.Status > 299 || len(replay.SealedBody) <= s.cipher.NonceSize()+s.cipher.Overhead() || replay.Expires.IsZero() {
			return errors.New("invalid persisted memory idempotency record")
		}
		if !strings.HasPrefix(replay.ActorKey, "cookie:"+replay.OwnerID) && !strings.HasPrefix(replay.ActorKey, "token:") {
			return errors.New("invalid persisted memory idempotency credential scope")
		}
	}
	return nil
}

func memoryReplayAction(action string) bool {
	switch action {
	case memoryActionLibraryCreate, memoryActionLibraryUpdate, memoryActionLibraryDelete, memoryActionItemCreate, memoryActionItemUpdate, memoryActionItemRestore, memoryActionItemArchive, memoryActionItemDelete, memoryActionTokenCreate, memoryActionTokenRevoke:
		return true
	}
	return false
}

func memoryScopeKey(scope, projectID, ownerID string, libraryIDs ...string) string {
	if scope == "library" {
		return "library:" + memoryLibraryID(libraryIDs)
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
	if s.pg != nil {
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
	for id, item := range s.state.Items {
		content, err := s.readBlob(item.BlobID, item.Size, item.Hash)
		if err != nil {
			return fmt.Errorf("read persisted memory content: %w", err)
		}
		s.content[id] = string(content)
	}
	return nil
}

// recoverFiles removes leftover temp files unconditionally and reclaims
// unreferenced blob files only when pruneBlobs is true (after the manifest
// directory has been durably synced).
func (s *memoryStore) recoverFiles(pruneBlobs bool) error {
	referenced := map[string]bool{}
	for _, item := range s.state.Items {
		referenced[item.BlobID+".bin"] = true
		for _, revision := range item.History {
			referenced[revision.BlobID+".bin"] = true
		}
	}
	for _, dir := range []string{s.directory, filepath.Join(s.directory, "blobs")} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			name := entry.Name()
			owned := strings.HasPrefix(name, ".memories-") || (pruneBlobs && dir != s.directory && strings.HasSuffix(name, ".bin") && safeID(strings.TrimSuffix(name, ".bin")) && !referenced[name])
			if !owned {
				continue
			}
			if !entry.Type().IsRegular() {
				return errors.New("unexpected linked/directory temporary memory entry; inspect the private data directory")
			}
			if err := os.Remove(filepath.Join(dir, name)); err != nil {
				return fmt.Errorf("recover uncommitted memory blob: %w", err)
			}
		}
	}
	return nil
}

func (s *memoryStore) syncDirectory(path string) error {
	if s.syncDir != nil {
		return s.syncDir(path)
	}
	return defaultMemorySyncDir(path)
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
	if s.pg != nil {
		if err := s.writeBlobPG(id, data); err != nil {
			return "", err
		}
		return id, nil
	}
	blobDir := filepath.Join(s.directory, "blobs")
	if err := memoryAtomicWrite(blobDir, s.blobPath(id), data); err != nil {
		return "", err
	}
	if err := s.syncDirectory(blobDir); err != nil {
		// This blob is not referenced by any manifest yet; remove it immediately
		// so repeated directory-sync failures cannot leak orphaned files on disk.
		s.removeBlob(id)
		return "", err
	}
	return id, nil
}

func (s *memoryStore) readBlob(id string, size int, hash string) ([]byte, error) {
	var raw []byte
	var err error
	if s.pg != nil {
		raw, err = s.readBlobPG(id)
		if err != nil {
			return nil, err
		}
		if int64(len(raw)) != s.encryptedSize(size) {
			return nil, errors.New("memory content is missing or incomplete")
		}
	} else {
		path := s.blobPath(id)
		info, statErr := os.Lstat(path)
		if statErr != nil || !info.Mode().IsRegular() || info.Size() != s.encryptedSize(size) {
			return nil, errors.New("memory content is missing or incomplete")
		}
		raw, err = os.ReadFile(path)
		if err != nil {
			return nil, err
		}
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
	if s.pg != nil {
		s.removeBlobPG(id)
		return
	}
	if err := os.Remove(s.blobPath(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
		slog.Warn("memory blob cleanup pending; restart will retry", "error", err)
	}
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

func memoryAtomicWrite(directory, target string, data []byte) error {
	file, err := os.CreateTemp(directory, ".memories-*")
	if err != nil {
		return err
	}
	name := file.Name()
	defer os.Remove(name)
	if err := file.Chmod(0600); err != nil {
		file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(name, target)
}

// save atomically commits a new manifest and reports whether the containing
// directory was also durably synced. The rename inside memoryAtomicWrite is the
// commit point: only failures before it leave the previous state intact. When a
// post-rename directory sync fails, save returns (false, nil) so callers keep
// retired blobs on disk until a future sync or restart recovery runs.
func (s *memoryStore) save(next memoryState, content map[string]string, control bool) (bool, error) {
	if s.pg != nil {
		return s.savePG(next, content)
	}
	manifestLimit := memoryOrdinaryManifestMax
	if control {
		manifestLimit = maxMemoryManifest
	}
	raw, err := json.Marshal(next)
	if err != nil {
		return false, err
	}
	if len(raw) > manifestLimit && control {
		// Control operations (token revocation / permanent deletion) must never be
		// blocked by replay history; evict oldest receipts until within the hard
		// manifest ceiling.
		s.evictReplaysToFitManifest(&next, manifestLimit)
		raw, err = json.Marshal(next)
		if err != nil {
			return false, err
		}
	}
	if len(raw) > manifestLimit {
		return false, problem(507, "MEMORY_QUOTA", "Shared memory metadata is full; archive or permanently delete unused items.")
	}
	if err := memoryAtomicWrite(s.directory, filepath.Join(s.directory, "manifest.json"), raw); err != nil {
		return false, err
	}
	// Commit point reached: the on-disk manifest now describes next.
	previous := s.state
	s.state = next
	if content != nil {
		s.content = content
	}
	s.reindex(previous, next)
	s.rebuildTokenIndex()
	if err := s.syncDirectory(s.directory); err != nil {
		slog.Error("memory manifest committed but its directory sync failed; retired blobs stay until restart", "error", err)
		return false, nil
	}
	return true, nil
}

func (s *memoryStore) evictReplaysToFitManifest(next *memoryState, maxBytes int) {
	type candidate struct {
		key     string
		control bool
		expires time.Time
	}
	entries := make([]candidate, 0, len(next.Replays))
	for key, replay := range next.Replays {
		entries = append(entries, candidate{key: key, control: memoryControlAction(replay.Action), expires: replay.Expires})
	}
	// Drop ordinary receipts before control receipts, oldest expiry first.
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].control != entries[j].control {
			return !entries[i].control
		}
		if !entries[i].expires.Equal(entries[j].expires) {
			return entries[i].expires.Before(entries[j].expires)
		}
		return entries[i].key < entries[j].key
	})
	for _, entry := range entries {
		delete(next.Replays, entry.key)
		raw, err := json.Marshal(next)
		if err == nil && len(raw) <= maxBytes {
			return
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
	next := memoryState{Libraries: make(map[string]MemoryLibrary, len(original.Libraries)), Version: original.Version, Items: make(map[string]memoryItemRecord, len(original.Items)+1), Tokens: make(map[string]memoryTokenRecord, len(original.Tokens)+1), Replays: make(map[string]memoryReplay, len(original.Replays)+1)}
	for id, library := range original.Libraries {
		next.Libraries[id] = library
	}
	for id, item := range original.Items {
		item.Aliases = slices.Clone(item.Aliases)
		if item.Tags != nil {
			item.Tags = append([]string(nil), item.Tags...)
		}
		if item.History != nil {
			item.History = append([]memoryRevisionRecord(nil), item.History...)
		}
		next.Items[id] = item
	}
	for id, record := range original.Tokens {
		if record.Token.ProjectIDs != nil {
			record.Token.ProjectIDs = append([]string(nil), record.Token.ProjectIDs...)
		}
		next.Tokens[id] = record
	}
	for id, replay := range original.Replays {
		next.Replays[id] = replay
	}
	return next
}

func (s *memoryStore) pruneReplays(now time.Time) bool {
	changed := false
	for key, replay := range s.state.Replays {
		if !now.Before(replay.Expires) {
			delete(s.state.Replays, key)
			changed = true
		}
	}
	return changed
}

// reserveReplayCapacity makes room for one new receipt (accounting for its
// sealed byte size) without ever letting ordinary traffic exhaust the manifest
// or block administrative cleanup. Expired receipts are dropped first, then the
// requesting account's ordinary receipts and the global ordinary byte budget are
// bounded; administrative actions may also evict oldest control receipts if the
// control reserve itself is full.
func (s *memoryStore) reserveReplayCapacity(next *memoryState, ownerID string, control bool, incomingBytes int, now time.Time) error {
	for key, replay := range next.Replays {
		if !now.Before(replay.Expires) {
			delete(next.Replays, key)
		}
	}
	controlCount := 0
	for _, replay := range next.Replays {
		if memoryControlAction(replay.Action) {
			controlCount++
		}
	}
	if !control {
		perUserBytes := memoryMaxReplayBytesPerUser - incomingBytes
		if perUserBytes < 0 {
			perUserBytes = 0
		}
		s.evictOrdinaryReplays(next, ownerID, memoryMaxReplaysPerUser-1, perUserBytes)
		globalBytes := memoryMaxGlobalReplayBytes - incomingBytes
		if globalBytes < 0 {
			globalBytes = 0
		}
		maxOrdinary := memoryMaxReplays - 1 - controlCount
		if maxOrdinary < 0 {
			maxOrdinary = 0
		}
		s.evictGlobalOrdinaryReplays(next, maxOrdinary, globalBytes)
		if len(next.Replays) >= memoryMaxReplays {
			return problem(507, "MEMORY_QUOTA", "Shared memory retry history is full; wait for expired receipts.")
		}
		return nil
	}
	// Control actions (revoke / permanent delete) always carve out room: evict
	// oldest ordinary receipts first, then oldest control receipts if needed.
	maxOrdinary := memoryMaxControlReplays - 1 - controlCount
	if maxOrdinary < 0 {
		maxOrdinary = 0
	}
	s.evictGlobalOrdinaryReplays(next, maxOrdinary, memoryMaxGlobalReplayBytes)
	if controlCount >= memoryMaxControlReplayCap || len(next.Replays) >= memoryMaxControlReplays {
		type entry struct {
			key     string
			expires time.Time
		}
		controls := make([]entry, 0, controlCount)
		for key, replay := range next.Replays {
			if memoryControlAction(replay.Action) {
				controls = append(controls, entry{key: key, expires: replay.Expires})
			}
		}
		sort.Slice(controls, func(i, j int) bool {
			if !controls[i].expires.Equal(controls[j].expires) {
				return controls[i].expires.Before(controls[j].expires)
			}
			return controls[i].key < controls[j].key
		})
		for _, candidate := range controls {
			if controlCount < memoryMaxControlReplayCap && len(next.Replays) < memoryMaxControlReplays {
				break
			}
			delete(next.Replays, candidate.key)
			controlCount--
		}
	}
	return nil
}

func (s *memoryStore) evictGlobalOrdinaryReplays(next *memoryState, maxCount, maxBytes int) {
	type entry struct {
		key     string
		expires time.Time
		size    int
	}
	entries := []entry{}
	bytesUsed := 0
	for key, replay := range next.Replays {
		if memoryControlAction(replay.Action) {
			continue
		}
		sz := len(replay.SealedBody) + len(replay.Hash)
		entries = append(entries, entry{key: key, expires: replay.Expires, size: sz})
		bytesUsed += sz
	}
	if len(entries) <= maxCount && bytesUsed <= maxBytes {
		return
	}
	sort.Slice(entries, func(i, j int) bool {
		if !entries[i].expires.Equal(entries[j].expires) {
			return entries[i].expires.Before(entries[j].expires)
		}
		return entries[i].key < entries[j].key
	})
	remaining := len(entries)
	for _, candidate := range entries {
		if remaining <= maxCount && bytesUsed <= maxBytes {
			return
		}
		delete(next.Replays, candidate.key)
		bytesUsed -= candidate.size
		remaining--
	}
}

// evictOrdinaryReplays enforces the per-account bound on non-administrative
// receipts, oldest expiry first.
func (s *memoryStore) evictOrdinaryReplays(next *memoryState, ownerID string, maxCount, maxBytes int) {
	type entry struct {
		key     string
		expires time.Time
	}
	entries := []entry{}
	bytesUsed := 0
	for key, replay := range next.Replays {
		if replay.OwnerID != ownerID || memoryControlAction(replay.Action) {
			continue
		}
		entries = append(entries, entry{key: key, expires: replay.Expires})
		bytesUsed += len(replay.SealedBody) + len(replay.Hash)
	}
	if len(entries) <= maxCount && bytesUsed <= maxBytes {
		return
	}
	sort.Slice(entries, func(i, j int) bool {
		if !entries[i].expires.Equal(entries[j].expires) {
			return entries[i].expires.Before(entries[j].expires)
		}
		return entries[i].key < entries[j].key
	})
	for _, candidate := range entries {
		if len(entries) <= maxCount && bytesUsed <= maxBytes {
			return
		}
		bytesUsed -= len(next.Replays[candidate.key].SealedBody) + len(next.Replays[candidate.key].Hash)
		delete(next.Replays, candidate.key)
		entries = entries[1:]
	}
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
		for key, replay := range next.Replays {
			if replay.TokenID == candidate.id {
				delete(next.Replays, key)
			}
		}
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
	if _, err := s.save(s.state, nil, false); err != nil {
		slog.Warn("persist memory token usage", "error", err)
		return
	}
	s.touchDirty = false
	s.lastFlush = now
}
