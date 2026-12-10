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
	"strings"
	"sync"

	"github.com/jackc/pgx/v5/pgxpool"
)

type resourceStore struct {
	mu        sync.Mutex
	directory string
	lock      *os.File
	pg        *pgxpool.Pool
	pgShadow  *pgResourceShadow
	cipher    cipher.AEAD
	state     resourceState
	limits    resourceLimits
	readSlots chan struct{}
}

func openResourceStore(cfg Config) (*resourceStore, error) {
	limits, err := resourceSettings(cfg)
	if err != nil {
		return nil, err
	}
	directory := cfg.ResourceDirectory
	if directory == "" {
		directory = cfg.StateFile + ".resources"
	}
	if !filepath.IsAbs(directory) {
		return nil, errors.New("AI_BUILDER_RESOURCE_DIR must be an absolute, dedicated private directory")
	}
	for _, target := range []string{directory, filepath.Join(directory, "blobs")} {
		if err := os.MkdirAll(target, 0700); err != nil {
			return nil, err
		}
		info, err := os.Lstat(target)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("resource storage must use real private directories, not links")
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
			return nil, errors.New("resource directory permissions must be 0700")
		}
	}
	lock, err := os.OpenFile(filepath.Join(directory, "resources.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := lockFile(lock); err != nil {
		lock.Close()
		return nil, fmt.Errorf("personal resources already owned by another controller: %w", err)
	}
	success := false
	defer func() {
		if !success {
			lock.Close()
		}
	}()
	aead, err := resolveDomainAEAD(cfg, "ai-builder-personal-resources-v1:")
	if err != nil {
		return nil, err
	}
	store := &resourceStore{directory: directory, lock: lock, pg: cfg.pgPool, cipher: aead, limits: limits, readSlots: make(chan struct{}, 2), state: resourceState{AccountPools: map[string]AccountPool{}, AccountHealth: map[string]AccountHealthState{}, Version: 1, Records: map[string]personalResource{}, Replays: map[string]resourceReplay{}}}
	manifest := filepath.Join(directory, "manifest.json")
	loadLegacyFile := func() (resourceState, []byte, bool, error) {
		info, err := os.Lstat(manifest)
		if errors.Is(err, os.ErrNotExist) {
			return store.state, nil, false, nil
		}
		if err != nil {
			return resourceState{}, nil, false, err
		}
		if !info.Mode().IsRegular() || info.Size() > maxResourceManifest || runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
			return resourceState{}, nil, false, errors.New("resource manifest must be a private regular file at most 16MiB")
		}
		raw, err := os.ReadFile(manifest)
		if err != nil {
			return resourceState{}, nil, false, err
		}
		if err := strictDecode(raw, &store.state); err != nil {
			return resourceState{}, nil, false, fmt.Errorf("invalid resource manifest; existing data was preserved: %w", err)
		}
		// Validate against legacy on-disk blobs prior to PG import.
		savedPG := store.pg
		store.pg = nil
		valErr := store.validate()
		store.pg = savedPG
		if valErr != nil {
			return resourceState{}, nil, false, valErr
		}
		return store.state, raw, true, nil
	}
	if cfg.pgPool != nil {
		if err := store.loadOrMigratePG(cfg.pgPool, loadLegacyFile); err != nil {
			return nil, err
		}
		if err := store.gcOrphanBlobsPG(); err != nil {
			slog.Warn("resource PG orphan blob GC failed on startup", "error", err)
		}
	} else {
		_, _, hasFile, err := loadLegacyFile()
		if err != nil {
			return nil, err
		}
		if !hasFile {
			if err := store.save(store.state); err != nil {
				return nil, err
			}
		}
		if err := store.recoverFiles(); err != nil {
			return nil, err
		}
	}
	success = true
	return store, nil
}

func (s *resourceStore) validate() error {
	if s.state.AccountPools == nil {
		s.state.AccountPools = map[string]AccountPool{}
	}
	if s.state.AccountHealth == nil {
		s.state.AccountHealth = map[string]AccountHealthState{}
	}
	counts := map[string]int{}
	for id, pool := range s.state.AccountPools {
		counts[pool.OwnerID]++
		if id != pool.ID || !safeID(id) || !safeID(pool.OwnerID) || pool.Version < 1 || pool.RoundRobinCursor < 0 || pool.CreatedAt.IsZero() || pool.UpdatedAt.Before(pool.CreatedAt) || counts[pool.OwnerID] > 256 {
			return errors.New("invalid persisted account pool")
		}
		if err := validateAccountPool(s.state, pool); err != nil {
			return fmt.Errorf("invalid persisted account pool: %w", err)
		}
	}
	for id, h := range s.state.AccountHealth {
		account := s.state.Records[id]
		if account.Kind != "subscription_account" || h.Status != "healthy" && h.Status != "cooldown" && h.Status != "auth_invalid" || h.Status == "cooldown" && h.CooldownUntil == nil || h.LastFailureKind != "" && h.LastFailureKind != "quota_exhausted" && h.LastFailureKind != "auth_required" || !bounded(h.LastFailureError, 512) {
			return errors.New("invalid persisted account health")
		}
	}

	if err := s.validateConfigurationVariables(); err != nil {
		return err
	}
	for owner, keys := range s.state.SeededIntegrations {
		if !safeID(owner) {
			return errors.New("invalid seeded integration owner")
		}
		seen := map[string]bool{}
		for _, key := range keys {
			if (key != "ai-builder-memory-mcp" && key != "ai-builder-memory-skill" && key != "ai-builder-skill" && key != "ai-builder-memory-token") || seen[key] {
				return errors.New("seeded integration keys must be valid and unique per owner")
			}
			seen[key] = true
		}
	}
	if len(s.state.ModelPins) > 10000 {
		return errors.New("too many personal model-pin preference records")
	}
	for owner, preferences := range s.state.ModelPins {
		if !safeID(owner) || validateModelPins(preferences) != nil || preferences.Version < 1 || preferences.UpdatedAt == nil {
			return errors.New("invalid personal model-pin preferences")
		}
	}
	if s.state.Version != 1 || s.state.Records == nil || s.state.Replays == nil || len(s.state.Records) > maximumResources || len(s.state.Replays) > maximumResourceReplays {
		return errors.New("unsupported or incomplete resource manifest; existing data was preserved")
	}
	var pgBlobSizes map[string]int64
	if s.pg != nil {
		var err error
		pgBlobSizes, err = s.blobSizesPG()
		if err != nil {
			return fmt.Errorf("inspect PostgreSQL resource blobs: %w", err)
		}
	}
	integrations := map[string]bool{}
	for id, record := range s.state.Records {
		if record.ID != id || !safeID(id) || !safeID(record.OwnerID) || record.StorageBinding == nil && (!safeID(record.BlobID) || !validHash(record.Hash)) || record.Size < 0 || record.Version < 1 || record.CreatedAt.IsZero() || record.UpdatedAt.IsZero() || record.UpdatedAt.Before(record.CreatedAt) || record.SessionID != "" && !safeID(record.SessionID) {
			return errors.New("invalid resource record; existing data was preserved")
		}
		if binding := record.StorageBinding; binding != nil {
			p, err := storagePath(binding.Path)
			if err != nil || p != binding.Path || !safeID(binding.VolumeID) || !isCloudSkillRecord(record) || record.BlobID != "" ||
				!label(record.Name, 128) || !validCloudSkillSlug(record.SkillSlug) || record.ProjectID != "" && !safeID(record.ProjectID) {
				return errors.New("invalid persisted cloud skill storage binding")
			}
			continue
		}
		if record.Kind == "asset" {
			if !resourceFilename(record.Name) || record.Size > 64<<20 || record.MediaType == "" || record.ProjectID != "" && !safeID(record.ProjectID) {
				return errors.New("invalid persisted asset")
			}
		} else if record.Kind == "device_resource" || record.Kind == "credential" || record.Kind == "subscription_account" {
			if err := validateInventoryMetadata(record); err != nil {
				return fmt.Errorf("invalid persisted private resource: %w", err)
			}
		} else {
			maxSize := int64(1 << 20)
			if record.SkillBundle && record.Kind == "skill" {
				maxSize = maxCloudSkillArchiveBytes
			}
			if !validConfigurationKind(record.Kind) || !label(record.Name, 128) || !resourceFilename(record.Filename) ||
				!validConfigurationCategory(configurationCategory(record), record.Kind) || !validConfigurationIntegration(record) || record.Size > maxSize ||
				record.ProjectID != "" && (record.Kind != "skill" || !safeID(record.ProjectID)) {
				return errors.New("invalid persisted configuration")
			}
		}
		if record.IntegrationKey != "" {
			key := record.OwnerID + ":" + record.IntegrationKey
			if integrations[key] || !validConfigurationKind(record.Kind) {
				return errors.New("duplicate or invalid integration configuration")
			}
			integrations[key] = true
		}
		expectedSize := record.Size + int64(s.cipher.NonceSize()+s.cipher.Overhead())
		if s.pg != nil {
			if sz, ok := pgBlobSizes[record.BlobID]; !ok || sz != expectedSize {
				return errors.New("a referenced resource blob is missing or incomplete; restore a consistent resource backup")
			}
		} else {
			info, err := os.Lstat(s.blobPath(record.BlobID))
			if err != nil || !info.Mode().IsRegular() || info.Size() != expectedSize {
				return errors.New("a referenced resource blob is missing or incomplete; restore a consistent resource backup")
			}
		}
	}
	for _, record := range s.state.Records {
		if record.Kind == "device_resource" && record.Connection.CredentialID != "" {
			credential, ok := s.state.Records[record.Connection.CredentialID]
			if !ok || credential.Kind != "credential" || credential.OwnerID != record.OwnerID {
				return errors.New("invalid persisted device credential reference")
			}
		}
	}
	for key, replay := range s.state.Replays {
		skillKey, skillReplay := strings.CutPrefix(key, cloudSkillReplayPrefix(replay.OwnerID))
		if skillReplay {
			if !validUUID(skillKey) || replay.AssetOwnerID != "" || replay.ProjectID != "" && !safeID(replay.ProjectID) {
				return errors.New("invalid persisted cloud skill receipt")
			}
		} else if !strings.HasPrefix(key, replay.OwnerID+":") ||
			(replay.ProjectID == "") != (replay.AssetOwnerID == "") ||
			replay.ProjectID != "" && (!safeID(replay.ProjectID) || !safeID(replay.AssetOwnerID)) {
			return errors.New("invalid persisted resource receipt key or project scope")
		}
		if !safeID(replay.OwnerID) || !validHash(replay.Hash) || replay.Status < 200 || replay.Status > 299 || !json.Valid(replay.Body) || replay.Expires.IsZero() {
			return errors.New("invalid resource idempotency record")
		}
	}
	return nil
}

func (s *resourceStore) blobPath(id string) string {
	return filepath.Join(s.directory, "blobs", id+".bin")
}

func (s *resourceStore) recoverFiles() error {
	referenced := map[string]bool{}
	for _, set := range s.state.ConfigVariables {
		if set.SecretBlobID != "" {
			referenced[set.SecretBlobID+".bin"] = true
		}
	}
	for _, record := range s.state.Records {
		referenced[record.BlobID+".bin"] = true
	}
	for _, dir := range []string{s.directory, filepath.Join(s.directory, "blobs")} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			name := entry.Name()
			owned := strings.HasPrefix(name, ".resource-") || dir != s.directory && strings.HasSuffix(name, ".bin") && safeID(strings.TrimSuffix(name, ".bin")) && !referenced[name]
			if !owned {
				continue
			}
			if !entry.Type().IsRegular() {
				return errors.New("unexpected linked/directory temporary resource entry; inspect the private data directory")
			}
			if err := os.Remove(filepath.Join(dir, name)); err != nil {
				return fmt.Errorf("recover uncommitted resource blob: %w", err)
			}
		}
	}
	return nil
}

func (s *resourceStore) writeBlob(id string, content []byte) error {
	nonce := make([]byte, s.cipher.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	data := s.cipher.Seal(nonce, nonce, content, []byte(id))
	if s.pg != nil {
		return s.writeBlobPG(id, data)
	}
	if err := resourceAtomicWrite(filepath.Join(s.directory, "blobs"), s.blobPath(id), data); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		directory, err := os.Open(filepath.Join(s.directory, "blobs"))
		if err != nil {
			return err
		}
		defer directory.Close()
		return directory.Sync()
	}
	return nil
}

func (s *resourceStore) readBlob(record personalResource) ([]byte, error) {
	expectedSize := record.Size + int64(s.cipher.NonceSize()+s.cipher.Overhead())
	var raw []byte
	var err error
	if s.pg != nil {
		raw, err = s.readBlobPG(record.BlobID)
		if err != nil {
			return nil, err
		}
		if int64(len(raw)) != expectedSize {
			return nil, errors.New("resource content is missing or incomplete")
		}
	} else {
		info, statErr := os.Lstat(s.blobPath(record.BlobID))
		if statErr != nil || !info.Mode().IsRegular() || info.Size() != expectedSize {
			return nil, errors.New("resource content is missing or incomplete")
		}
		raw, err = os.ReadFile(s.blobPath(record.BlobID))
		if err != nil {
			return nil, err
		}
	}
	n := s.cipher.NonceSize()
	if len(raw) < n {
		return nil, errors.New("invalid resource ciphertext")
	}
	content, err := s.cipher.Open(nil, raw[:n], raw[n:], []byte(record.BlobID))
	if err != nil || int64(len(content)) != record.Size || digest(content) != record.Hash {
		return nil, errors.New("resource content authentication failed; restore the original owner secret and matching resource backup")
	}
	return content, nil
}

func resourceAtomicWrite(directory, target string, data []byte) error {
	file, err := os.CreateTemp(directory, ".resource-*")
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

func (s *resourceStore) save(next resourceState) error {
	if s.pg != nil {
		return s.savePG(next)
	}
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if len(raw) > maxResourceManifest {
		return problem(507, "RESOURCE_QUOTA", "Personal resource metadata is full; delete unused resources and retry.")
	}
	if err := resourceAtomicWrite(s.directory, filepath.Join(s.directory, "manifest.json"), raw); err != nil {
		return err
	}
	// The manifest rename is the commit point. Never roll memory back after it.
	s.state = next
	if runtime.GOOS != "windows" {
		directory, err := os.Open(s.directory)
		if err != nil {
			return err
		}
		defer directory.Close()
		if err := directory.Sync(); err != nil {
			return err
		}
	}
	return nil
}

func (s *resourceStore) removeUnreferenced(id string) {
	if id == "" {
		return
	}
	for _, set := range s.state.ConfigVariables {
		if set.SecretBlobID == id {
			return
		}
	}
	for _, record := range s.state.Records {
		if record.BlobID == id {
			return
		}
	}
	if s.pg != nil {
		s.removeBlobPG(id)
		return
	}
	if err := os.Remove(s.blobPath(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
		slog.Warn("resource blob cleanup pending; restart will retry", "error", err)
	}
}
