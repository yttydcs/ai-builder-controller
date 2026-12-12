package resources

import (
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"sync"

	"github.com/jackc/pgx/v5/pgxpool"
)

type Store struct {
	mu           sync.Mutex
	validatePath func(string) bool
	ledger       ReplayLedger
	pg           *pgxpool.Pool
	pgShadow     *pgResourceShadow
	cipher       cipher.AEAD
	state        State
	limits       Limits
	readSlots    chan struct{}
}

func OpenStore(pool *pgxpool.Pool, aead cipher.AEAD, limits Limits, validatePath func(string) bool, ledger ReplayLedger) (*Store, error) {
	s := &Store{pg: pool, validatePath: validatePath, ledger: ledger, cipher: aead, limits: limits, readSlots: make(chan struct{}, 2),
		state: State{Version: 1, Records: map[string]Record{},
			AccountPools: map[string]AccountPool{}, AccountHealth: map[string]AccountHealthState{}}}
	if err := s.loadPG(); err != nil {
		return nil, err
	}
	if err := s.gcOrphanBlobsPG(); err != nil {
		slog.Warn("resource orphan blob GC failed", "error", err)
	}
	return s, nil
}

func (s *Store) validate() error {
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
		if err := ValidateAccountPool(s.state, pool); err != nil {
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
		if !safeID(owner) || ValidateModelPins(preferences) != nil || preferences.Version < 1 || preferences.UpdatedAt == nil {
			return errors.New("invalid personal model-pin preferences")
		}
	}
	if s.state.Version != 1 || s.state.Records == nil || len(s.state.Records) > MaximumResources {
		return errors.New("unsupported or incomplete resource manifest; existing data was preserved")
	}
	var pgBlobSizes map[string]int64
	if len(s.state.Records) != 0 {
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
			if !s.validatePath(binding.Path) || !safeID(binding.VolumeID) || !IsCloudSkill(record) || record.BlobID != "" ||
				!label(record.Name, 128) || !ValidSkillSlug(record.SkillSlug) || record.ProjectID != "" && !safeID(record.ProjectID) {
				return errors.New("invalid persisted cloud skill storage binding")
			}
			continue
		}
		if record.Kind == "asset" {
			if !ValidFilename(record.Name) || record.Size > 64<<20 || record.MediaType == "" || record.ProjectID != "" && !safeID(record.ProjectID) {
				return errors.New("invalid persisted asset")
			}
		} else if record.Kind == "device_resource" || record.Kind == "credential" || record.Kind == "subscription_account" {
			if err := ValidateInventoryMetadata(record); err != nil {
				return fmt.Errorf("invalid persisted private resource: %w", err)
			}
		} else {
			maxSize := int64(1 << 20)
			if record.SkillBundle && record.Kind == "skill" {
				maxSize = MaxSkillArchiveBytes
			}
			if !ValidConfigurationKind(record.Kind) || !label(record.Name, 128) || !ValidFilename(record.Filename) ||
				!ValidCategory(Category(record), record.Kind) || !ValidConfigurationIntegration(record) || record.Size > maxSize ||
				record.ProjectID != "" && (record.Kind != "skill" || !safeID(record.ProjectID)) {
				return errors.New("invalid persisted configuration")
			}
		}
		if record.IntegrationKey != "" {
			key := record.OwnerID + ":" + record.IntegrationKey
			if integrations[key] || !ValidConfigurationKind(record.Kind) {
				return errors.New("duplicate or invalid integration configuration")
			}
			integrations[key] = true
		}
		expectedSize := record.Size + int64(s.cipher.NonceSize()+s.cipher.Overhead())
		if sz, ok := pgBlobSizes[record.BlobID]; !ok || sz != expectedSize {
			return errors.New("a referenced resource blob is missing or incomplete; restore a consistent resource backup")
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
	return nil
}

func (s *Store) WriteBlob(id string, content []byte) error {
	nonce := make([]byte, s.cipher.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	data := s.cipher.Seal(nonce, nonce, content, []byte(id))
	return s.writeBlobPG(id, data)
}

func (s *Store) ReadBlob(record Record) ([]byte, error) {
	raw, err := s.ReadCiphertext(record.BlobID)
	if err != nil {
		return nil, err
	}
	return s.openRecord(record, raw)
}
func (s *Store) openRecord(record Record, raw []byte) ([]byte, error) {
	expectedSize := record.Size + int64(s.cipher.NonceSize()+s.cipher.Overhead())
	if int64(len(raw)) != expectedSize {
		return nil, errors.New("resource content is missing or incomplete")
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

func (s *Store) RemoveUnreferenced(id string) {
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
	s.removeBlobPG(id)
}

func (s *Store) CheckQuota(next State, candidate Record) error {
	var bytes int64
	assets, configurations := 0, 0
	profiles := map[string]int{}
	for id, record := range next.Records {
		if id == candidate.ID || record.OwnerID != candidate.OwnerID {
			continue
		}
		bytes += record.Size
		if record.Kind == "asset" {
			assets++
		} else if ValidConfigurationKind(record.Kind) {
			configurations++
		} else {
			profiles[record.Kind]++
		}
	}
	if candidate.Kind == "asset" {
		assets++
	} else if ValidConfigurationKind(candidate.Kind) {
		configurations++
	} else {
		profiles[candidate.Kind]++
	}
	for _, count := range profiles {
		if count > MaximumConfigurations {
			return problem(507, "RESOURCE_QUOTA", "The private device, credential or subscription-account profile quota is full.")
		}
	}
	if bytes+candidate.Size > s.limits.MaxAccountBytes || assets > MaximumAssets || configurations > MaximumConfigurations || len(next.Records) >= MaximumResources && next.Records[candidate.ID].ID == "" {
		return problem(507, "RESOURCE_QUOTA", "Personal storage quota is full; delete unused files or configurations before retrying.")
	}
	return nil
}

// Callers that coordinate this repository with the control plane acquire the
// control-plane lock first. Current projects the repository's committed view.
func (s *Store) Lock()          { s.mu.Lock() }
func (s *Store) Unlock()        { s.mu.Unlock() }
func (s *Store) TryLock() bool  { return s.mu.TryLock() }
func (s *Store) Current() State { return s.state }
func (s *Store) Limits() Limits { return s.limits }

func (s *Store) AcquireWriteSlot() bool {
	select {
	case s.readSlots <- struct{}{}:
		return true
	default:
		return false
	}
}
func (s *Store) ReleaseWriteSlot() { <-s.readSlots }
