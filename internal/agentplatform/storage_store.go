package agentplatform

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/net/webdav"
)

type storageRegistry struct {
	Devices         map[string]storedStorageDevice          `json:"devices"`
	Policies        map[string]StoragePolicy                `json:"policies"`
	Implementations map[string]StorageImplementation        `json:"implementations"`
	Volumes         map[string]StorageVolume                `json:"volumes"`
	Mirrors         map[string]StorageMirror                `json:"mirrors"`
	Jobs            []ReplicaJob                            `json:"pendingReplicaJobs"`
	DAVProperties   map[string]map[string][]webdav.Property `json:"davProperties,omitempty"`
}

func (r storageRegistry) clone() storageRegistry {
	next := r
	next.Devices = maps.Clone(r.Devices)
	next.Policies = maps.Clone(r.Policies)
	next.Implementations = maps.Clone(r.Implementations)
	next.Volumes = maps.Clone(r.Volumes)
	next.Mirrors = maps.Clone(r.Mirrors)
	next.Jobs = append([]ReplicaJob(nil), r.Jobs...)
	next.DAVProperties = maps.Clone(r.DAVProperties)
	return next
}

type storageStore struct {
	directory       string
	lock            *os.File
	cipher          cipher.AEAD
	drivers         map[string]StorageDriver
	broker          *storageBroker
	now             func() time.Time
	http            *http.Client
	googleTokenURL  string
	googleAPIURL    string
	googleUploadURL string
	ctx             context.Context
	cancel          context.CancelFunc
	wg              sync.WaitGroup
	wake            chan struct{}

	mu           sync.Mutex
	registry     storageRegistry
	instances    map[string]StorageInstance
	observations map[string]storageDeviceObservation
	decisions    map[string]uint64
	implLocks    map[string]*sync.Mutex
	trees        map[string]*virtualTree
	mirrorHashes map[mirrorHashKey]string
	repairs      map[string]bool
}

type storageDeviceObservation struct {
	status string
	quota  *StorageQuota
}

func openStorageStore(cfg Config, st *state, now func() time.Time) (*storageStore, error) {
	dir := cfg.StorageDirectory
	if dir == "" {
		dir = cfg.StateFile + ".storage"
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(dir, "vdirs"), 0700); err != nil {
		return nil, err
	}
	lock, err := os.OpenFile(filepath.Join(dir, "storage.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	s, err := loadStorageStore(cfg, dir, lock, now)
	if err == nil {
		err = s.bootstrapStorage(st)
	}
	if err != nil {
		lock.Close()
		return nil, fmt.Errorf("open storage store: %w", err)
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.wg.Add(1)
	go s.storageReplicator()
	return s, nil
}

func loadStorageStore(cfg Config, dir string, lock *os.File, now func() time.Time) (*storageStore, error) {
	if err := lockFile(lock); err != nil {
		return nil, err
	}
	key := sha256.Sum256([]byte("ai-builder-storage-v1:" + cfg.AdminToken))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	s := &storageStore{directory: dir, lock: lock, cipher: aead, now: now, drivers: storageDrivers(), broker: newStorageBroker(),
		http:           &http.Client{CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }},
		googleTokenURL: "https://oauth2.googleapis.com/token", googleAPIURL: "https://www.googleapis.com/drive/v3", googleUploadURL: "https://www.googleapis.com/upload/drive/v3",
		wake: make(chan struct{}, 1), instances: map[string]StorageInstance{}, observations: map[string]storageDeviceObservation{},
		decisions: map[string]uint64{}, implLocks: map[string]*sync.Mutex{}, trees: map[string]*virtualTree{}, mirrorHashes: map[mirrorHashKey]string{}, repairs: map[string]bool{}}
	s.registry = storageRegistry{Devices: map[string]storedStorageDevice{}, Policies: map[string]StoragePolicy{}, Implementations: map[string]StorageImplementation{}, Volumes: map[string]StorageVolume{}, Mirrors: map[string]StorageMirror{}}
	raw, err := os.ReadFile(filepath.Join(dir, "registry.json"))
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &s.registry); err != nil {
		return nil, errors.New("storage registry contains invalid JSON")
	}
	if s.registry.Devices == nil || s.registry.Policies == nil || s.registry.Implementations == nil || s.registry.Volumes == nil || s.registry.Mirrors == nil {
		return nil, errors.New("storage registry is missing required collections")
	}
	for id, dev := range s.registry.Devices {
		if _, err := s.deviceConfig(id, dev); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *storageStore) close() error {
	if s == nil {
		return nil
	}
	s.cancel()
	s.broker.close()
	s.wg.Wait()
	return s.lock.Close()
}

// saveRegistry runs under mu. In-memory state follows the atomic rename.
func (s *storageStore) saveRegistry(next storageRegistry) error {
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err := resourceAtomicWrite(s.directory, filepath.Join(s.directory, "registry.json"), raw); err != nil {
		return err
	}
	s.registry = next
	return nil
}

func (s *storageStore) sealDevice(id string, secrets map[string]any) ([]byte, error) {
	if len(secrets) == 0 {
		return nil, nil
	}
	raw, err := json.Marshal(secrets)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, s.cipher.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return s.cipher.Seal(nonce, nonce, raw, []byte(id)), nil
}

func (s *storageStore) deviceConfig(id string, dev storedStorageDevice) (map[string]any, error) {
	config := maps.Clone(dev.Config)
	if config == nil {
		config = map[string]any{}
	}
	if len(dev.SecretCipher) == 0 {
		return config, nil
	}
	n := s.cipher.NonceSize()
	if len(dev.SecretCipher) >= n {
		raw, err := s.cipher.Open(nil, dev.SecretCipher[:n], dev.SecretCipher[n:], []byte(id))
		if err == nil && json.Unmarshal(raw, &config) == nil {
			return config, nil
		}
	}
	return nil, errors.New("could not decrypt storage driver credentials; restore the original Controller admin token")
}

func (s *storageStore) instance(id string) (StorageInstance, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if inst := s.instances[id]; inst != nil {
		return inst, nil
	}
	device, ok := s.registry.Devices[id]
	if !ok {
		return nil, missing()
	}
	driver := s.drivers[device.Driver]
	if driver == nil {
		return nil, invalid("Unrecognized storage driver.")
	}
	config, err := s.deviceConfig(id, device)
	if err != nil {
		return nil, err
	}
	inst, err := driver.OpenInstance(s, id, config)
	if err == nil {
		s.instances[id] = inst
	}
	return inst, err
}

func storageShortID(id string) string {
	_, suffix, ok := strings.Cut(id, "_")
	if !ok || suffix == "" {
		suffix = id
	}
	if len(suffix) > 8 {
		suffix = suffix[:8]
	}
	return suffix
}

func storageAllocationLabel(name string) string {
	var b strings.Builder
	for _, c := range name {
		switch {
		case unicode.IsLetter(c) || unicode.IsDigit(c) || c == '-' || c == '_':
			b.WriteRune(c)
		case unicode.IsSpace(c):
			b.WriteByte('-')
		}
		if b.Len() > 64 {
			break
		}
	}
	if v := strings.Trim(b.String(), "-_"); v != "" {
		return v
	}
	return "space"
}

const storageGlobalDevice = "dev_global_default"
const storageGlobalPolicy = "pol_global_default"
const storageGlobalImplementation = "impl_global_root"
const storageGlobalVolume = "vol_global_root"

func (s *storageStore) bootstrapStorage(st *state) error {
	root := filepath.Join(s.directory, "global-default")
	for _, p := range []string{"users", "projects", "mirrors"} {
		if err := os.MkdirAll(filepath.Join(root, p), 0700); err != nil {
			return err
		}
	}
	if err := s.reconcileStorageWithState(st); err != nil {
		return err
	}
	if quota, err := localDiskQuota(root); err == nil {
		s.observations[storageGlobalDevice] = storageDeviceObservation{status: "online", quota: quota}
	}
	return nil
}

// Reconciliation runs at startup and on storage access, including after
// account/project creation. Allocation paths stay stable when names change.
func (s *storageStore) reconcileStorageWithState(st *state) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.registry
	now := s.now().UTC()
	root := filepath.Join(s.directory, "global-default")
	changed := false
	markChanged := func() {
		if !changed {
			next = next.clone()
			changed = true
		}
	}
	meta := func(id, name string) storageOwnership {
		return storageOwnership{ID: id, Name: name, Scope: storageGlobal, IsSystemDefault: true, CreatedAt: now, UpdatedAt: now}
	}
	if dev, ok := next.Devices[storageGlobalDevice]; !ok || setting(dev.Config, "rootPath", "") != root {
		markChanged()
		next.Devices[storageGlobalDevice] = storedStorageDevice{StorageDevice: StorageDevice{storageOwnership: meta(storageGlobalDevice, "默认平台本地存储"), Driver: "local_fs", Config: map[string]any{"rootPath": root}, Status: "online"}}
	}
	if _, ok := next.Policies[storageGlobalPolicy]; !ok {
		markChanged()
		next.Policies[storageGlobalPolicy] = StoragePolicy{storageOwnership: meta(storageGlobalPolicy, "默认全局存储策略"), DeviceIDs: []string{storageGlobalDevice}, Aggregation: "most_free", MinTotalReplicas: 1, Rules: []ReplicaRule{}}
	}
	if _, ok := next.Implementations[storageGlobalImplementation]; !ok {
		markChanged()
		next.Implementations[storageGlobalImplementation] = StorageImplementation{storageOwnership: meta(storageGlobalImplementation, "全局根存储实现"), PolicyID: storageGlobalPolicy, DirMode: "native"}
	}
	if _, ok := next.Volumes[storageGlobalVolume]; !ok {
		markChanged()
		next.Volumes[storageGlobalVolume] = storageAllocation(meta(storageGlobalVolume, "全局根空间"), "global_root", "global-root", "", "/")
	}
	local := &localStorage{root}
	allocate := func(id, name, owner, project, kind, slug, parent, label string, scope StorageScope) error {
		if v, ok := next.Volumes[id]; ok {
			if project != "" && v.Name != name {
				markChanged()
				v.Name, v.UpdatedAt = name, now
				next.Volumes[id] = v
			}
			return nil
		}
		markChanged()
		subpath := parent + "/" + storageAllocationLabel(label) + "_" + storageShortID(owner+project)
		for _, v := range next.Volumes {
			if v.RootImplID == storageGlobalImplementation && strings.EqualFold(v.RootSubpath, subpath) {
				subpath += "_" + id
			}
			if project != "" && v.Slug == slug {
				slug = "project-" + project
			}
		}
		if err := local.MkdirAll(context.Background(), subpath); err != nil {
			return err
		}
		meta := storageOwnership{ID: id, Name: name, Scope: scope, OwnerID: owner, IsSystemDefault: true, CreatedAt: now, UpdatedAt: now}
		next.Volumes[id] = storageAllocation(meta, kind, slug, project, subpath)
		return nil
	}
	for _, id := range sortedKeys(st.Users) {
		user := st.Users[id].User
		if err := allocate("vol_home_"+id, "平台个人空间", id, "", "allocated_home", "home", "/users", user.Name, storagePersonal); err != nil {
			return err
		}
	}
	for _, id := range sortedKeys(st.Projects) {
		project := st.Projects[id].Project
		if err := allocate("vol_project_"+id, project.Name, "", id, "project_shared", "project-"+storageShortID(id), "/projects", project.Name, storageProject); err != nil {
			return err
		}
	}
	if changed {
		return s.saveRegistry(next)
	}
	return nil
}

func storageAllocation(meta storageOwnership, kind, slug, project, subpath string) StorageVolume {
	return StorageVolume{storageOwnership: meta, Kind: kind, Slug: slug, ProjectID: project, RootImplID: storageGlobalImplementation, RootSubpath: subpath, Mounts: []VolumeMount{}, Writable: true, WebDAVPath: "/dav/" + slug + "/"}
}

func (s *storageStore) implementationLock(id string) *sync.Mutex {
	s.mu.Lock()
	defer s.mu.Unlock()
	lock := s.implLocks[id]
	if lock == nil {
		lock = &sync.Mutex{}
		s.implLocks[id] = lock
	}
	return lock
}

func (s *storageStore) signalReplicaWork() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}
