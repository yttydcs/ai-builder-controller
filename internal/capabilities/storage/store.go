package storage

import (
	"context"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5/pgxpool"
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

func (r storageRegistry) Clone() storageRegistry {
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

type Store struct {
	Disabled        bool
	replicaFailure  func(string)
	Directory       string
	pg              *pgxpool.Pool
	Cipher          cipher.AEAD
	Drivers         map[string]StorageDriver
	broker          *storageBroker
	now             func() time.Time
	Network         Network
	GoogleTokenURL  string
	GoogleAPIURL    string
	GoogleUploadURL string
	Ctx             context.Context
	cancel          context.CancelFunc
	wg              sync.WaitGroup
	wake            chan struct{}

	Mu           sync.Mutex
	Registry     storageRegistry
	Instances    map[string]StorageInstance
	Observations map[string]storageDeviceObservation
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

func OpenStore(cfg Config, st View, now func() time.Time, replicaFailure func(string)) (*Store, error) {
	dir := cfg.StorageDirectory
	if dir == "" {
		dir = "storage"
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	s, err := LoadStore(cfg, dir, now)
	if err != nil {
		return nil, err
	}
	s.Ctx, s.cancel = context.WithCancel(context.Background())
	if s.Disabled {
		return s, nil
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	if err := s.bootstrapStorage(st); err != nil {
		return nil, err
	}
	s.replicaFailure = replicaFailure
	s.wg.Add(1)
	go s.storageReplicator()
	return s, nil
}

func LoadStore(cfg Config, dir string, now func() time.Time) (*Store, error) {
	aead := cfg.Cipher
	s := &Store{Disabled: cfg.DisableStorage, Directory: dir, pg: cfg.Pool, Cipher: aead, now: now, Drivers: storageDrivers(), broker: newStorageBroker(),
		Network:        NewNetwork(cfg.AllowPrivateStorageEndpoints),
		GoogleTokenURL: "https://oauth2.googleapis.com/token", GoogleAPIURL: "https://www.googleapis.com/drive/v3", GoogleUploadURL: "https://www.googleapis.com/upload/drive/v3",
		wake: make(chan struct{}, 1), Instances: map[string]StorageInstance{}, Observations: map[string]storageDeviceObservation{},
		decisions: map[string]uint64{}, implLocks: map[string]*sync.Mutex{}, trees: map[string]*virtualTree{}, mirrorHashes: map[mirrorHashKey]string{}, repairs: map[string]bool{}}
	s.Registry = storageRegistry{Devices: map[string]storedStorageDevice{}, Policies: map[string]StoragePolicy{}, Implementations: map[string]StorageImplementation{}, Volumes: map[string]StorageVolume{}, Mirrors: map[string]StorageMirror{}}
	if err := s.loadPG(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	s.cancel()
	s.broker.Close()
	s.wg.Wait()
	return nil
}

func (s *Store) sealDevice(id string, secrets map[string]any) ([]byte, error) {
	if len(secrets) == 0 {
		return nil, nil
	}
	raw, err := json.Marshal(secrets)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, s.Cipher.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return s.Cipher.Seal(nonce, nonce, raw, []byte(id)), nil
}

func (s *Store) DeviceConfig(id string, dev storedStorageDevice) (map[string]any, error) {
	config := maps.Clone(dev.Config)
	if config == nil {
		config = map[string]any{}
	}
	if len(dev.SecretCipher) == 0 {
		return config, nil
	}
	n := s.Cipher.NonceSize()
	if len(dev.SecretCipher) >= n {
		raw, err := s.Cipher.Open(nil, dev.SecretCipher[:n], dev.SecretCipher[n:], []byte(id))
		if err == nil && json.Unmarshal(raw, &config) == nil {
			return config, nil
		}
	}
	return nil, errors.New("could not decrypt storage driver credentials; restore the original Controller admin token")
}

func (s *Store) deviceHTTPClientLocked(id string) *http.Client {
	return s.Network.Client(s.Registry.Devices[id].Scope == StorageGlobal)
}

func (s *Store) Instance(id string) (StorageInstance, error) {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	if inst := s.Instances[id]; inst != nil {
		return inst, nil
	}
	device, ok := s.Registry.Devices[id]
	if !ok {
		return nil, missing()
	}
	driver := s.Drivers[device.Driver]
	if driver == nil {
		return nil, invalid("Unrecognized storage driver.")
	}
	config, err := s.DeviceConfig(id, device)
	if err != nil {
		return nil, err
	}
	inst, err := driver.OpenInstance(s, id, config)
	if err == nil {
		s.Instances[id] = inst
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

const StorageGlobalPolicy = "pol_global_default"

const storageGlobalImplementation = "impl_global_root"

const StorageGlobalVolume = "vol_global_root"

func (s *Store) bootstrapStorage(st View) error {
	root := filepath.Join(s.Directory, "global-default")
	for _, p := range []string{"users", "projects", "mirrors"} {
		if err := os.MkdirAll(filepath.Join(root, p), 0700); err != nil {
			return err
		}
	}
	if err := s.Reconcile(st); err != nil {
		return err
	}
	if quota, err := NewLocal(root).Quota(context.Background()); err == nil {
		s.Observations[storageGlobalDevice] = storageDeviceObservation{status: "online", quota: quota}
	}
	return nil
}

// Reconciliation runs at startup and on storage access, including after
// account/project creation. Allocation paths stay stable when names change.
func (s *Store) Reconcile(st View) error {
	if s.Disabled {
		return nil
	}
	s.Mu.Lock()
	defer s.Mu.Unlock()
	next := s.Registry
	now := s.now().UTC()
	root := filepath.Join(s.Directory, "global-default")
	changed := false
	markChanged := func() {
		if !changed {
			next = next.Clone()
			changed = true
		}
	}
	meta := func(id, name string) StorageOwnership {
		return StorageOwnership{ID: id, Name: name, Scope: StorageGlobal, IsSystemDefault: true, CreatedAt: now, UpdatedAt: now}
	}
	if dev, ok := next.Devices[storageGlobalDevice]; !ok || setting(dev.Config, "rootPath", "") != root {
		markChanged()
		next.Devices[storageGlobalDevice] = storedStorageDevice{StorageDevice: StorageDevice{StorageOwnership: meta(storageGlobalDevice, "默认平台本地存储"), Driver: "local_fs", Config: map[string]any{"rootPath": root}, Status: "online"}}
	}
	if _, ok := next.Policies[StorageGlobalPolicy]; !ok {
		markChanged()
		next.Policies[StorageGlobalPolicy] = StoragePolicy{StorageOwnership: meta(StorageGlobalPolicy, "默认全局存储策略"), DeviceIDs: []string{storageGlobalDevice}, Aggregation: "most_free", MinTotalReplicas: 1, Rules: []ReplicaRule{}}
	}
	if _, ok := next.Implementations[storageGlobalImplementation]; !ok {
		markChanged()
		next.Implementations[storageGlobalImplementation] = StorageImplementation{StorageOwnership: meta(storageGlobalImplementation, "全局根存储实现"), PolicyID: StorageGlobalPolicy, DirMode: "native"}
	}
	if _, ok := next.Volumes[StorageGlobalVolume]; !ok {
		markChanged()
		next.Volumes[StorageGlobalVolume] = storageAllocation(meta(StorageGlobalVolume, "全局根空间"), "global_root", "global-root", "", "/")
	}
	local := NewLocal(root)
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
		meta := StorageOwnership{ID: id, Name: name, Scope: scope, OwnerID: owner, IsSystemDefault: true, CreatedAt: now, UpdatedAt: now}
		next.Volumes[id] = storageAllocation(meta, kind, slug, project, subpath)
		return nil
	}
	users := st.Users()
	for _, id := range sortedKeys(users) {
		if err := allocate("vol_home_"+id, "平台个人空间", id, "", "allocated_home", "home", "/users", users[id], StoragePersonal); err != nil {
			return err
		}
	}
	projects := st.Projects()
	for _, id := range sortedKeys(projects) {
		if err := allocate("vol_project_"+id, projects[id], "", id, "project_shared", "project-"+storageShortID(id), "/projects", projects[id], storageProject); err != nil {
			return err
		}
	}
	if changed {
		return s.SaveRegistry(next)
	}
	return nil
}

func storageAllocation(meta StorageOwnership, kind, slug, project, subpath string) StorageVolume {
	return StorageVolume{StorageOwnership: meta, Kind: kind, Slug: slug, ProjectID: project, RootImplID: storageGlobalImplementation, RootSubpath: subpath, Mounts: []VolumeMount{}, Writable: true, WebDAVPath: "/dav/" + slug + "/"}
}

func (s *Store) implementationLock(id string) *sync.Mutex {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	lock := s.implLocks[id]
	if lock == nil {
		lock = &sync.Mutex{}
		s.implLocks[id] = lock
	}
	return lock
}

func (s *Store) SignalReplicaWork() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *Store) Volume(id string) (StorageVolume, bool) {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	v, ok := s.Registry.Volumes[id]
	return v, ok
}
func (s *Store) Prune(view View) { s.broker.Prune(view) }
