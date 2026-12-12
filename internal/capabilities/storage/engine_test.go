package storage

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const TestStorageKey = "storage-test-fixture-admin-key-0123456789"

type testReplicaStorage struct {
	*Local
	Directory string
	Offline   atomic.Bool
	RejectPut atomic.Bool
}

func (d *testReplicaStorage) Quota(ctx context.Context) (*StorageQuota, error) {
	if d.Offline.Load() {
		return nil, StorageNodeOffline()
	}
	return d.Local.Quota(ctx)
}

func (d *testReplicaStorage) OpenRange(ctx context.Context, p string, offset, length int64) (io.ReadCloser, RawEntryInfo, string, error) {
	if d.Offline.Load() {
		return nil, RawEntryInfo{}, "", StorageNodeOffline()
	}
	return d.Local.OpenRange(ctx, p, offset, length)
}

func (d *testReplicaStorage) PutStream(ctx context.Context, p string, r io.Reader, overwrite bool) (RawEntryInfo, error) {
	if d.RejectPut.Load() {
		return RawEntryInfo{}, os.ErrPermission
	}
	return d.Local.PutStream(ctx, p, r, overwrite)
}

func AddTestStoragePolicy(t *testing.T, store *Store, mode string) (StorageVolume, map[string]*testReplicaStorage) {
	t.Helper()
	sites := map[string]*testReplicaStorage{}
	own := StorageOwnership{Scope: StorageGlobal, Name: "test"}
	policy := StoragePolicy{StorageOwnership: own, DeviceIDs: []string{"devA", "devB", "devC"}, MinTotalReplicas: 2, Aggregation: "priority",
		Rules: []ReplicaRule{{ID: "sync", Name: "Primary", DeviceIDs: []string{"devA", "devB"}, MinReplicas: 1, WriteMode: "sync"}, {ID: "async", Name: "Backup", DeviceIDs: []string{"devC"}, MinReplicas: 1, WriteMode: "async"}}}
	policy.ID = "test-policy"
	impl := StorageImplementation{StorageOwnership: own, PolicyID: policy.ID, DirMode: mode}
	impl.ID = "test-" + mode
	store.Mu.Lock()
	defer store.Mu.Unlock()
	for _, id := range policy.DeviceIDs {
		directory := t.TempDir()
		d := &testReplicaStorage{Local: NewLocal(directory), Directory: directory}
		sites[id] = d
		c := own
		c.ID = id
		store.Registry.Devices[id] = storedStorageDevice{StorageDevice: StorageDevice{StorageOwnership: c, Driver: "local_fs", Status: "online"}}
		store.Instances[id] = d
	}
	store.Registry.Policies[policy.ID] = policy
	store.Registry.Implementations[impl.ID] = impl
	return StorageVolume{StorageOwnership: own, RootImplID: impl.ID, RootSubpath: "/", Writable: true}, sites
}

func WaitForStorageReplica(t *testing.T, fn func() bool) {
	t.Helper()
	timeout := time.After(10 * time.Second)
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for !fn() {
		select {
		case <-timeout:
			t.Fatal("replica did not converge")
		case <-ticker.C:
		}
	}
}

func StorageRegistryBytes(t *testing.T, s *Store) ([]byte, error) {
	t.Helper()
	var raw []byte
	err := s.pg.QueryRow(t.Context(), "SELECT registry FROM aib_storage_registry WHERE id=1").Scan(&raw)
	return raw, err
}

func TestStorageGroupReplicasAndVirtualRename(t *testing.T) {
	ctx := context.Background()
	s := openStorageTest(t, false, storageTestView())
	v, devices := AddTestStoragePolicy(t, s, "virtual")
	a, b, c := devices["devA"], devices["devB"], devices["devC"]
	a.Offline.Store(true)
	b.Offline.Store(true)
	if _, err := s.Put(ctx, v, "/blocked.txt", strings.NewReader("blocked"), false, ""); StorageStatus(err) != http.StatusServiceUnavailable {
		t.Fatalf("expected sync quorum failure: %v", err)
	}
	a.Offline.Store(false)
	payload := "only one whole-file blob per replica"
	entry, err := s.Put(ctx, v, "/folder/report.txt", strings.NewReader(payload), false, "")
	if err != nil {
		t.Fatal(err)
	}
	if entry.ReplicaSummary.Synced != 1 || entry.ReplicaSummary.Target != 2 {
		t.Fatalf("replica summary: %+v", entry.ReplicaSummary)
	}
	r, _ := s.Route(v, "/folder/report.txt")
	tree, err := s.VirtualTree(r.Impl.ID)
	if err != nil {
		t.Fatal(err)
	}
	_, n, err := tree.Lookup(r.P)
	if err != nil {
		t.Fatal(err)
	}
	key := VirtualBlobPath(n.Blob)
	WaitForStorageReplica(t, func() bool {
		e, err := s.Stat(ctx, v, "/folder/report.txt")
		return err == nil && e.ReplicaSummary.Synced == 2
	})
	if _, err := c.Stat(ctx, key); err != nil {
		t.Fatal(err)
	}
	if err := s.Move(ctx, v, "/folder", "/moved", false, false); err != nil {
		t.Fatal(err)
	}
	tree, err = s.VirtualTree(r.Impl.ID)
	if err != nil {
		t.Fatal(err)
	}
	_, after, err := tree.Lookup("/moved/report.txt")
	if err != nil || after.Blob != n.Blob {
		t.Fatalf("rename rewrote blob: %s != %s, %v", after.Blob, n.Blob, err)
	}
	a.Offline.Store(true)
	body, _, _, err := s.Open(ctx, v, "/moved/report.txt", 0, -1)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(body)
	body.Close()
	if err != nil || string(raw) != payload {
		t.Fatalf("failover read %q: %v", raw, err)
	}
}

func TestStorageNativePathsAndMounts(t *testing.T) {
	ctx := context.Background()
	s := openStorageTest(t, false, storageTestView())
	v, devices := AddTestStoragePolicy(t, s, "native")
	a, c := devices["devA"], devices["devC"]
	if err := os.WriteFile(filepath.Join(a.Directory, "external.txt"), []byte("live disk"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Stat(ctx, v, "/external.txt"); err != nil {
		t.Fatal(err)
	}
	if err := s.Mkdir(ctx, v, "/deep"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Put(ctx, v, "/deep/report.txt", strings.NewReader("native"), false, ""); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(c.Directory, "deep", "report.txt")
	WaitForStorageReplica(t, func() bool { data, err := os.ReadFile(backup); return err == nil && string(data) == "native" })
	if err := s.Move(ctx, v, "/deep/report.txt", "/deep/renamed.txt", false, false); err != nil {
		t.Fatal(err)
	}
	WaitForStorageReplica(t, func() bool {
		data, err := os.ReadFile(filepath.Join(c.Directory, "deep", "renamed.txt"))
		return err == nil && string(data) == "native"
	})

	s.Mu.Lock()
	s.Registry.Implementations["secondary"] = StorageImplementation{StorageOwnership: StorageOwnership{ID: "secondary"}, PolicyID: StorageGlobalPolicy, DirMode: "virtual"}
	s.Mu.Unlock()
	v.Mounts = []VolumeMount{{ID: "mnt", ImplID: "secondary", MountPath: "/archive", Subpath: "/"}}
	items, err := s.List(ctx, v, "/")
	if err != nil || len(items) == 0 || items[0].Name != "archive" || !items[0].IsMountPoint {
		t.Fatalf("mount not synthesized: %+v %v", items, err)
	}
	if err := s.Move(ctx, v, "/external.txt", "/archive/imported.txt", false, false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Stat(ctx, v, "/archive/imported.txt"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Stat(ctx, v, "/external.txt"); !IsNotFound(err) {
		t.Fatalf("source survived move: %v", err)
	}
}

func TestStorageNativeQuorumFailurePreservesPreviousVersion(t *testing.T) {
	ctx := context.Background()
	s := openStorageTest(t, false, storageTestView())
	v, devices := AddTestStoragePolicy(t, s, "native")
	s.Mu.Lock()
	p := s.Registry.Policies["test-policy"]
	p.Rules[0].MinReplicas = 2
	s.Registry.Policies[p.ID] = p
	s.Mu.Unlock()
	if _, err := s.Put(ctx, v, "/report.txt", strings.NewReader("original"), false, ""); err != nil {
		t.Fatal(err)
	}
	devices["devB"].RejectPut.Store(true)
	if _, err := s.Put(ctx, v, "/report.txt", strings.NewReader("replacement"), true, ""); StorageStatus(err) != 503 {
		t.Fatalf("expected actual write quorum failure, got %v", err)
	}
	for _, id := range []string{"devA", "devB"} {
		raw, err := os.ReadFile(filepath.Join(devices[id].Directory, "report.txt"))
		if err != nil || string(raw) != "original" {
			t.Fatalf("%s exposed a partially published write: %q, %v", id, raw, err)
		}
	}
}
