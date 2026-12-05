package agentplatform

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

const testStorageKey = "storage-test-fixture-admin-key-0123456789"

func testStorageState() *state {
	return &state{BootstrapUserID: "user_87654321", Users: map[string]*userRecord{
		"user_87654321": {User: User{ID: "user_87654321", Name: "Admin"}},
		"user_12345678": {User: User{ID: "user_12345678", Name: "Alice Example"}},
	}, Machines: map[string]*machineRecord{}}
}

func newStorageEngineTest(t *testing.T, st *state) *storageStore {
	t.Helper()
	s, err := openStorageStore(Config{StateFile: filepath.Join(t.TempDir(), "state.json"), AdminToken: testStorageKey}, st, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.close(); err != nil {
			t.Error(err)
		}
	})
	return s
}

func TestStorageBootstrapIsolation(t *testing.T) {
	st := testStorageState()
	store := newStorageEngineTest(t, st)
	ctx := context.Background()
	admin := assetAccess{userID: st.BootstrapUserID}
	user := assetAccess{userID: "user_12345678"}
	root, err := store.authorizedVolume(st, admin, storageGlobalVolume, false)
	if err != nil {
		t.Fatal(err)
	}
	home, err := store.authorizedVolume(st, user, "vol_home_"+user.userID, true)
	if err != nil {
		t.Fatal(err)
	}
	if home.RootSubpath != "/users/Alice-Example_12345678" {
		t.Fatalf("unexpected allocation: %+v", home)
	}
	if _, err := store.authorizedVolume(st, user, root.ID, false); !storageNotFound(err) {
		t.Fatalf("global volume visible: %v", err)
	}
	if _, err := store.authorizedVolume(st, admin, home.ID, false); !storageNotFound(err) {
		t.Fatalf("home volume belongs to another account: %v", err)
	}
	if _, err := store.put(ctx, home, "/private.txt", strings.NewReader("private"), false, ""); err != nil {
		t.Fatal(err)
	}
	list, err := store.list(ctx, root, "/users")
	if err != nil || len(list) != 2 {
		t.Fatalf("admin users list: %+v, %v", list, err)
	}
	rc, _, _, err := store.open(ctx, root, home.RootSubpath+"/private.txt", 0, -1)
	if err != nil {
		t.Fatal(err)
	}
	rc.Close()

	projectID := "project_12341234"
	st.Projects = map[string]*projectRecord{projectID: {Project: Project{ID: projectID, Name: "Shared"}, Members: map[string]membership{user.userID: {Role: "viewer"}}}}
	if err := store.reconcileStorageWithState(st); err != nil {
		t.Fatal(err)
	}
	v, err := store.authorizedVolume(st, user, "vol_project_"+projectID, false)
	if err != nil || v.Writable {
		t.Fatalf("project viewer: %+v %v", v, err)
	}
	if _, err := store.authorizedVolume(st, user, v.ID, true); storageStatus(err) != 403 {
		t.Fatalf("project write: %v", err)
	}

	adminHome, err := store.authorizedVolume(st, admin, "vol_home_"+admin.userID, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.put(ctx, adminHome, "/secret.txt", strings.NewReader("another tenant"), false, ""); err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(store.directory, "global-default")
	if err := os.Symlink(filepath.Join(base, filepath.FromSlash(relativeStoragePath(adminHome.RootSubpath))), filepath.Join(base, filepath.FromSlash(relativeStoragePath(home.RootSubpath)), "linked")); err == nil {
		if _, _, _, err := store.open(ctx, home, "/linked/secret.txt", 0, -1); err == nil {
			t.Fatal("symlink escaped the user's allocation")
		}
	}

	s := &Server{storage: store, now: time.Now}
	if _, _, err := s.mutateStorageManagement(st, user.userID, "devices", "", "", mapStorageInput(t, `{"name":"Local","driver":"local_fs"}`)); storageStatus(err) != 403 {
		t.Fatalf("non-admin local device: %v", err)
	}
	st.Machines["m_admin"] = &machineRecord{Machine: Machine{ID: "m_admin", OwnerID: admin.userID}}
	st.Machines["m_user"] = &machineRecord{Machine: Machine{ID: "m_user", OwnerID: user.userID}}
	if _, _, err := s.mutateStorageManagement(st, user.userID, "devices", "", "", mapStorageInput(t, `{"name":"Other","driver":"node_storage","config":{"machineId":"m_admin"}}`)); storageStatus(err) != 403 {
		t.Fatalf("foreign machine: %v", err)
	}
	if _, _, err := s.mutateStorageManagement(st, admin.userID, "devices", "", "", mapStorageInput(t, `{"name":"Other","scope":"global","driver":"node_storage","config":{"machineId":"m_user"}}`)); storageStatus(err) != 403 {
		t.Fatalf("foreign global machine: %v", err)
	}
	if _, _, err := s.mutateStorageManagement(st, user.userID, "devices", "", "", mapStorageInput(t, `{"name":"BYOD","driver":"node_storage","config":{"machineId":"m_user"}}`)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.mutateStorageManagement(st, user.userID, "policies", "", "", mapStorageInput(t, `{"name":"Mixed","deviceIds":["dev_global_default"]}`)); storageStatus(err) != 400 {
		t.Fatalf("cross-scope policy: %v", err)
	}
}

type testReplicaStorage struct {
	*localStorage
	offline   atomic.Bool
	rejectPut atomic.Bool
}

func (d *testReplicaStorage) Quota(ctx context.Context) (*StorageQuota, error) {
	if d.offline.Load() {
		return nil, storageNodeOffline()
	}
	return d.localStorage.Quota(ctx)
}

func (d *testReplicaStorage) OpenRange(ctx context.Context, p string, offset, length int64) (io.ReadCloser, RawEntryInfo, string, error) {
	if d.offline.Load() {
		return nil, RawEntryInfo{}, "", storageNodeOffline()
	}
	return d.localStorage.OpenRange(ctx, p, offset, length)
}

func (d *testReplicaStorage) PutStream(ctx context.Context, p string, r io.Reader, overwrite bool) (RawEntryInfo, error) {
	if d.rejectPut.Load() {
		return RawEntryInfo{}, os.ErrPermission
	}
	return d.localStorage.PutStream(ctx, p, r, overwrite)
}

func addTestStoragePolicy(t *testing.T, store *storageStore, mode string) (StorageVolume, map[string]*testReplicaStorage) {
	t.Helper()
	sites := map[string]*testReplicaStorage{}
	own := storageOwnership{Scope: storageGlobal, Name: "test"}
	policy := StoragePolicy{storageOwnership: own, DeviceIDs: []string{"devA", "devB", "devC"}, MinTotalReplicas: 2, Aggregation: "priority",
		Rules: []ReplicaRule{{ID: "sync", Name: "Primary", DeviceIDs: []string{"devA", "devB"}, MinReplicas: 1, WriteMode: "sync"}, {ID: "async", Name: "Backup", DeviceIDs: []string{"devC"}, MinReplicas: 1, WriteMode: "async"}}}
	policy.ID = "test-policy"
	impl := StorageImplementation{storageOwnership: own, PolicyID: policy.ID, DirMode: mode}
	impl.ID = "test-" + mode
	store.mu.Lock()
	defer store.mu.Unlock()
	for _, id := range policy.DeviceIDs {
		d := &testReplicaStorage{localStorage: &localStorage{directory: t.TempDir()}}
		sites[id] = d
		c := own
		c.ID = id
		store.registry.Devices[id] = storedStorageDevice{StorageDevice: StorageDevice{storageOwnership: c, Driver: "local_fs", Status: "online"}}
		store.instances[id] = d
	}
	store.registry.Policies[policy.ID] = policy
	store.registry.Implementations[impl.ID] = impl
	return StorageVolume{storageOwnership: own, RootImplID: impl.ID, RootSubpath: "/", Writable: true}, sites
}

func waitForStorageReplica(t *testing.T, fn func() bool) {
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

func TestStorageGroupReplicasAndVirtualRename(t *testing.T) {
	ctx := context.Background()
	s := newStorageEngineTest(t, testStorageState())
	v, devices := addTestStoragePolicy(t, s, "virtual")
	a, b, c := devices["devA"], devices["devB"], devices["devC"]
	a.offline.Store(true)
	b.offline.Store(true)
	if _, err := s.put(ctx, v, "/blocked.txt", strings.NewReader("blocked"), false, ""); storageStatus(err) != http.StatusServiceUnavailable {
		t.Fatalf("expected sync quorum failure: %v", err)
	}
	a.offline.Store(false)
	payload := "only one whole-file blob per replica"
	entry, err := s.put(ctx, v, "/folder/report.txt", strings.NewReader(payload), false, "")
	if err != nil {
		t.Fatal(err)
	}
	if entry.ReplicaSummary.Synced != 1 || entry.ReplicaSummary.Target != 2 {
		t.Fatalf("replica summary: %+v", entry.ReplicaSummary)
	}
	r, _ := s.route(v, "/folder/report.txt")
	tree, err := s.virtualTree(r.impl.ID)
	if err != nil {
		t.Fatal(err)
	}
	_, n, err := tree.lookup(r.p)
	if err != nil {
		t.Fatal(err)
	}
	key := virtualBlobPath(n.Blob)
	waitForStorageReplica(t, func() bool {
		e, err := s.stat(ctx, v, "/folder/report.txt")
		return err == nil && e.ReplicaSummary.Synced == 2
	})
	if _, err := c.Stat(ctx, key); err != nil {
		t.Fatal(err)
	}
	if err := s.move(ctx, v, "/folder", "/moved", false, false); err != nil {
		t.Fatal(err)
	}
	tree, err = s.virtualTree(r.impl.ID)
	if err != nil {
		t.Fatal(err)
	}
	_, after, err := tree.lookup("/moved/report.txt")
	if err != nil || after.Blob != n.Blob {
		t.Fatalf("rename rewrote blob: %s != %s, %v", after.Blob, n.Blob, err)
	}
	a.offline.Store(true)
	body, _, _, err := s.open(ctx, v, "/moved/report.txt", 0, -1)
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
	s := newStorageEngineTest(t, testStorageState())
	v, devices := addTestStoragePolicy(t, s, "native")
	a, c := devices["devA"], devices["devC"]
	if err := os.WriteFile(filepath.Join(a.directory, "external.txt"), []byte("live disk"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.stat(ctx, v, "/external.txt"); err != nil {
		t.Fatal(err)
	}
	if err := s.mkdir(ctx, v, "/deep"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.put(ctx, v, "/deep/report.txt", strings.NewReader("native"), false, ""); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(c.directory, "deep", "report.txt")
	waitForStorageReplica(t, func() bool { data, err := os.ReadFile(backup); return err == nil && string(data) == "native" })
	if err := s.move(ctx, v, "/deep/report.txt", "/deep/renamed.txt", false, false); err != nil {
		t.Fatal(err)
	}
	waitForStorageReplica(t, func() bool {
		data, err := os.ReadFile(filepath.Join(c.directory, "deep", "renamed.txt"))
		return err == nil && string(data) == "native"
	})

	s.mu.Lock()
	s.registry.Implementations["secondary"] = StorageImplementation{storageOwnership: storageOwnership{ID: "secondary"}, PolicyID: storageGlobalPolicy, DirMode: "virtual"}
	s.mu.Unlock()
	v.Mounts = []VolumeMount{{ID: "mnt", ImplID: "secondary", MountPath: "/archive", Subpath: "/"}}
	items, err := s.list(ctx, v, "/")
	if err != nil || len(items) == 0 || items[0].Name != "archive" || !items[0].IsMountPoint {
		t.Fatalf("mount not synthesized: %+v %v", items, err)
	}
	if err := s.move(ctx, v, "/external.txt", "/archive/imported.txt", false, false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.stat(ctx, v, "/archive/imported.txt"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.stat(ctx, v, "/external.txt"); !storageNotFound(err) {
		t.Fatalf("source survived move: %v", err)
	}
}

func TestStorageNativeQuorumFailurePreservesPreviousVersion(t *testing.T) {
	ctx := context.Background()
	s := newStorageEngineTest(t, testStorageState())
	v, devices := addTestStoragePolicy(t, s, "native")
	s.mu.Lock()
	p := s.registry.Policies["test-policy"]
	p.Rules[0].MinReplicas = 2
	s.registry.Policies[p.ID] = p
	s.mu.Unlock()
	if _, err := s.put(ctx, v, "/report.txt", strings.NewReader("original"), false, ""); err != nil {
		t.Fatal(err)
	}
	devices["devB"].rejectPut.Store(true)
	if _, err := s.put(ctx, v, "/report.txt", strings.NewReader("replacement"), true, ""); storageStatus(err) != 503 {
		t.Fatalf("expected actual write quorum failure, got %v", err)
	}
	for _, id := range []string{"devA", "devB"} {
		raw, err := os.ReadFile(filepath.Join(devices[id].directory, "report.txt"))
		if err != nil || string(raw) != "original" {
			t.Fatalf("%s exposed a partially published write: %q, %v", id, raw, err)
		}
	}
}
