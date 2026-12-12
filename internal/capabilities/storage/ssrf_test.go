package storage

import (
	"crypto/aes"
	"crypto/cipher"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/ai-builder/controller/internal/testkit"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestStorageDriversRejectLoopbackAtDial(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	store := openStorageTest(t, false, storageTestView())
	webdav := testStorageDevice(t, store, "webdav", map[string]any{"endpointUrl": server.URL + "/dav"})
	if _, err := webdav.Quota(t.Context()); err == nil {
		t.Fatal("WebDAV connected to a private endpoint")
	}
	s3 := testStorageDevice(t, store, "s3", map[string]any{"endpoint": server.URL, "bucket": "bucket", "accessKeyId": "fixture", "secretAccessKey": "fixture"})
	if _, err := s3.Quota(t.Context()); err == nil {
		t.Fatal("S3 connected to a private endpoint")
	}
	if hits.Load() != 0 {
		t.Fatalf("loopback received %d requests", hits.Load())
	}
}

func openStorageTest(t *testing.T, private bool, view View) *Store {
	t.Helper()
	pool, err := pgutil.OpenPool(t.Context(), testkit.Postgres(t), 4, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	key, err := aes.NewCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(key)
	if err != nil {
		t.Fatal(err)
	}
	store, err := OpenStore(Config{Pool: pool, Cipher: aead, StorageDirectory: t.TempDir(), AllowPrivateStorageEndpoints: private}, view, time.Now, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	return store
}

func storageTestView() View {
	return View{
		Users:       func() map[string]string { return map[string]string{"user_fixture": "Storage fixture"} },
		Projects:    func() map[string]string { return map[string]string{} },
		HasUser:     func(user string) bool { return user == "user_fixture" },
		IsAdmin:     func(user string) bool { return user == "user_fixture" },
		ProjectRole: func(string, string) string { return "" },
		Machine:     func(string) NodeIdentity { return NodeIdentity{} },
	}
}
