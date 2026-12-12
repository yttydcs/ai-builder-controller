package controllerpeer

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ai-builder/controller/internal/app"
	"github.com/ai-builder/controller/internal/testkit"
	"github.com/jackc/pgx/v5/pgxpool"
)

const proof = "test-owner-credential-at-least-32-characters"
const origin = "http://localhost:5173"

type readiness struct {
	URL    string `json:"url"`
	Cookie string `json:"cookie"`
	CSRF   string `json:"csrf"`
}

func TestClusterControllerPeer(t *testing.T) {
	dsn := testkit.Postgres(t)
	pool, err := pgxpool.New(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	var offset atomic.Int64
	now := func() time.Time { return time.Now().UTC().Add(time.Duration(offset.Load()) * time.Second) }
	a, err := app.New(t.Context(), app.Config{
		PostgresDSN: dsn, StorageDirectory: t.TempDir(), AdminToken: proof,
		AllowedOrigins: []string{origin}, Now: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	mux := http.NewServeMux()
	mux.Handle("/", a)
	mux.HandleFunc("POST /test/clock", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+proof {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var body struct{ Seconds int64 }
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 256)).Decode(&body) != nil || body.Seconds < 0 || body.Seconds > 86400 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		// Elapse idle time while keeping the simulated Nodes connected.
		clock := now().Add(time.Duration(body.Seconds) * time.Second)
		if _, err := pool.Exec(r.Context(), `UPDATE aib_cp_machines SET last_seen=$1
			WHERE NOT revoked AND instance_id<>'' AND last_seen IS NOT NULL`, clock); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		offset.Add(body.Seconds)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"ok":true}`)
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	state := bootstrap(t, server)

	ready := os.Getenv("AIB_CLUSTER_TEST_PEER")
	if ready == "" {
		res, err := server.Client().Get(server.URL + "/healthz")
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("PG-only peer health: HTTP %d", res.StatusCode)
		}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+"/test/clock", bytes.NewBufferString(`{"seconds":1}`))
		if err != nil {
			t.Fatal(err)
		}
		res, err = server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusForbidden {
			t.Fatalf("unauthenticated clock: HTTP %d", res.StatusCode)
		}
		return
	}
	raw, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(ready) {
		t.Fatal("peer readiness path must be absolute")
	}
	if err := os.WriteFile(ready+".tmp", raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(ready+".tmp", ready); err != nil {
		t.Fatal(err)
	}
	poll := time.NewTicker(50 * time.Millisecond)
	defer poll.Stop()
	deadline := time.NewTimer(2 * time.Minute)
	defer deadline.Stop()
	for {
		select {
		case err := <-a.Fatal():
			t.Fatal(err)
		case <-deadline.C:
			t.Fatal("Node did not stop the Controller peer")
		case <-poll.C:
			_, err := os.Stat(ready + ".stop")
			if err == nil {
				return
			}
			if !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
		}
	}
}

func bootstrap(t *testing.T, server *httptest.Server) readiness {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+"/api/v1/auth/bootstrap", bytes.NewBufferString(
		`{"name":"Cluster owner","email":"cluster-owner@example.test","password":"isolated controller peer fixture"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+proof)
	req.Header.Set("Origin", origin)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-AIBuilder-Request", "1")
	resp, err := server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var actor struct {
		CSRFToken string `json:"csrfToken"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&actor); err != nil {
		t.Fatal(err)
	}
	cookies := resp.Cookies()
	if resp.StatusCode != http.StatusOK || len(cookies) != 1 || actor.CSRFToken == "" {
		t.Fatalf("peer bootstrap failed: HTTP %d", resp.StatusCode)
	}
	return readiness{URL: server.URL, Cookie: cookies[0].String(), CSRF: actor.CSRFToken}
}
