package agentplatform

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// Invoked only by the sibling Node integration test. The test peer owns an
// isolated store; no production-only diagnostics or dependencies are needed.
func TestClusterControllerPeer(t *testing.T) {
	ready := os.Getenv("AIB_CLUSTER_TEST_PEER")
	if ready == "" {
		t.Skip("cross-module test helper")
	}
	var offset atomic.Int64
	base := time.Now().UTC()
	s, err := NewServer(Config{StateFile: filepath.Join(filepath.Dir(ready), "controller-state.json"), AdminToken: ownerToken, AllowedOrigins: []string{"http://localhost:5173"}, Now: func() time.Time { return base.Add(time.Duration(offset.Load()) * time.Second) }})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	f := &fixture{t: t, server: s, clock: base}
	owner := newAccount(f, "cluster-owner@example.test", "bootstrap", "")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/test/clock" {
			if r.Header.Get("Authorization") != "Bearer "+ownerToken {
				w.WriteHeader(403)
				return
			}
			var body struct{ Seconds int64 }
			if json.NewDecoder(r.Body).Decode(&body) != nil || body.Seconds < 0 || body.Seconds > 86400 {
				w.WriteHeader(400)
				return
			}
			offset.Add(body.Seconds)
			s.store.mu.Lock()
			next, err := cloneState(s.store.state)
			if err == nil {
				for _, m := range next.Machines {
					if !m.Machine.Revoked {
						m.Machine.LastSeen = s.now()
					}
				}
				err = s.saveRuntimeState(next)
			}
			s.store.mu.Unlock()
			if err != nil {
				w.WriteHeader(500)
				return
			}
			writeJSON(w, 200, map[string]bool{"ok": true})
			return
		}
		s.ServeHTTP(w, r)
	}))
	defer server.Close()
	raw, _ := json.Marshal(map[string]string{"url": server.URL, "cookie": owner.cookie.String(), "csrf": owner.csrf})
	if err := os.WriteFile(ready, raw, 0600); err != nil {
		t.Fatal(err)
	}
	select {}
}
