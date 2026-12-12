package app

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ai-builder/controller/internal/testkit"
)

func TestAppPostgresUpstreamNodeRelease(t *testing.T) {
	const version = "v1.2.3"
	const signature = "abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab"
	binaries := map[string][]byte{
		"linux-amd64":       bytes.Repeat([]byte("controller OTA"), 100000),
		"linux-arm64":       []byte("ARM64 fixture"),
		"windows-amd64.exe": []byte("Windows fixture"),
	}
	var checksums strings.Builder
	for name, binary := range binaries {
		fmt.Fprintf(&checksums, "%x  %s\n", sha256.Sum256(binary), name)
	}
	var corrupt atomic.Bool
	corrupt.Store(true)
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := path.Base(r.URL.Path)
		switch name {
		case "manifest.json":
			_ = json.NewEncoder(w).Encode(map[string]string{"version": version, "channel": "stable", "baseUrl": "/assets/"})
		case "SHA256SUMS":
			fmt.Fprint(w, checksums.String())
		case "linux-amd64.sig":
			fmt.Fprint(w, signature)
		default:
			body, ok := binaries[name]
			if !ok {
				http.NotFound(w, r)
				return
			}
			if name == "linux-arm64" && corrupt.Load() {
				body = []byte("damaged fixture")
			}
			_, _ = w.Write(body)
		}
	}))
	defer mirror.Close()
	cfg := appTestConfig(t, testkit.Postgres(t))
	cfg.Now = time.Now
	a, owner := serveApp(t, cfg)
	owner.signIn("bootstrap", "ota-mirror@example.test", "")
	in := fmt.Sprintf(`{"channel":"stable","sourceUrl":%q}`, mirror.URL+"/manifest.json")
	owner.account("/api/v1/node-releases/sync", in, http.StatusUnprocessableEntity)
	var count int
	require(t, a.data.QueryRow(t.Context(), `SELECT count(*) FROM aib_node_artifacts WHERE version=$1`, version).Scan(&count))
	if count != 0 {
		t.Fatalf("partial release persisted %d artifact chunks", count)
	}
	corrupt.Store(false)
	out := owner.account("/api/v1/node-releases/sync", in, http.StatusOK)["release"].(map[string]any)
	if out["version"] != version || len(out["artifacts"].(map[string]any)) != len(binaries) {
		t.Fatal(out)
	}
	require(t, a.data.QueryRow(t.Context(), `SELECT count(*) FROM aib_node_artifacts WHERE version=$1`, version).Scan(&count))
	if count != 4 {
		t.Fatalf("expected four artifact chunks, got %d", count)
	}
	cfgURL := mirror.URL + "/manifest.json"
	settings := fmt.Sprintf(`{"expectedVersion":1,"nodeUpdate":{"channel":"stable","releaseSourceUrl":%q,"rolloutMode":"manual","requireIdle":true,"autoCheck":true,"autoSetTarget":true,"checkIntervalMinutes":30}}`, cfgURL)
	owner.request("PUT", "/api/v1/system-settings", settings, "", "5a2b8d2f-97ab-4bc7-8c00-000000000001", 200)
	require(t, a.checkNodeReleases(t.Context(), cfg))
	current, err := a.control.Identity.Settings(t.Context())
	require(t, err)
	batch := owner.account("/api/v1/machines/update-batch", `{"machineIds":["missing-machine"]}`, 202)
	if len(batch["failed"].([]any)) != 1 || batch["targetVersion"] != version {
		t.Fatal(batch)
	}
	if current.NodeUpdate.TargetVersion != version || current.NodeUpdate.LatestAvailableVersion != version || current.NodeUpdate.LastCheckedAt == nil {
		t.Fatal(current.NodeUpdate)
	}
}
