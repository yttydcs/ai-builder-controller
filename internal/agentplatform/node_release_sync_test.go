package agentplatform

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const githubNodeRateLimitMessage = "GitHub API rate limit exceeded (HTTP 403); configure GITHUB_TOKEN or use a mirror URL."

type nodeReleaseTestTransport func(*http.Request) (*http.Response, error)

func (f nodeReleaseTestTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestNodeReleaseSyncReportsUpstreamHTTPError(t *testing.T) {
	f := setup(t)
	for _, tc := range []struct {
		status          int
		remaining, want string
	}{
		{403, "0", githubNodeRateLimitMessage},
		{403, "1", "Release source returned HTTP 403."},
		{404, "", "Release or repository not found at release source (HTTP 404)."},
		{503, "", "Release source returned HTTP 503."},
	} {
		t.Run(tc.want, func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-RateLimit-Remaining", tc.remaining)
				w.WriteHeader(tc.status)
				fmt.Fprint(w, `{"message":"upstream error"}`)
			}))
			defer upstream.Close()
			status, body := f.request("POST", releasesPath+"/sync", ownerToken, "", map[string]any{"sourceUrl": upstream.URL + "/releases"})
			expect(t, status, 502, body)
			if message := body["error"].(map[string]any)["message"]; message != tc.want {
				t.Fatalf("message = %q, want %q", message, tc.want)
			}
		})
	}
}

func TestNodeUpstreamScopesGitHubToken(t *testing.T) {
	t.Setenv("AI_BUILDER_GITHUB_TOKEN", "")
	t.Setenv("GITHUB_TOKEN", "fallback-fixture")
	type headerCheck struct {
		auth, accept, redirect string
	}
	checks := map[string]headerCheck{
		"https://api.github.com/releases":    {"Bearer fallback-fixture", "application/vnd.github+json", ""},
		"https://github.com/download":        {"Bearer fallback-fixture", "", "https://downloads.github.com/asset"},
		"https://downloads.github.com/asset": {"", "", ""},
		"https://mirror.example.test/binary": {"", "", ""},
		"https://api.github.com/priority":    {"Bearer preferred-fixture", "application/vnd.github+json", ""},
	}
	seen := map[string]int{}
	client := &http.Client{Transport: nodeReleaseTestTransport(func(r *http.Request) (*http.Response, error) {
		target := r.URL.String()
		want, ok := checks[target]
		if !ok {
			t.Errorf("unexpected request to %s", target)
		}
		seen[target]++
		if r.Header.Get("User-Agent") != "ai-builder-controller" || r.Header.Get("Accept") != want.accept || r.Header.Get("Authorization") != want.auth {
			t.Errorf("unexpected headers for %s", target)
		}
		resp := &http.Response{Request: r, StatusCode: http.StatusOK, Header: make(http.Header), Body: http.NoBody}
		if want.redirect != "" {
			resp.StatusCode = http.StatusFound
			resp.Header.Set("Location", want.redirect)
		}
		return resp, nil
	})}
	get := func(target string) {
		t.Helper()
		response, err := getNodeUpstream(t.Context(), client, target)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
	}
	get("https://api.github.com/releases")
	get("https://mirror.example.test/binary")
	get("https://github.com/download")
	t.Setenv("AI_BUILDER_GITHUB_TOKEN", "preferred-fixture")
	get("https://api.github.com/priority")
	for target := range checks {
		if seen[target] != 1 {
			t.Errorf("%s received %d requests", target, seen[target])
		}
	}
}

func TestAutomaticNodeReleaseCheckCachesAndSetsTarget(t *testing.T) {
	f := setup(t)
	admin := newAccount(f, "admin@example.test", "bootstrap", "")
	var metadataRequests, assetRequests atomic.Int32
	var limited atomic.Bool
	var sums strings.Builder
	files := map[string]string{}
	for _, name := range nodeBinaryNames {
		files[name] = "fixture for " + name
		fmt.Fprintf(&sums, "%s  %s\n", digest([]byte(files[name])), name)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases":
			metadataRequests.Add(1)
			if limited.Load() {
				w.Header().Set("X-RateLimit-Remaining", "0")
				w.WriteHeader(403)
				return
			}
			writeJSON(w, 200, []map[string]string{
				{"tag_name": "dev-3"},
				{"tag_name": "v2", "baseUrl": "/v2/"},
			})
		case "/v2/SHA256SUMS":
			assetRequests.Add(1)
			fmt.Fprint(w, sums.String())
		default:
			name := strings.TrimPrefix(r.URL.Path, "/v2/")
			if binary, ok := files[name]; ok {
				assetRequests.Add(1)
				fmt.Fprint(w, binary)
				return
			}
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	get := func() (map[string]any, map[string]any) {
		t.Helper()
		status, response := admin.request("GET", settingsPath, nil)
		expect(t, status, 200, response)
		settings := response["settings"].(map[string]any)
		return settings, settings["nodeUpdate"].(map[string]any)
	}
	settings, update := get()
	if update["autoCheck"] != false || update["autoSetTarget"] != false || update["checkIntervalMinutes"] != float64(30) {
		t.Fatal(settings)
	}
	check := func() {
		t.Helper()
		if err := f.server.checkAndSyncNodeRelease(t.Context()); err != nil {
			t.Fatal(err)
		}
	}

	input := testNodeSettings("v1", "manual")
	config := input["nodeUpdate"].(map[string]any)
	config["channel"], config["releaseSourceUrl"] = "stable", upstream.URL+"/releases"
	config["autoCheck"], config["autoSetTarget"], config["checkIntervalMinutes"] = true, true, 5
	status, result := admin.withKey("PUT", settingsPath, input, f.key())
	expect(t, status, 200, result)
	check()
	settings, update = get()
	if settings["version"] != float64(3) || update["targetVersion"] != "v2" ||
		update["latestAvailableVersion"] != "v2" || update["lastCheckedAt"] != f.now().Format(time.RFC3339) || update["lastCheckError"] != nil {
		t.Fatal(settings)
	}
	for platform, name := range nodeBinaryNames {
		file, artifact, err := f.server.openNodeArtifact("v2", platform)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(file)
		file.Close()
		if err != nil || string(data) != files[name] || artifact.SHA256 != digest(data) {
			t.Fatalf("%s: incorrect cached artifact: %v", platform, err)
		}
	}
	f.restart()
	check()
	f.advance(5 * time.Minute)
	check()
	settings, update = get()
	if metadataRequests.Load() != 2 || assetRequests.Load() != 4 || settings["version"] != float64(3) ||
		update["lastCheckedAt"] != f.now().Format(time.RFC3339) {
		t.Fatalf("unexpected repeat check: metadata=%d assets=%d settings=%v", metadataRequests.Load(), assetRequests.Load(), settings)
	}

	f.advance(5 * time.Minute)
	limited.Store(true)
	check()
	settings, update = get()
	lastCheckedAt := f.now().Format(time.RFC3339)
	if settings["version"] != float64(3) || update["lastCheckedAt"] != lastCheckedAt || update["latestAvailableVersion"] != "v2" ||
		update["lastCheckError"] != githubNodeRateLimitMessage {
		t.Fatal(settings)
	}

	// An older client can save its settings without sending the new options or status fields.
	input["expectedVersion"] = 3
	config["targetVersion"] = "v2"
	delete(config, "autoCheck")
	delete(config, "autoSetTarget")
	config["lastCheckedAt"], config["lastCheckError"], config["latestAvailableVersion"] = nil, "overwritten", "v9"
	config["checkIntervalMinutes"] = 4
	status, result = admin.withKey("PUT", settingsPath, input, f.key())
	expect(t, status, 400, result)
	config["checkIntervalMinutes"] = 0
	status, result = admin.withKey("PUT", settingsPath, input, f.key())
	expect(t, status, 200, result)
	_, update = get()
	if update["autoCheck"] != true || update["autoSetTarget"] != true || update["checkIntervalMinutes"] != float64(30) ||
		update["lastCheckedAt"] != lastCheckedAt || update["lastCheckError"] != githubNodeRateLimitMessage || update["latestAvailableVersion"] != "v2" {
		t.Fatal(update)
	}
	input["expectedVersion"] = 4
	config["channel"] = "pinned"
	status, result = admin.withKey("PUT", settingsPath, input, f.key())
	expect(t, status, 200, result)
	_, update = get()
	if update["lastCheckError"] != nil || update["lastCheckedAt"] != lastCheckedAt || update["latestAvailableVersion"] != "v2" {
		t.Fatal(update)
	}
	limited.Store(false)
	f.advance(30 * time.Minute)
	check()
	settings, update = get()
	if settings["version"] != float64(5) || update["targetVersion"] != "v2" || update["lastCheckError"] != nil ||
		update["lastCheckedAt"] != f.now().Format(time.RFC3339) || metadataRequests.Load() != 4 || assetRequests.Load() != 4 {
		t.Fatal(settings)
	}
}
