package agentplatform

import (
	"bytes"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

const settingsPath = "/api/v1/system-settings"
const releasesPath = "/api/v1/node-releases"

func testNodeSettings(target, rollout string) map[string]any {
	return map[string]any{"expectedVersion": 1, "nodeUpdate": map[string]any{
		"channel": "dev", "targetVersion": target, "rolloutMode": rollout,
		"requireIdle": true, "releaseSourceUrl": "https://mirror.example.test/releases/",
	}}
}

func otaUpload(t *testing.T, f *fixture, admin *accountClient, version, checksum, data string) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	for key, value := range map[string]string{"version": version, "os": "linux", "arch": "amd64", "sha256": checksum} {
		if err := form.WriteField(key, value); err != nil {
			t.Fatal(err)
		}
	}
	file, err := form.CreateFormFile("file", "ignored")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(file, data)
	if err := form.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, nodeReleaseUploadPath, &body)
	req.Header.Set("Content-Type", form.FormDataContentType())
	req.Header.Set("Origin", "http://localhost:5173")
	req.Header.Set("X-CSRF-Token", admin.csrf)
	req.AddCookie(admin.cookie)
	w := httptest.NewRecorder()
	f.server.ServeHTTP(w, req)
	return w
}

func TestSystemSettingsAuthorizationLockAndPersistence(t *testing.T) {
	f := setup(t)
	admin := newAccount(f, "admin@example.test", "bootstrap", "")
	project := admin.project("Shared")
	member := newAccount(f, "member@example.test", "register", admin.invite(project, "admin", "member@example.test"))
	status, value := member.request("GET", settingsPath, nil)
	expect(t, status, 403, value)
	status, value = member.request("GET", releasesPath, nil)
	expect(t, status, 403, value)
	status, value = admin.request("GET", settingsPath, nil)
	expect(t, status, 200, value)
	if value["settings"].(map[string]any)["nodeUpdate"].(map[string]any)["requireIdle"] != true {
		t.Fatal(value)
	}

	input := testNodeSettings("dev-2", "manual")
	status, value, _ = accountRequest(f, "PUT", settingsPath, input, admin.cookie, "", f.key(), "", "http://localhost:5173")
	expect(t, status, 403, value)
	status, value = admin.withKey("PUT", settingsPath, input, "")
	expect(t, status, 400, value)
	key := f.key()
	status, saved := admin.withKey("PUT", settingsPath, input, key)
	expect(t, status, 200, saved)
	status, value = admin.withKey("PUT", settingsPath, input, key)
	expect(t, status, 200, value)
	if !reflect.DeepEqual(saved, value) {
		t.Fatalf("replayed settings differ: %v", value)
	}
	status, value = admin.withKey("PUT", settingsPath, input, f.key())
	expect(t, status, 409, value)
	f.restart()
	status, value = admin.request("GET", settingsPath, nil)
	expect(t, status, 200, value)
	if !reflect.DeepEqual(saved, value) {
		t.Fatalf("persisted settings differ: %v", value)
	}
}

func TestNodeReleaseSyncSourcesAndChecksum(t *testing.T) {
	f := setup(t)
	type artifactSet map[string]string
	files := artifactSet{
		"ai-builder-node-linux-amd64":       "linux x64",
		"ai-builder-node-linux-arm64":       "linux arm64",
		"ai-builder-node-windows-amd64.exe": "windows x64",
	}
	var sums strings.Builder
	for name, content := range files {
		fmt.Fprintf(&sums, "%s  %s\n", digest([]byte(content)), name)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/example/node/releases":
			assets := []map[string]string{{"name": "SHA256SUMS", "browser_download_url": "http://" + r.Host + "/v1/SHA256SUMS"}}
			for name := range files {
				assets = append(assets, map[string]string{"name": name, "browser_download_url": "http://" + r.Host + "/v1/" + name})
			}
			writeJSON(w, 200, []any{map[string]any{"tag_name": "v1", "assets": assets}})
		case "/custom/manifest.json":
			writeJSON(w, 200, map[string]any{"version": "dev-5", "channel": "dev", "commit": "abc1234"})
		case "/flat/SHA256SUMS", "/v1/SHA256SUMS", "/mirror/dev-2/SHA256SUMS", "/mirror/dev-3/SHA256SUMS", "/custom/SHA256SUMS":
			fmt.Fprint(w, sums.String())
		default:
			parts := strings.Split(r.URL.Path, "/")
			if data, ok := files[parts[len(parts)-1]]; ok && !strings.HasPrefix(r.URL.Path, "/flat/dev-4/") {
				if strings.HasPrefix(r.URL.Path, "/mirror/dev-3/") && strings.HasSuffix(r.URL.Path, "linux-arm64") {
					data = "invalid"
				}
				fmt.Fprint(w, data)
				return
			}
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()
	for _, tc := range []struct {
		source, version string
		want            int
	}{
		{"/repos/example/node/releases", "", 200},
		{"/mirror/", "dev-2", 200},
		{"/mirror/", "dev-3", 422},
		{"/flat/", "dev-4", 200},
		{"/custom/manifest.json", "dev-5", 200},
	} {
		status, value := f.request("POST", releasesPath+"/sync", ownerToken, "", map[string]any{"sourceUrl": upstream.URL + tc.source, "version": tc.version})
		expect(t, status, tc.want, value)
		if tc.want == 200 && len(value["release"].(map[string]any)["artifacts"].(map[string]any)) != 3 {
			t.Fatal(value)
		}
	}
	status, value := f.request("GET", releasesPath, ownerToken, "", nil)
	expect(t, status, 200, value)
	if len(value["releases"].([]any)) != 4 {
		t.Fatal(value)
	}
}

func TestNodeOTAAutomaticAndManualLifecycle(t *testing.T) {
	f := setup(t)
	admin := newAccount(f, "admin@example.test", "bootstrap", "")
	const target = "dev-2"
	const binary = "fake Node binary"
	for _, tc := range []struct {
		version, checksum, data string
		want                    int
	}{
		{"../outside", "", binary, 400},
		{target, strings.Repeat("a", 64), binary, 422},
		{target, "", binary, 200},
		{target, "", "another binary", 409},
	} {
		w := otaUpload(t, f, admin, tc.version, tc.checksum, tc.data)
		expect(t, w.Code, tc.want, w.Body.String())
	}
	status, value := admin.withKey("PUT", settingsPath, testNodeSettings(target, "auto_when_idle"), f.key())
	expect(t, status, 200, value)
	status, value = admin.request("DELETE", releasesPath+"/"+target, nil)
	expect(t, status, 409, value)

	status, value = f.request("POST", "/api/v1/enrollment-tokens", ownerToken, f.key(), map[string]any{"name": "OTA Node"})
	expect(t, status, 201, value)
	report := f.report("linux", "first", 2)
	report["name"], report["version"], report["selfUpdateMode"], report["selfUpdate"] = "OTA Node", "dev-1", "binary", true
	report["nodeChannel"], report["nodeCommit"], report["buildTime"] = "dev", "abc1234", "2026-12-08T14:00:00Z"
	delete(report, "activeSessionIds")
	status, value = f.request("POST", "/api/v1/machines/enroll", value["enrollmentToken"].(string), "", report)
	expect(t, status, 201, value)
	id, token := value["machineId"].(string), value["nodeToken"].(string)
	machine := func() map[string]any {
		t.Helper()
		status, result := f.request("GET", "/api/v1/machines", ownerToken, "", nil)
		expect(t, status, 200, result)
		return result["machines"].([]any)[0].(map[string]any)
	}
	if m := machine(); m["version"] != "dev-1" || m["nodeChannel"] != "dev" || m["nodeCommit"] != "abc1234" || m["buildTime"] != report["buildTime"] || m["updateStatus"] != "idle" {
		t.Fatal(m)
	}
	base := "/api/v1/machines/" + id
	heartbeat := func() {
		t.Helper()
		status, value := f.request("POST", base+"/heartbeat", token, "", report)
		expect(t, status, 200, value)
	}
	delete(report, "name")
	report["activeSessionIds"] = []string{}
	heartbeat()
	heartbeat()
	status, value = f.request("GET", base+"/commands", token, "", nil)
	expect(t, status, 200, value)
	commands := value["commands"].([]any)
	if len(commands) != 1 {
		t.Fatal(commands)
	}
	command := commands[0].(map[string]any)
	payload := command["payload"].(map[string]any)
	if command["type"] != "self_update" || payload["sha256"] != digest([]byte(binary)) || payload["version"] != target || payload["requireIdle"] != true {
		t.Fatal(command)
	}
	status, value = admin.request("POST", "/api/v1/machines/update-batch", map[string]any{"machineIds": []string{id, "missing-device"}})
	expect(t, status, 202, value)
	if len(value["queued"].([]any)) != 0 || len(value["skipped"].([]any)) != 1 || len(value["failed"].([]any)) != 1 {
		t.Fatal(value)
	}
	f.restart()
	if m := machine(); m["updateStatus"] != "pending" {
		t.Fatal(m)
	}
	download := func(token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", base+"/node-releases/"+target+"/binary/linux/amd64", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		f.server.ServeHTTP(w, req)
		return w
	}
	w := download(ownerToken)
	expect(t, w.Code, 403, w.Body.String())
	w = download(token)
	expect(t, w.Code, 200, w.Body.String())
	if w.Body.String() != binary || w.Header().Get("X-Checksum-SHA256") != payload["sha256"] || machine()["updateStatus"] != "downloading" {
		t.Fatal("download bytes, digest or machine state differ")
	}
	status, value = f.request("POST", base+"/commands/"+command["id"].(string)+"/result", token, "", map[string]any{"ok": false, "error": "bad binary"})
	expect(t, status, 200, value)
	heartbeat()
	f.restart()
	heartbeat()
	status, value = f.request("GET", base+"/commands", token, "", nil)
	expect(t, status, 200, value)
	if len(value["commands"].([]any)) != 0 || machine()["updateError"] != "bad binary" {
		t.Fatal(value)
	}
	status, value = admin.request("POST", "/api/v1/machines/update-batch", map[string]any{"force": true})
	expect(t, status, 202, value)
	if value["targetVersion"] != target || !reflect.DeepEqual(value["queued"], []any{id}) || len(value["failed"].([]any)) != 0 {
		t.Fatal(value)
	}
	update := value["results"].([]any)[0].(map[string]any)
	status, value = f.request("POST", base+"/commands/"+update["commandId"].(string)+"/result", token, "", map[string]any{"ok": true, "restarting": true, "version": target})
	expect(t, status, 200, value)
	if machine()["updateStatus"] != "restarting" {
		t.Fatal("success receipt did not enter restarting")
	}
	report["version"], report["instanceId"], report["nodeCommit"] = target, "second", "abc5678"
	heartbeat()
	if m := machine(); m["updateStatus"] != "idle" || m["version"] != target || m["nodeCommit"] != "abc5678" {
		t.Fatal(m)
	}
}

func TestLegacyNodeCommandsOmitMultiHostGitCredentials(t *testing.T) {
	f := setup(t)
	id, token, report := f.machine("linux", 1)
	f.open(id, "/work")
	f.server.store.mu.Lock()
	st := &f.server.store.state
	single, err := f.server.store.seal([]byte(`{"kind":"https"}`))
	if err != nil {
		f.server.store.mu.Unlock()
		t.Fatal(err)
	}
	multi, err := f.server.store.seal([]byte(`{"git.example.test":{"kind":"https"}}`))
	if err != nil {
		f.server.store.mu.Unlock()
		t.Fatal(err)
	}
	open := st.Commands[len(st.Commands)-1]
	open.GitCredentialsCipher, open.GitCredentialCipher = multi, single
	st.Commands = append(st.Commands, &commandRecord{InstanceID: report["instanceId"].(string),
		Command:              Command{ID: "repo-sync", Type: "repo_sync", MachineID: id, Payload: map[string]any{}},
		GitCredentialsCipher: multi, GitCredentialCipher: single})
	f.server.store.mu.Unlock()
	for _, modern := range []bool{false, true} {
		report["workspaceRuntime"] = modern
		status, value := f.request("POST", "/api/v1/machines/"+id+"/heartbeat", token, "", report)
		expect(t, status, 200, value)
		status, value = f.request("GET", "/api/v1/machines/"+id+"/commands", token, "", nil)
		expect(t, status, 200, value)
		commands := value["commands"].([]any)
		if len(commands) != 2 {
			t.Fatal(commands)
		}
		for _, command := range commands {
			payload := command.(map[string]any)["payload"].(map[string]any)
			if payload["gitCredential"] == nil || (payload["gitCredentials"] != nil) != modern {
				t.Fatalf("unexpected Git credentials for workspaceRuntime=%t", modern)
			}
		}
	}
}
