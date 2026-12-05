package agentplatform

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type disconnectedResourceWriter struct {
	header    http.Header
	status    int
	attempted bool
}

func (w *disconnectedResourceWriter) Header() http.Header    { return w.header }
func (w *disconnectedResourceWriter) WriteHeader(status int) { w.status = status }
func (w *disconnectedResourceWriter) Write(_ []byte) (int, error) {
	w.attempted = true
	return 0, io.ErrClosedPipe
}

func TestResourceAtomicReplaySurvivesLostResponseAndRestart(t *testing.T) {
	f, owner, _ := personalClients(t)
	input := map[string]any{"name": "Private instructions", "kind": "text", "filename": "AGENTS.md", "content": "REPLAY_SECRET_CONFIGURATION_123"}
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	key := f.key()
	request := httptest.NewRequest("POST", "http://controller/api/v1/configurations", bytes.NewReader(raw))
	request.AddCookie(owner.cookie)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", "http://localhost:5173")
	request.Header.Set("X-CSRF-Token", owner.csrf)
	request.Header.Set("Idempotency-Key", key)
	w := &disconnectedResourceWriter{header: http.Header{}}
	f.server.ServeHTTP(w, request)
	if w.status != 201 || !w.attempted {
		t.Fatal("injected lost response did not reach the committed mutation")
	}
	status, result := owner.withKey("POST", "/api/v1/configurations", input, key)
	expect(t, status, 201, result)
	id := result["configuration"].(map[string]any)["id"]
	if len(f.server.resources.state.Records) != 1 {
		t.Fatal("lost response duplicated the resource")
	}
	f.restart()
	status, result = owner.withKey("POST", "/api/v1/configurations", input, key)
	expect(t, status, 201, result)
	if result["configuration"].(map[string]any)["id"] != id || len(f.server.resources.state.Records) != 1 {
		t.Fatal("restart lost the atomic resource replay receipt")
	}
	input["content"] = "different"
	status, result = owner.withKey("POST", "/api/v1/configurations", input, key)
	expect(t, status, 409, result)
	manifest, err := os.ReadFile(filepath.Join(f.server.resources.directory, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(manifest, []byte("REPLAY_SECRET_CONFIGURATION_123")) {
		t.Fatal("metadata replay ledger leaked plaintext configuration")
	}
}

func personalClients(t *testing.T) (*fixture, *accountClient, *accountClient) {
	f := setup(t)
	first := newAccount(f, "resource-owner@example.test", "bootstrap", "")
	project := first.project("Invitation only")
	second := newAccount(f, "another-owner@example.test", "register", first.invite(project, "viewer", "another-owner@example.test"))
	return f, first, second
}

func resourceDownload(client *accountClient, path string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "http://controller"+path, nil)
	r.AddCookie(client.cookie)
	w := httptest.NewRecorder()
	client.f.server.ServeHTTP(w, r)
	return w
}

func TestResourceAssetsPrivateBoundariesPersistenceAndPreview(t *testing.T) {
	f, owner, other := personalClients(t)
	// This prefix is sniffable PNG data; previews do not execute or decode uploaded files.
	content := []byte("\x89PNG\r\n\x1a\nprivate-pixels")
	body := map[string]any{"name": "图片.png", "contentBase64": base64.StdEncoding.EncodeToString(content)}
	key := f.key()
	status, result := owner.withKey("POST", "/api/v1/assets", body, key)
	expect(t, status, 201, result)
	asset := result["asset"].(map[string]any)
	id := asset["id"].(string)
	if asset["mediaType"] != "image/png" || asset["previewable"] != true || asset["version"] != float64(1) {
		t.Fatal(asset)
	}
	status, replay := owner.withKey("POST", "/api/v1/assets", body, key)
	expect(t, status, 201, replay)
	if replay["asset"].(map[string]any)["id"] != id {
		t.Fatal("upload duplicated after retry")
	}
	status, result = owner.withKey("POST", "/api/v1/assets", map[string]any{"name": "different", "contentBase64": ""}, key)
	expect(t, status, 409, result)
	status, result = other.request("GET", "/api/v1/assets", nil)
	expect(t, status, 200, result)
	if len(result["assets"].([]any)) != 0 {
		t.Fatal("another account listed private assets")
	}
	for _, path := range []string{"/api/v1/assets/" + id, "/api/v1/assets/" + id + "/content"} {
		if response := resourceDownload(other, path); response.Code != 404 {
			t.Fatal(response.Code)
		}
	}
	status, result = other.request("POST", "/api/v1/assets/"+id, map[string]any{"name": "stolen.png", "expectedVersion": 1})
	expect(t, status, 404, result)
	status, result = owner.request("POST", "/api/v1/assets/"+id, map[string]any{"name": "renamed.png", "expectedVersion": 1})
	expect(t, status, 200, result)
	status, result = owner.request("POST", "/api/v1/assets/"+id+"/delete", map[string]any{"expectedVersion": 1})
	expect(t, status, 409, result)
	f.restart()
	response := resourceDownload(owner, "/api/v1/assets/"+id+"/content?preview=1")
	if response.Code != 200 || !bytes.Equal(response.Body.Bytes(), content) || response.Header().Get("Content-Type") != "image/png" || !strings.HasPrefix(response.Header().Get("Content-Disposition"), "inline;") || response.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal(response.Code, response.Header())
	}
	response = resourceDownload(owner, "/api/v1/assets/"+id+"/content")
	if !strings.HasPrefix(response.Header().Get("Content-Disposition"), "attachment;") {
		t.Fatal(response.Header())
	}
	status, result = owner.request("POST", "/api/v1/assets/"+id+"/delete", map[string]any{"expectedVersion": 2})
	expect(t, status, 200, result)
	if resourceDownload(owner, "/api/v1/assets/"+id+"/content").Code != 404 {
		t.Fatal("deleted asset remained accessible")
	}
}

func TestResourceConfigurationsEncryptedAndOptimisticallyVersioned(t *testing.T) {
	f, owner, other := personalClients(t)
	text := "---\nname: test\n---\nPRIVATE_SKILL_CONTENT_123\n"
	input := map[string]any{"name": "Private skill", "kind": "skill", "filename": "SKILL.md", "content": text}
	status, result := owner.request("POST", "/api/v1/configurations", input)
	expect(t, status, 201, result)
	metadata := result["configuration"].(map[string]any)
	id := metadata["id"].(string)
	if metadata["content"] != nil || metadata["blobId"] != nil || metadata["ownerId"] != nil {
		t.Fatal("mutation exposed private storage details/content")
	}
	status, result = other.request("GET", "/api/v1/configurations/"+id, nil)
	expect(t, status, 404, result)
	for _, file := range []string{filepath.Join(f.server.resources.directory, "manifest.json"), f.server.resources.blobPath(f.server.resources.state.Records[id].BlobID)} {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, []byte("PRIVATE_SKILL_CONTENT_123")) {
			t.Fatal("configuration plaintext persisted outside encryption")
		}
	}
	input["content"], input["expectedVersion"] = text+"Edited\n", 1
	status, result = owner.request("POST", "/api/v1/configurations/"+id, input)
	expect(t, status, 200, result)
	status, result = owner.request("POST", "/api/v1/configurations/"+id, input)
	expect(t, status, 409, result)
	f.restart()
	status, result = owner.request("GET", "/api/v1/configurations/"+id, nil)
	expect(t, status, 200, result)
	if result["configuration"].(map[string]any)["content"] != text+"Edited\n" {
		t.Fatal("content did not persist across restart")
	}
	download := resourceDownload(owner, "/api/v1/configurations/"+id+"/export")
	if download.Code != 200 || download.Body.String() != text+"Edited\n" || !strings.HasPrefix(download.Header().Get("Content-Disposition"), "attachment;") {
		t.Fatal(download.Code)
	}
	status, result = other.request("POST", "/api/v1/configurations/"+id+"/delete", map[string]any{"expectedVersion": 2})
	expect(t, status, 404, result)
	status, result = owner.request("POST", "/api/v1/configurations/"+id+"/delete", map[string]any{"expectedVersion": 2})
	expect(t, status, 200, result)
}

func TestResourceInvalidPathsMIMEAndAuthentication(t *testing.T) {
	f, owner, _ := personalClients(t)
	for _, name := range []string{"../escape.txt", `C:\secret`, "a/b", ".", "CON.txt", "newline\r\n.txt"} {
		status, value := owner.request("POST", "/api/v1/assets", map[string]any{"name": name, "contentBase64": ""})
		expect(t, status, 400, value)
	}
	status, result := owner.request("POST", "/api/v1/assets", map[string]any{"name": "bad.png", "contentBase64": "not-base64!"})
	expect(t, status, 400, result)
	status, result = owner.request("POST", "/api/v1/assets", map[string]any{"name": "document.svg", "contentBase64": base64.StdEncoding.EncodeToString([]byte(`<svg onload="alert(1)"></svg>`))})
	expect(t, status, 201, result)
	id := result["asset"].(map[string]any)["id"].(string)
	if resourceDownload(owner, "/api/v1/assets/"+id+"/content?preview=1").Code != 415 {
		t.Fatal("active SVG was allowed as inline content")
	}
	status, result = f.request("GET", "/api/v1/assets", ownerToken, "", nil)
	expect(t, status, 403, result)
	status, result = f.request("GET", "/api/v1/assets", "", "", nil)
	expect(t, status, 401, result)
	status, result, _ = accountRequest(f, "POST", "/api/v1/assets", map[string]any{"name": "csrf.txt", "contentBase64": ""}, owner.cookie, "", f.key(), "", "http://localhost:5173")
	expect(t, status, 403, result)
	status, result = owner.request("POST", "/api/v1/configurations", map[string]any{"name": "bad", "kind": "json", "filename": "file.json", "content": "{"})
	expect(t, status, 400, result)
	status, result = owner.request("POST", "/api/v1/configurations", map[string]any{"name": "bad", "kind": "text", "filename": "file.txt", "content": "text\x00"})
	expect(t, status, 400, result)
}

func TestResourceLimitsProvenanceAndOrphanRecovery(t *testing.T) {
	f, owner, other := personalClients(t)
	f.server.resources.limits.MaxAssetBytes = 8
	status, result := owner.request("POST", "/api/v1/assets", map[string]any{"name": "large.txt", "contentBase64": base64.StdEncoding.EncodeToString([]byte("0123456789"))})
	expect(t, status, 413, result)
	f.server.resources.limits.MaxAccountBytes = 1
	status, result = owner.request("POST", "/api/v1/assets", map[string]any{"name": "quota.txt", "contentBase64": base64.StdEncoding.EncodeToString([]byte("12"))})
	expect(t, status, 507, result)
	f.server.resources.limits.MaxAccountBytes = 256 << 20
	f.server.resources.limits.MaxAssetBytes = 16 << 20
	machine, _, _ := f.machine("linux", 2)
	id, _ := f.open(machine, "/work")
	status, result = other.request("POST", "/api/v1/assets", map[string]any{"name": "foreign.txt", "contentBase64": "", "sessionId": id})
	expect(t, status, 404, result)
	status, result = owner.request("POST", "/api/v1/assets", map[string]any{"name": "own.txt", "contentBase64": "", "sessionId": id})
	expect(t, status, 201, result)
	orphan := f.server.resources.blobPath("blob_orphan")
	partial := filepath.Join(f.server.resources.directory, ".resource-partial")
	if err := os.WriteFile(orphan, []byte("uncommitted"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(partial, []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	f.restart()
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatal("orphan was not cleaned", err)
	}
	if _, err := os.Stat(partial); !os.IsNotExist(err) {
		t.Fatal("partial transaction was not cleaned", err)
	}
}

func TestResourceCorruptManifestDoesNotResetData(t *testing.T) {
	f := setup(t)
	directory := f.server.resources.directory
	if err := f.server.Close(); err != nil {
		t.Fatal(err)
	}
	f.server = nil
	file := filepath.Join(directory, "manifest.json")
	broken := []byte(`{"version":999,"records":{},"replays":{}}`)
	if err := os.WriteFile(file, broken, 0600); err != nil {
		t.Fatal(err)
	}
	server, err := NewServer(Config{StateFile: f.path, AdminToken: ownerToken})
	if err == nil {
		server.Close()
		t.Fatal("unsupported resource state was silently reset")
	}
	after, readErr := os.ReadFile(file)
	if readErr != nil || !bytes.Equal(after, broken) {
		t.Fatal("invalid manifest was changed")
	}
}

func TestResourceLargeRequestBoundedBeforeDecode(t *testing.T) {
	f, owner, _ := personalClients(t)
	f.server.resources.limits.MaxAssetBytes = 1
	raw, _ := json.Marshal(map[string]any{"name": "x", "contentBase64": strings.Repeat("A", 10000)})
	r := httptest.NewRequest("POST", "http://controller/api/v1/assets", bytes.NewReader(raw))
	r.AddCookie(owner.cookie)
	r.Header.Set("Origin", "http://localhost:5173")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-CSRF-Token", owner.csrf)
	r.Header.Set("Idempotency-Key", f.key())
	w := httptest.NewRecorder()
	f.server.ServeHTTP(w, r)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatal(w.Code)
	}
}
