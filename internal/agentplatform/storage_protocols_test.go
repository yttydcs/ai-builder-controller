package agentplatform

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"golang.org/x/net/webdav"
)

func storageProtocolCall(f *fixture, method, p, body string, headers map[string]string, account *accountClient) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://controller"+p, strings.NewReader(body))
	for key, value := range headers {
		r.Header.Set(key, value)
	}
	if account != nil {
		r.AddCookie(account.cookie)
		r.Header.Set("Origin", "http://localhost:5173")
		r.Header.Set("X-CSRF-Token", account.csrf)
	}
	w := httptest.NewRecorder()
	f.server.ServeHTTP(w, r)
	return w
}

func storageDAVCall(f *fixture, token, method, p, body string, headers map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://controller"+p, strings.NewReader(body))
	for key, value := range headers {
		r.Header.Set(key, value)
	}
	r.SetBasicAuth("any-user", token)
	w := httptest.NewRecorder()
	f.server.ServeHTTP(w, r)
	return w
}

func checkStorageHTTP(t *testing.T, w *httptest.ResponseRecorder, status int, contains string) {
	t.Helper()
	if w.Code != status || !strings.Contains(w.Body.String(), contains) {
		t.Fatalf("expected %d / %q, got %d / %s", status, contains, w.Code, w.Body.String())
	}
}

func TestStorageWebDAVAndMirror(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "storage-owner@example.test", "bootstrap", "")
	_, token := owner.memoryToken(map[string]any{"name": "WebDAV token", "mode": "write", "scopes": []string{"files"}, "allScopes": true, "allowDelete": true})
	_, reader := owner.memoryToken(map[string]any{"name": "WebDAV reader", "mode": "read", "scopes": []string{"files"}, "allScopes": true})
	checkStorageHTTP(t, storageProtocolCall(f, "PROPFIND", "/dav/", "", nil, nil), 401, "")
	checkStorageHTTP(t, storageDAVCall(f, token, "PROPFIND", "/dav/", "", map[string]string{"Depth": "1"}), 207, "/dav/home/")
	checkStorageHTTP(t, storageDAVCall(f, reader, "MKCOL", "/dav/home/denied", "", nil), 403, "")
	checkStorageHTTP(t, storageDAVCall(f, token, "MKCOL", "/dav/home/release", "", nil), 201, "")
	payload := strings.Repeat("0123456789", 5)
	checkStorageHTTP(t, storageDAVCall(f, token, "PUT", "/dav/home/release/temp.bin", payload, nil), 201, "")
	patch := `<propertyupdate xmlns="DAV:"><set><prop><note xmlns="urn:ai-builder:test">release note</note></prop></set></propertyupdate>`
	checkStorageHTTP(t, storageDAVCall(f, token, "PROPPATCH", "/dav/home/release/temp.bin", patch, nil), 207, "200 OK")
	checkStorageHTTP(t, storageDAVCall(f, token, "MOVE", "/dav/home/release/temp.bin", "", map[string]string{"Destination": "http://controller/dav/home/release/release.bin"}), 201, "")
	checkStorageHTTP(t, storageDAVCall(f, token, "PROPFIND", "/dav/home/release/release.bin", "", map[string]string{"Depth": "0"}), 207, "release note")
	checkStorageHTTP(t, storageDAVCall(f, reader, "GET", "/dav/home/release/release.bin", "", nil), 200, payload)
	checkStorageHTTP(t, storageDAVCall(f, reader, "DELETE", "/dav/home/release/release.bin", "", nil), 403, "")
	volID := "vol_home_" + owner.userID
	status, mirror := owner.request("POST", storageAPI+"/mirrors", map[string]any{"slug": "releases", "title": "Official Releases", "volumeId": volID, "basePath": "/release", "visibility": "public", "enabled": true})
	expect(t, status, 201, mirror)
	checkStorageHTTP(t, storageProtocolCall(f, "GET", "/mirrors/releases/", "", nil, nil), 200, "release.bin.sha256")
	checkStorageHTTP(t, storageProtocolCall(f, "GET", "/mirrors/releases/?format=json", "", nil, nil), 200, `"name":"release.bin"`)
	rangeResponse := storageProtocolCall(f, "GET", "/mirrors/releases/release.bin", "", map[string]string{"Range": "bytes=10-29"}, nil)
	checkStorageHTTP(t, rangeResponse, 206, payload[10:30])
	if rangeResponse.Body.Len() != 20 || rangeResponse.Header().Get("Content-Range") != "bytes 10-29/50" {
		t.Fatalf("invalid mirror range response: %v", rangeResponse.Header())
	}
	checkStorageHTTP(t, storageProtocolCall(f, "GET", "/mirrors/releases/release.bin.sha256", "", nil, nil), 200, digest([]byte(payload))+"  release.bin\n")
	contentPath := storageAPI + "/volumes/" + volID + "/content?path=%2Frelease%2Frelease.bin"
	r := httptest.NewRequest(http.MethodGet, "http://controller"+contentPath, nil)
	r.AddCookie(owner.cookie)
	w := httptest.NewRecorder()
	f.server.ServeHTTP(w, r)
	checkStorageHTTP(t, w, 200, payload)
	checkStorageHTTP(t, storageProtocolCall(f, "GET", contentPath, "", map[string]string{"If-None-Match": w.Header().Get("ETag")}, owner), 304, "")
	multi := storageProtocolCall(f, "GET", contentPath, "", map[string]string{"Range": "bytes=2-4,-3"}, owner)
	checkStorageHTTP(t, multi, 206, "bytes 47-49/50")
	status, _ = owner.request("POST", storageAPI+"/mirrors", map[string]any{"slug": "private", "title": "Private Releases", "volumeId": volID, "basePath": "/release", "visibility": "authenticated", "enabled": true})
	if status != 201 {
		t.Fatalf("create private mirror: HTTP %d", status)
	}
	unauth := storageProtocolCall(f, "GET", "/mirrors/private/release.bin", "", nil, nil)
	checkStorageHTTP(t, unauth, 401, "")
	if !strings.HasPrefix(unauth.Header().Get("WWW-Authenticate"), "Basic ") {
		t.Fatal("missing mirror Basic challenge")
	}
	checkStorageHTTP(t, storageDAVCall(f, reader, "GET", "/mirrors/private/release.bin", "", nil), 200, payload)
	checkStorageHTTP(t, storageDAVCall(f, token, "DELETE", "/dav/home/release/release.bin", "", nil), 204, "")
	checkStorageHTTP(t, storageDAVCall(f, token, "GET", "/dav/home/release/release.bin", "", nil), 404, "")
	checkStorageHTTP(t, storageProtocolCall(f, "PUT", storageAPI+"/volumes/"+volID+"/upload?path=/release/rest.txt", "data", map[string]string{"Content-Type": "application/octet-stream"}, owner), 200, "rest.txt")
	checkStorageHTTP(t, storageProtocolCall(f, "POST", storageAPI+"/volumes/"+volID+"/delete", `{"path":"/release/rest.txt"}`, map[string]string{"Content-Type": "application/json"}, owner), 200, "")
	checkStorageHTTP(t, storageDAVCall(f, token, "GET", "/dav/home/release/rest.txt", "", nil), 404, "")
}

func TestStorageUpstreamWebDAV(t *testing.T) {
	ctx := context.Background()
	s := newStorageEngineTest(t, testStorageState())
	dav := &webdav.Handler{Prefix: "/dav", FileSystem: webdav.Dir(t.TempDir()), LockSystem: webdav.NewMemLS()}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "webdav-user" || pass != "webdav-test-key" {
			w.WriteHeader(401)
			return
		}
		dav.ServeHTTP(w, r)
	}))
	defer upstream.Close()
	d := testStorageDevice(t, s, "webdav", map[string]any{"endpointUrl": upstream.URL + "/dav", "username": "webdav-user", "password": "webdav-test-key"})
	if err := d.MkdirAll(ctx, "/files/sub"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.PutStream(ctx, "/files/sub/hello.txt", strings.NewReader("abcdef"), false); err != nil {
		t.Fatal(err)
	}
	items, err := d.ReadDir(ctx, "/files/sub")
	if err != nil || len(items) != 1 || items[0].Name != "hello.txt" {
		t.Fatalf("WebDAV listing: %+v %v", items, err)
	}
	if err := d.Rename(ctx, "/files/sub/hello.txt", "/files/renamed.txt"); err != nil {
		t.Fatal(err)
	}
	rc, _, _, err := d.OpenRange(ctx, "/files/renamed.txt", 1, 3)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(rc)
	rc.Close()
	if err != nil || string(data) != "bcd" {
		t.Fatalf("WebDAV range: %q %v", data, err)
	}
	if err := d.Delete(ctx, "/files", true); err != nil {
		t.Fatal(err)
	}
}

func TestStorageNodeRelayTransfers(t *testing.T) {
	f := setup(t)
	machine, token, rep := f.machine("linux", 4)
	rep["nodeStorage"] = true
	report := NodeStorageReport{DataRoot: "/data", WorkspaceDir: "/data/workspaces", StorageDir: "/data/storage", CacheDir: "/data/cache", AllowedRoots: []string{"/data"}, TotalBytes: 1000, FreeBytes: 500}
	rep["storage"] = report
	status, value := f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", token, "", rep)
	expect(t, status, 200, value)
	owner := newAccount(f, "node-storage-owner@example.test", "bootstrap", "")
	upstream := httptest.NewServer(f.server)
	defer upstream.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	headers := http.Header{"Authorization": {"Bearer " + token}}
	conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(upstream.URL, "http")+"/api/v1/machines/"+machine+"/storage-relay", &websocket.DialOptions{HTTPHeader: headers})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()
	if err := wsjson.Write(ctx, conn, map[string]any{"type": "hello", "protocolVersion": 1, "instanceId": rep["instanceId"], "storage": report}); err != nil {
		t.Fatal(err)
	}
	var ack map[string]any
	if err := wsjson.Read(ctx, conn, &ack); err != nil || ack["type"] != "hello_ack" {
		t.Fatalf("relay ack: %v %v", ack, err)
	}
	status, value = owner.request("GET", "/api/v1/machines", nil)
	expect(t, status, 200, value)
	m := value["machines"].([]any)[0].(map[string]any)
	if !m["storageRelay"].(map[string]any)["connected"].(bool) || m["storage"].(map[string]any)["storageDir"] != "/data/storage" {
		t.Fatal("owner relay telemetry absent")
	}
	guest := newAccount(f, "node-storage-guest@example.test", "register", owner.invite(owner.project("Invite"), "viewer", ""))
	f.server.store.mu.Lock()
	machineView := publicMachine(&f.server.store.state, guest.userID, f.server.store.state.Machines[machine].Machine)
	f.server.store.mu.Unlock()
	if machineView.Storage != nil || machineView.StorageRelay != nil {
		t.Fatal("private machine storage telemetry exposed")
	}

	driver := &nodeStorage{broker: f.server.storage.broker, machine: machine, base: "volumes/default"}
	baseURL := upstream.URL + "/api/v1/node/storage-transfers/"
	finish := make(chan error, 1)
	go func() {
		data := "hello relay"
		for range 3 {
			var req storageNodeRequest
			if err := wsjson.Read(ctx, conn, &req); err != nil {
				finish <- err
				return
			}
			res := storageNodeResponse{Type: "res", ID: req.ID, OK: true}
			if req.Op == "disk_usage" {
				res.Disk = &report
			}
			if err := wsjson.Write(ctx, conn, res); err != nil {
				finish <- err
				return
			}
			u := baseURL + req.TransferID
			switch req.Op {
			case "open_read":
				h := headers.Clone()
				h.Set("X-Storage-Total-Size", fmt.Sprint(len(data)))
				h.Set("X-Storage-Mtime-Ms", "100")
				resp, err := storageRequest(ctx, upstream.Client(), "POST", u, strings.NewReader(data[req.Offset:req.Offset+req.Length]), h)
				if err == nil {
					err = successfulStorageResponse(resp)
					resp.Body.Close()
				}
				if err != nil {
					finish <- err
					return
				}
			case "open_write":
				resp, err := storageRequest(ctx, upstream.Client(), "GET", u, nil, headers)
				if err != nil {
					finish <- err
					return
				}
				raw, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil || string(raw) != "updated" {
					finish <- fmt.Errorf("node upload data %q: %v", raw, err)
					return
				}
				receipt := storageJSONRaw(storageNodeReceipt{OK: true, Size: int64(len(raw)), SHA256: digest(raw), MtimeUnixMS: 200})
				resp, err = storageRequest(ctx, upstream.Client(), "POST", u+"/complete", strings.NewReader(string(receipt)), headers)
				if err == nil {
					err = successfulStorageResponse(resp)
					resp.Body.Close()
				}
				if err != nil {
					finish <- err
					return
				}
			}
		}
		finish <- nil
	}()
	quota, err := driver.Quota(ctx)
	if err != nil || quota.FreeBytes != 500 {
		t.Fatalf("relay quota: %+v %v", quota, err)
	}
	body, info, _, err := driver.OpenRange(ctx, "/hello.txt", 6, 5)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(body)
	body.Close()
	if err != nil || string(raw) != "relay" || info.Size != 11 {
		t.Fatalf("Node range: %q %+v %v", raw, info, err)
	}
	stored, err := driver.PutStream(ctx, "/hello.txt", strings.NewReader("updated"), true)
	if err != nil || stored.Size != 7 || stored.SHA256 != digest([]byte("updated")) {
		t.Fatalf("Node completion: %+v %v", stored, err)
	}
	if err := <-finish; err != nil {
		t.Fatal(err)
	}
}

func TestStorageSkillLiveBindingAndDriveReference(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "live-skills@example.test", "bootstrap", "")
	_, token := owner.memoryToken(map[string]any{"name": "Edit skills", "mode": "write", "scopes": []string{"files"}, "allScopes": true, "allowDelete": true})
	base := storageAPI + "/volumes/vol_home_" + owner.userID
	checkStorageHTTP(t, storageDAVCall(f, token, "MKCOL", "/dav/home/skill", "", nil), 201, "")
	status, created := owner.request("POST", base+"/register-skill", map[string]any{"path": "/skill", "slug": "live-skill", "name": "Live Skill", "createSkillMdIfMissing": true})
	expect(t, status, 201, created)
	initial := created["skill"].(map[string]any)
	id := initial["id"].(string)
	firstHash := initial["archiveHash"].(string)
	updated := "---\nname: live-skill\ndescription: Fresh description\n---\n\n# Current live content\n"
	checkStorageHTTP(t, storageDAVCall(f, token, "PUT", "/dav/home/skill/SKILL.md", updated, nil), 201, "")
	status, detail := owner.request("GET", "/api/v1/cloud-skills/"+id, nil)
	expect(t, status, 200, detail)
	current := detail["skill"].(map[string]any)
	if firstHash == current["archiveHash"] || current["files"].([]any)[0].(map[string]any)["content"] != updated {
		t.Fatalf("skill detail stale: %+v", current)
	}
	f.server.store.mu.Lock()
	st := &f.server.store.state
	record := &sessionRecord{Session: Session{OwnerID: owner.userID}}
	archiveItems, inline, err := f.server.resolveMessageCloudSkills(st, record, []cloudSkillSource{{userID: owner.userID, text: "Use $live-skill"}})
	refID := "vol_home_" + owner.userID + ":/skill/SKILL.md"
	refs, refErr := f.server.resolveReferences(st, owner.userID, record, []ResourceReference{{Kind: "drive_file", ID: refID}}, false)
	grounding := f.server.referencePrompt(st, owner.userID, refs)
	f.server.store.mu.Unlock()
	if err != nil || len(archiveItems) != 1 || archiveItems[0].ArchiveHash != current["archiveHash"] || inline[id] != updated {
		t.Fatalf("staging did not use live content: %+v %v", archiveItems, err)
	}
	if refErr != nil || !strings.Contains(grounding, "Current live content") || !strings.Contains(grounding, "downloadPath") {
		t.Fatalf("drive reference: %s %v", grounding, refErr)
	}
	f.restart()
	checkStorageHTTP(t, storageProtocolCall(f, "GET", base+"/content?"+url.Values{"path": {"/skill/SKILL.md"}}.Encode(), "", nil, owner), 200, updated)
	status, detail = owner.request("GET", "/api/v1/cloud-skills/"+id, nil)
	expect(t, status, 200, detail)
	raw, _ := json.Marshal(detail)
	if !strings.Contains(string(raw), "Current live content") {
		t.Fatal("skill binding did not survive restart")
	}
}
