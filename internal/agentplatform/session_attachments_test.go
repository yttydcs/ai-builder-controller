package agentplatform

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
)

func uploadMessageAsset(t *testing.T, c *accountClient, session, name string, content []byte) string {
	t.Helper()
	status, result := c.request("POST", "/api/v1/assets", map[string]any{"name": name, "sessionId": session, "contentBase64": base64.StdEncoding.EncodeToString(content)})
	expect(t, status, 201, result)
	return result["asset"].(map[string]any)["id"].(string)
}

type unlockedAttachmentWriter struct {
	*httptest.ResponseRecorder
	s *Server
	t *testing.T
}

func (w *unlockedAttachmentWriter) WriteHeader(status int) {
	if !w.s.store.mu.TryLock() {
		w.t.Error("download held control lock while writing")
	} else {
		w.s.store.mu.Unlock()
	}
	if !w.s.resources.mu.TryLock() {
		w.t.Error("download held resource lock while writing")
	} else {
		w.s.resources.mu.Unlock()
	}
	w.ResponseRecorder.WriteHeader(status)
}

func TestMessageAttachmentsSharingAuthorizationStreamingAndInbox(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 4)
	enableM1(f, machine, node, report)
	owner := newAccount(f, "attachments-owner@example.test", "bootstrap", "")
	project := owner.project("Shared attachments")
	status, result := owner.request("POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": machine, "cwd": "/work"})
	expect(t, status, 201, result)
	status, result = owner.request("POST", "/api/v1/sessions", map[string]any{"machineId": machine, "harnessId": "codex", "cwd": "/work", "projectId": project, "title": "Images"})
	expect(t, status, 201, result)
	session := result["id"].(string)
	owner.shareProject(session, "write")
	token := runtimeTokenFor(t, f, machine, node, session)
	f.event(machine, node, session, "attachments-native", "native_session", map[string]any{"nativeSessionId": "native-images"})
	f.event(machine, node, session, "attachments-idle", "status", map[string]any{"status": "idle"})
	member := newAccount(f, "attachments-member@example.test", "register", owner.invite(project, "editor", ""))
	viewer := newAccount(f, "attachments-viewer@example.test", "register", owner.invite(project, "viewer", ""))
	other := newAccount(f, "attachments-other@example.test", "register", owner.invite(owner.project("Other"), "viewer", ""))
	content := append([]byte("\x89PNG\r\n\x1a\n"), bytes.Repeat([]byte("PRIVATE_ATTACHMENT_BYTES"), 60000)...)
	image := uploadMessageAsset(t, member, session, "截图.png", content)
	textFile := uploadMessageAsset(t, owner, session, "notes.txt", []byte("private notes"))
	unreferenced := uploadMessageAsset(t, owner, "", "unreferenced.txt", []byte("not yet sent"))
	for _, c := range []*accountClient{owner, member, other} {
		if w := resourceDownload(c, "/api/v1/sessions/"+session+"/attachments/"+image); w.Code != 404 {
			t.Fatal("unreferenced asset leaked", w.Code)
		}
	}
	for _, tc := range []struct {
		client *accountClient
		id     string
		code   int
	}{{owner, image, 404}, {member, textFile, 404}, {owner, "../bad", 404}, {owner, machine, 404}} {
		status, result = tc.client.request("POST", "/api/v1/sessions/"+session+"/messages", map[string]any{"text": "file", "attachments": []MessageAttachment{{AssetID: tc.id}}})
		expect(t, status, tc.code, result)
	}
	status, result = f.request("POST", "/api/v1/sessions/"+session+"/messages", ownerToken, f.key(), map[string]any{"text": "legacy", "attachments": []MessageAttachment{{AssetID: textFile}}})
	expect(t, status, 403, result)
	status, result = f.request("POST", "/api/v1/runtime/sessions/"+session+"/send", token, f.key(), map[string]any{"message": "runtime", "attachments": []MessageAttachment{{AssetID: textFile}}})
	expect(t, status, 403, result)
	status, result = member.request("POST", "/api/v1/sessions/"+session+"/messages", map[string]any{"text": "", "attachments": []MessageAttachment{{AssetID: image, Name: "forged", MediaType: "text/html", Size: 1}, {AssetID: image}}})
	expect(t, status, 202, result)
	command := result["commandId"].(string)
	record := f.server.store.state.Sessions[session]
	event := record.Events[len(record.Events)-1]
	raw, _ := json.Marshal(event.Data["attachments"])
	var metadata []MessageAttachment
	if json.Unmarshal(raw, &metadata) != nil || len(metadata) != 1 || metadata[0].Name != "截图.png" || metadata[0].Size != int64(len(content)) || !metadata[0].Previewable {
		t.Fatal(string(raw))
	}
	request := httptest.NewRequest("GET", "http://controller/api/v1/sessions/"+session+"/attachments/"+image+"?preview=1", nil)
	request.AddCookie(viewer.cookie)
	w := &unlockedAttachmentWriter{httptest.NewRecorder(), f.server, t}
	f.server.ServeHTTP(w, request)
	if w.Code != 200 || !bytes.Equal(w.Body.Bytes(), content) || w.Header().Get("Content-Type") != "image/png" || !strings.HasPrefix(w.Header().Get("Content-Disposition"), "inline;") || w.Header().Get("Content-Security-Policy") != "default-src 'none'; sandbox" || w.Header().Get("Content-Length") != fmt.Sprint(len(content)) {
		t.Fatal(w.Code, w.Header())
	}
	nodeRead := func(token, asset string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "http://controller/api/v1/node/commands/"+command+"/attachments/"+asset+"?preview=1", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		out := httptest.NewRecorder()
		f.server.ServeHTTP(out, r)
		return out
	}
	if out := nodeRead(node, image); out.Code != 200 || !bytes.Equal(out.Body.Bytes(), content) || out.Header().Get("Content-Type") != "application/octet-stream" {
		t.Fatal("Node download", out.Code, out.Header())
	}
	_, foreignToken, _ := f.machine("linux", 1)
	if out := nodeRead(foreignToken, image); out.Code != 403 {
		t.Fatal("foreign machine read", out.Code)
	}
	if out := nodeRead(node, textFile); out.Code != 404 {
		t.Fatal("unreferenced command asset read", out.Code)
	}
	if out := resourceDownload(other, "/api/v1/sessions/"+session+"/attachments/"+image); out.Code != 404 {
		t.Fatal("foreign account read", out.Code)
	}
	// Queued uploads from different owners retain canonical metadata and order across restart.
	for _, msg := range []struct {
		client *accountClient
		ids    []MessageAttachment
	}{{owner, []MessageAttachment{{AssetID: textFile}}}, {member, []MessageAttachment{{AssetID: image}}}, {owner, []MessageAttachment{{AssetID: textFile}}}} {
		status, result = msg.client.request("POST", "/api/v1/sessions/"+session+"/messages", map[string]any{"text": "", "queueIfBusy": true, "attachments": msg.ids})
		expect(t, status, 202, result)
	}
	f.restart()
	f.event(machine, node, session, "attachments-running", "status", map[string]any{"status": "running"})
	f.event(machine, node, session, "attachments-drain", "status", map[string]any{"status": "idle"})
	record = f.server.store.state.Sessions[session]
	if len(record.Inbox) != 0 {
		t.Fatal("attachment inbox did not drain")
	}
	for i := len(f.server.store.state.Commands) - 1; i >= 0; i-- {
		c := f.server.store.state.Commands[i]
		if c.Command.Type != "message" || c.Command.SessionID != session {
			continue
		}
		data, _ := json.Marshal(c.Command.Payload["attachments"])
		if json.Unmarshal(data, &metadata) != nil || len(metadata) != 2 || metadata[0].AssetID != textFile || metadata[1].AssetID != image {
			t.Fatal("queue lost order/dedup", string(data))
		}
		break
	}
	if out := resourceDownload(viewer, "/api/v1/sessions/"+session+"/attachments/"+textFile+"?preview=1"); out.Code != 415 {
		t.Fatal("text preview", out.Code)
	}
	// Inbox-only references are readable even before a display event exists.
	record.Inbox = []InboxEnvelope{{Attachments: []MessageAttachment{{AssetID: unreferenced}}}}
	if out := resourceDownload(viewer, "/api/v1/sessions/"+session+"/attachments/"+unreferenced); out.Code != 200 {
		t.Fatal("inbox asset", out.Code)
	}
	delete(f.server.store.state.Projects[project].Members, viewer.userID)
	if out := resourceDownload(viewer, "/api/v1/sessions/"+session+"/attachments/"+image); out.Code != 404 {
		t.Fatal("revoked member read", out.Code)
	}
	f.server.store.state.Machines[machine].Machine.InstanceID = "replacement-instance"
	if out := nodeRead(node, image); out.Code != 404 {
		t.Fatal("stale instance read", out.Code)
	}
	stateBytes, _ := json.Marshal(f.server.store.state)
	if bytes.Contains(stateBytes, []byte("PRIVATE_ATTACHMENT_BYTES")) || bytes.Contains(stateBytes, []byte(base64.StdEncoding.EncodeToString(content))) {
		t.Fatal("attachment bytes entered controller state")
	}
}

func TestAttachmentLimitsAndOrderedMerge(t *testing.T) {
	f, owner, _ := personalClients(t)
	r := httptest.NewRequest("POST", "/", nil)
	withActor(r, principal{UserID: owner.userID, CookieToken: owner.cookie.Value})
	var input []MessageAttachment
	for i := 0; i < 20; i++ {
		id := fmt.Sprintf("resource_%d", i)
		f.server.resources.state.Records[id] = personalResource{ID: id, Kind: "asset", OwnerID: owner.userID}
		input = append(input, MessageAttachment{AssetID: id})
	}
	if _, err := f.server.resolveAttachments(&f.server.store.state, r, "", input[:9]); err == nil {
		t.Fatal("accepted nine attachments")
	}
	duplicates := append(append([]MessageAttachment{}, input[:8]...), input[:8]...)
	resolved, err := f.server.resolveAttachments(&f.server.store.state, r, "", duplicates)
	if err != nil || len(resolved) != 8 {
		t.Fatal("unique limit", resolved, err)
	}
	merged := mergeAttachments(append([]MessageAttachment{}, input[:8]...), input[4:])
	if len(merged) != 16 {
		t.Fatal(len(merged))
	}
	for i, att := range merged {
		if att.AssetID != input[i].AssetID {
			t.Fatal("merge reordered", merged)
		}
	}
}
