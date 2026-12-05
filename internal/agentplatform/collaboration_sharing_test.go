package agentplatform

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func (c *accountClient) shareProject(session, permission string) string {
	c.f.t.Helper()
	share := c.createShare(session, map[string]any{"scope": "project", "permission": permission, "contentMode": "live", "permanent": true, "unlimitedViews": true})
	return share["id"].(string)
}

func (c *accountClient) createShare(session string, input map[string]any) map[string]any {
	c.f.t.Helper()
	status, body := c.request("POST", "/api/v1/sessions/"+session+"/shares", input)
	expect(c.f.t, status, 201, body)
	return body["share"].(map[string]any)
}

func checkedAccount(c *accountClient, method, path string, input any, want int) map[string]any {
	c.f.t.Helper()
	status, body := c.request(method, path, input)
	expect(c.f.t, status, want, body)
	return body
}

func shareRequest(f *fixture, c *accountClient, method, path string, input any, viewToken string, want int) map[string]any {
	f.t.Helper()
	raw, err := json.Marshal(input)
	if err != nil {
		f.t.Fatal(err)
	}
	r := httptest.NewRequest(method, "http://controller"+path, bytes.NewReader(raw))
	r.Header.Set("Origin", "http://localhost:5173")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-AIBuilder-Request", "1")
	if c != nil {
		r.AddCookie(c.cookie)
		r.Header.Set("X-CSRF-Token", c.csrf)
		if method == "POST" && path != "/api/v1/public-shares/open" && path != "/api/v1/public-shares/poll" &&
			path != "/api/v1/public-shares/messages" && !strings.HasSuffix(path, "/presence") {
			r.Header.Set("Idempotency-Key", f.key())
		}
	}
	if viewToken != "" {
		r.Header.Set(shareViewHeader, viewToken)
	}
	w := httptest.NewRecorder()
	f.server.ServeHTTP(w, r)
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		f.t.Fatalf("%s: %v", path, err)
	}
	expect(f.t, w.Code, want, body)
	return body
}

func TestCollaborationRolesInvitationsAndBindingWithdrawal(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "sharing-owner@example.test", "bootstrap", "")
	project := owner.project("Collaborative work")
	path := "/api/v1/projects/" + project
	permanent := checkedAccount(owner, "POST", path+"/invitations", map[string]any{"role": "viewer", "permanent": true, "maxUses": 2}, 201)
	link := permanent["inviteToken"].(string)
	inviteID := permanent["invitation"].(map[string]any)["id"]
	previewInput := map[string]any{"inviteToken": link}
	preview := shareRequest(f, nil, "POST", "/api/v1/invitations/preview", previewInput, "", 200)
	if preview["usedCount"] != float64(0) || preview["maxUses"] != float64(2) || preview["expiresAt"] != nil || preview["permanent"] != true {
		t.Fatal(preview)
	}
	viewer := newAccount(f, "sharing-viewer@example.test", "register", link)
	checkedAccount(viewer, "POST", "/api/v1/invitations/accept", previewInput, 200)
	preview = shareRequest(f, nil, "POST", "/api/v1/invitations/preview", previewInput, "", 200)
	if preview["usedCount"] != float64(1) {
		t.Fatal(preview)
	}
	f.restart()
	invites := checkedAccount(owner, "GET", path, nil, 200)["invitations"].([]any)
	if len(invites) != 1 || invites[0].(map[string]any)["id"] != inviteID || invites[0].(map[string]any)["inviteToken"] != link {
		t.Fatal("manager lost invitation token after restart", invites)
	}
	// Registration and acceptance consume the same invitation budget.
	editor := newAccount(f, "sharing-editor@example.test", "register", link)
	checkedAccount(editor, "POST", "/api/v1/invitations/accept", previewInput, 200)
	shareRequest(f, nil, "POST", "/api/v1/invitations/preview", previewInput, "", 400)
	admin := newAccount(f, "sharing-admin@example.test", "register", owner.invite(project, "admin", ""))
	unlimited := checkedAccount(admin, "POST", path+"/invitations", map[string]any{"role": "editor", "permanent": true, "unlimitedUses": true}, 201)
	upgrade := map[string]any{"inviteToken": unlimited["inviteToken"]}
	for _, c := range []*accountClient{editor, admin, owner} {
		checkedAccount(c, "POST", "/api/v1/invitations/accept", upgrade, 200)
	}
	preview = shareRequest(f, nil, "POST", "/api/v1/invitations/preview", upgrade, "", 200)
	if preview["usedCount"] != float64(1) || preview["unlimitedUses"] != true {
		t.Fatal(preview)
	}
	if role := projectRole(&f.server.store.state, admin.userID, project); role != "admin" {
		t.Fatal("invitation downgraded existing role", role)
	}
	checkedAccount(admin, "PATCH", path+"/members/"+owner.userID, map[string]any{"role": "viewer"}, 409)
	checkedAccount(admin, "POST", path+"/members/"+owner.userID+"/remove", map[string]any{}, 409)
	checkedAccount(admin, "PATCH", path+"/members/"+editor.userID, map[string]any{"role": "viewer"}, 200)
	checkedAccount(editor, "POST", "/api/v1/invitations/accept", upgrade, 200)
	if role := projectRole(&f.server.store.state, editor.userID, project); role != "editor" {
		t.Fatal("higher-ranked invitation did not upgrade role", role)
	}
	checkedAccount(editor, "POST", "/api/v1/invitations/accept", upgrade, 200)
	preview = shareRequest(f, nil, "POST", "/api/v1/invitations/preview", upgrade, "", 200)
	if preview["usedCount"] != float64(2) {
		t.Fatal("only actual role upgrades should consume a use", preview)
	}
	checkedAccount(admin, "POST", path+"/invitations/"+unlimited["invitation"].(map[string]any)["id"].(string)+"/revoke", map[string]any{}, 200)
	shareRequest(f, nil, "POST", "/api/v1/invitations/preview", upgrade, "", 400)

	machine, node, report := accountMachine(t, admin)
	enableM1(f, machine, node, report)
	credential := createPrivateProfile(t, admin, "credentials", "credential", map[string]any{"name": "SSH", "type": "ssh_key", "username": "dev", "secret": "test-bound-secret"})
	deviceInput := map[string]any{"name": "Build relay", "type": "ssh", "endpoint": "ssh://builder.example.test", "credentialId": credential}
	device := createPrivateProfile(t, admin, "device-resources", "device", deviceInput)
	bind := map[string]any{"deviceId": device, "mode": "ask"}
	location := map[string]any{"machineId": machine, "cwd": "/work/team", "mode": "managed"}
	patch := map[string]any{"name": "Team project", "defaultMachineId": machine, "gitCredentialId": credential,
		"repoManifest": map[string]any{"primaryRemoteUrl": "https://repo.example.test/team.git"}}
	for _, c := range []*accountClient{viewer, editor} {
		checkedAccount(c, "GET", path, nil, 200)
		checkedAccount(c, "PATCH", path, patch, 403)
		checkedAccount(c, "POST", path+"/locations", location, 403)
		checkedAccount(c, "POST", path+"/bound-devices", bind, 403)
		checkedAccount(c, "POST", path+"/invitations", map[string]any{"role": "viewer"}, 403)
		checkedAccount(c, "PATCH", path+"/members/"+admin.userID, map[string]any{"role": "editor"}, 403)
	}
	checkedAccount(owner, "POST", path+"/locations", location, 404)
	checkedAccount(owner, "POST", path+"/bound-devices", bind, 404)
	loc := checkedAccount(admin, "POST", path+"/locations", location, 201)
	checkedAccount(admin, "PATCH", path, patch, 200)
	binding := checkedAccount(admin, "POST", path+"/bound-devices", bind, 201)["binding"].(map[string]any)
	if binding["ownerId"] != admin.userID || binding["ownerName"] == "" || binding["name"] != "Build relay" || binding["type"] != "ssh" ||
		loc["machineOwnerId"] != admin.userID || loc["machineOwnerName"] == "" || loc["machineName"] != "Account machine" {
		t.Fatal(binding, loc)
	}
	checkedAccount(admin, "POST", path+"/bound-devices", map[string]any{"deviceId": device, "mode": "allow"}, 200)
	preserved := checkedAccount(owner, "PATCH", path, map[string]any{"boundDevices": []any{map[string]any{"deviceId": device, "mode": "allow"}}}, 200)
	if preserved["boundDevices"].([]any)[0].(map[string]any)["ownerId"] != admin.userID {
		t.Fatal(preserved)
	}
	checkedAccount(owner, "PATCH", path, map[string]any{"boundDevices": []any{bind}}, 404)
	encoded, _ := json.Marshal(preserved["boundDevices"])
	if bytes.Contains(encoded, []byte(credential)) || bytes.Contains(encoded, []byte("test-bound-secret")) {
		t.Fatal("device binding exposed credential metadata")
	}
	syncPath := path + "/locations/" + loc["id"].(string) + "/sync"
	checkedAccount(viewer, "POST", syncPath, map[string]any{}, 403)
	checkedAccount(editor, "POST", syncPath, map[string]any{}, 202)
	checkedAccount(editor, "POST", path+"/locations/"+loc["id"].(string)+"/remove", map[string]any{}, 403)
	checkedAccount(editor, "POST", path+"/bound-devices/"+device+"/remove", map[string]any{}, 403)
	memory := memoryItemBody("project", project, "Team note", "Shared note", "Project write access", nil)
	checkedAccount(viewer, "POST", "/api/v1/memory/items", memory, 403)
	checkedAccount(admin, "POST", "/api/v1/memory/items", memory, 201)

	open := map[string]any{"projectId": project, "machineId": machine, "harnessId": "codex", "cwd": "/work/team", "title": "Editor on admin machine"}
	checkedAccount(viewer, "POST", "/api/v1/sessions", open, 403)
	session := checkedAccount(editor, "POST", "/api/v1/sessions", open, 201)["id"].(string)
	runtimeToken := runtimeTokenFor(t, f, machine, node, session)
	status, body := f.request("GET", "/api/v1/runtime/devices", runtimeToken, "", nil)
	expect(t, status, 200, body)
	devices := body["devices"].([]any)
	if len(devices) != 1 || devices[0].(map[string]any)["id"] != device || devices[0].(map[string]any)["mode"] != "allow" {
		t.Fatal(devices)
	}
	f.event(machine, node, session, "bound-idle", "status", map[string]any{"status": "idle"})
	checkedAccount(editor, "POST", "/api/v1/sessions/"+session+"/messages", map[string]any{"text": "Use the project device", "references": []any{map[string]any{"kind": "device", "id": device}}}, 202)
	checkedAccount(admin, "POST", path+"/members/"+admin.userID+"/remove", map[string]any{}, 200)
	detail := checkedAccount(owner, "GET", path, nil, 200)
	if len(detail["locations"].([]any)) != 0 || detail["boundDevices"] != nil || detail["project"].(map[string]any)["defaultMachineId"] != nil {
		t.Fatal("leave retained bindings or machine default", detail)
	}
	record := f.server.store.state.Sessions[session]
	if record.Session.Status != "interrupted" || record.Session.Error != "The machine owner left the project; execution was stopped." ||
		len(record.PendingPermissions) != 0 || record.Events[len(record.Events)-1].Data["status"] != "interrupted" ||
		f.server.store.state.Commands[len(f.server.store.state.Commands)-1].Command.Type != "close" {
		t.Fatal("leave did not stop the active execution")
	}
	checkedAccount(editor, "POST", "/api/v1/sessions", open, 403)
	checkedAccount(viewer, "POST", path+"/members/"+viewer.userID+"/remove", map[string]any{}, 200)
	if projectRole(&f.server.store.state, viewer.userID, project) != "" {
		t.Fatal("viewer could not leave")
	}
	f.restart()
}

func TestCollaborationProjectSessionSharesAndViewPasses(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 8)
	enableM1(f, machine, node, report)
	owner := newAccount(f, "share-host@example.test", "bootstrap", "")
	project := owner.project("Private by default")
	editor := newAccount(f, "share-editor@example.test", "register", owner.invite(project, "editor", ""))
	viewer := newAccount(f, "share-reader@example.test", "register", owner.invite(project, "viewer", ""))
	checkedAccount(owner, "POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": machine, "cwd": "/work"}, 201)
	id := checkedAccount(owner, "POST", "/api/v1/sessions", map[string]any{
		"projectId": project, "machineId": machine, "cwd": "/work", "title": "Private notes", "harnessId": "codex"}, 201)["id"].(string)
	path := "/api/v1/sessions/" + id
	for _, c := range []*accountClient{viewer, editor} {
		if len(checkedAccount(c, "GET", "/api/v1/sessions?projectId="+project, nil, 200)["sessions"].([]any)) != 0 {
			t.Fatal("private project session appeared in listing")
		}
		checkedAccount(c, "GET", path, nil, 404)
		checkedAccount(c, "GET", path+"/events", nil, 404)
		checkedAccount(c, "POST", path+"/messages", map[string]any{"text": "private"}, 404)
	}
	f.event(machine, node, id, "share-idle", "status", map[string]any{"status": "idle"})
	token := runtimeTokenFor(t, f, machine, node, id)
	existingChild := m2Start(t, f, token, "codex")["session"].(map[string]any)["id"].(string)
	f.event(machine, node, existingChild, "child-result", "assistant_message", map[string]any{})
	childEventCount := len(f.server.store.state.Sessions[existingChild].Events)
	snapshot := owner.createShare(id, map[string]any{"scope": "project", "audience": "members", "memberIds": []string{viewer.userID},
		"permission": "read", "contentMode": "snapshot", "upToSequence": 1, "unlimitedViews": true})
	f.event(machine, node, existingChild, "child-later-result", "assistant_message", map[string]any{})
	if events := checkedAccount(viewer, "GET", "/api/v1/sessions/"+existingChild+"/events", nil, 200)["events"].([]any); childEventCount <= 1 || len(events) != childEventCount {
		t.Fatal("child history did not freeze at its own cutoff", childEventCount, events)
	}
	checkedAccount(editor, "GET", path, nil, 404)
	checkedAccount(viewer, "GET", path+"/shares", nil, 404)
	checkedAccount(viewer, "POST", path+"/messages", map[string]any{"text": "read only"}, 403)
	f.event(machine, node, id, "share-running", "status", map[string]any{"status": "running"})
	f.event(machine, node, id, "share-later", "assistant_message", map[string]any{})
	visible := checkedAccount(viewer, "GET", path, nil, 200)
	if visible["status"] != "idle" || visible["shared"] != true || visible["ownerName"] == "" ||
		visible["sharedAccess"].(map[string]any)["shareId"] != snapshot["id"] || visible["lastResultSequence"] != float64(0) {
		t.Fatal(visible)
	}
	if events := checkedAccount(viewer, "GET", path+"/events", nil, 200)["events"].([]any); len(events) != 1 {
		t.Fatal("snapshot projected events after the cutoff", events)
	}
	child := m2Start(t, f, token, "codex")["session"].(map[string]any)["id"].(string)
	childPath := "/api/v1/sessions/" + child
	checkedAccount(viewer, "GET", childPath, nil, 404)
	checkedAccount(viewer, "GET", childPath+"/events", nil, 404)
	checkedAccount(owner, "POST", path+"/shares/"+snapshot["id"].(string)+"/revoke", map[string]any{}, 200)
	checkedAccount(viewer, "GET", childPath, nil, 404)
	live := owner.createShare(id, map[string]any{"scope": "project", "permission": "write", "contentMode": "live", "maxViews": 1})
	if sessions := checkedAccount(viewer, "GET", "/api/v1/sessions?projectId="+project, nil, 200)["sessions"].([]any); len(sessions) != 3 {
		t.Fatal("discovery hid available finite shares", sessions)
	}
	for _, endpoint := range []string{path, path + "/events", path + "/summary", childPath + "/events"} {
		if response := checkedAccount(viewer, "GET", endpoint, nil, 428); errorCode(response) != "SHARE_OPEN_REQUIRED" {
			t.Fatal(response)
		}
	}
	checkedAccount(editor, "POST", path+"/git-diff", map[string]any{}, 428)
	checkedAccount(viewer, "POST", path+"/presence", map[string]any{}, 428)
	checkedAccount(viewer, "POST", path+"/messages", map[string]any{"text": "without ticket"}, 428)
	if p := checkedAccount(owner, "POST", path+"/open-share", map[string]any{}, 200); p["viewToken"] != "owner" {
		t.Fatal(p)
	}
	p := checkedAccount(viewer, "POST", path+"/open-share", map[string]any{}, 200)["viewToken"].(string)
	expired := checkedAccount(viewer, "POST", path+"/open-share", map[string]any{}, 410)
	if errorCode(expired) != "SHARE_EXPIRED" {
		t.Fatal(expired)
	}
	checkedAccount(viewer, "GET", path, nil, 410)
	shareRequest(f, editor, "GET", path, nil, p, 404)
	shareRequest(f, viewer, "GET", path+"/events", nil, p, 200)
	shareRequest(f, viewer, "GET", childPath+"/events", nil, p, 200)
	shareRequest(f, viewer, "GET", path+"/summary", nil, p, 200)
	shareRequest(f, viewer, "POST", path+"/presence", map[string]any{}, p, 200)
	shareRequest(f, viewer, "POST", path+"/archive", map[string]any{}, p, 403)
	shareRequest(f, viewer, "POST", path+"/messages", map[string]any{"text": "attempt", "autoApprove": true}, p, 403)
	image := uploadMessageAsset(t, owner, "", "child.txt", []byte("delegated attachment"))
	f.event(machine, node, child, "child-file", "user_message", map[string]any{"attachments": []MessageAttachment{{AssetID: image}}})
	if response := resourceDownload(viewer, childPath+"/attachments/"+image+"?viewToken="+url.QueryEscape(p)); response.Code != 200 || response.Body.String() != "delegated attachment" {
		t.Fatal(response.Code, response.Body.String())
	}
	f.event(machine, node, id, "share-ready", "status", map[string]any{"status": "idle"})
	shareRequest(f, viewer, "POST", path+"/messages", map[string]any{"text": "From the viewer"}, p, 202)
	record := f.server.store.state.Sessions[id]
	if e := record.Events[len(record.Events)-1]; e.Type != "user_message" || e.Data["senderUserId"] != viewer.userID || e.Data["senderName"] == "" {
		t.Fatal(e)
	}
	checkedAccount(owner, "POST", path+"/shares/"+live["id"].(string)+"/revoke", map[string]any{}, 200)
	shareRequest(f, viewer, "GET", path, nil, p, 410)
}

func TestCollaborationPublicSharesAndPresence(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 8)
	enableM1(f, machine, node, report)
	owner := newAccount(f, "public-host@example.test", "bootstrap", "")
	project := owner.project("Membership")
	visitor := newAccount(f, "public-visitor@example.test", "register", owner.invite(project, "viewer", ""))
	id, _ := f.open(machine, "/work")
	path := "/api/v1/sessions/" + id
	checkedAccount(visitor, "GET", path, nil, 404)
	snapshot := owner.createShare(id, map[string]any{"scope": "public", "contentMode": "snapshot", "permission": "read", "expiresInSeconds": 5, "unlimitedViews": true})
	snapshotBody := map[string]any{"shareToken": snapshot["shareToken"], "visitorId": "snapshot-visitor"}
	f.event(machine, node, id, "public-native", "native_session", map[string]any{"nativeSessionId": "native-private"})
	f.event(machine, node, id, "public-idle", "status", map[string]any{"status": "idle"})
	open := shareRequest(f, nil, "POST", "/api/v1/public-shares/open", snapshotBody, "", 200)
	if len(open["events"].([]any)) != 0 {
		t.Fatal("an empty snapshot exposed future events")
	}
	snapshotBody["viewToken"] = open["viewToken"]
	f.clock = f.clock.Add(5 * time.Second)
	shareRequest(f, nil, "POST", "/api/v1/public-shares/poll", snapshotBody, "", 410)

	live := owner.createShare(id, map[string]any{"scope": "public", "contentMode": "live", "permission": "write", "permanent": true, "maxViews": 2})
	if live["shareToken"] == nil {
		t.Fatal("owner did not receive a public share token")
	}
	f.restart()
	list := checkedAccount(owner, "GET", path+"/shares", nil, 200)["shares"].([]any)
	found := false
	for _, item := range list {
		m := item.(map[string]any)
		if m["id"] == live["id"] {
			found = m["shareToken"] == live["shareToken"]
		}
	}
	if !found {
		t.Fatal("public token did not survive a restart")
	}
	anon := map[string]any{"shareToken": live["shareToken"], "visitorId": "anonymous-tab", "visitorName": "Ana"}
	open = shareRequest(f, nil, "POST", "/api/v1/public-shares/open", anon, "", 200)
	if session := open["session"].(map[string]any); session["cwd"] != nil || session["machineId"] != nil || session["nativeSessionId"] != nil {
		t.Fatal("public session exposed internal execution metadata", session)
	}
	if me := open["me"].(map[string]any); me["name"] != "Ana" || me["isAnonymous"] != true || me["role"] != "write" {
		t.Fatal(me)
	}
	anon["viewToken"] = open["viewToken"]
	account := map[string]any{"shareToken": live["shareToken"], "visitorId": "account-visitor", "visitorName": "Imposter", "tabId": "first"}
	open = shareRequest(f, visitor, "POST", "/api/v1/public-shares/open", account, "", 200)
	if me := open["me"].(map[string]any); me["userId"] != visitor.userID || me["name"] == "Imposter" || me["isAnonymous"] != nil {
		t.Fatal(me)
	}
	account["viewToken"] = open["viewToken"]
	full := shareRequest(f, nil, "POST", "/api/v1/public-shares/open", map[string]any{"shareToken": live["shareToken"], "visitorId": "anonymous-tab"}, "", 410)
	if errorCode(full) != "SHARE_EXPIRED" || open["share"].(map[string]any)["viewCount"] != float64(2) {
		t.Fatal(full, open["share"])
	}
	if _, exists := open["share"].(map[string]any)["ownerId"]; exists {
		t.Fatal("public share exposed ownerId", open["share"])
	}
	shareRequest(f, nil, "POST", "/api/v1/public-shares/poll", account, "", 200)
	shareRequest(f, visitor, "POST", "/api/v1/public-shares/poll", account, "", 200)
	account["tabId"] = "second"
	shareRequest(f, visitor, "POST", "/api/v1/public-shares/poll", account, "", 200)
	account["tabId"] = "first"
	anon["text"] = "Anonymous live message"
	shareRequest(f, nil, "POST", "/api/v1/public-shares/messages", anon, "", 202)
	anon["text"], anon["queueIfBusy"] = "Queued anonymous message", true
	shareRequest(f, nil, "POST", "/api/v1/public-shares/messages", anon, "", 202)
	delete(anon, "text")
	delete(anon, "queueIfBusy")
	rec := f.server.store.state.Sessions[id]
	if event := rec.Events[len(rec.Events)-1]; event.Text != "Anonymous live message" || event.Data["senderName"] != "Ana" || event.Data["senderAnonymous"] != true ||
		len(rec.Inbox) != 1 || !rec.Inbox[0].SenderAnonymous || rec.Inbox[0].SenderName != "Ana" {
		t.Fatal("public sender attribution was lost")
	}
	before, err := os.ReadFile(f.path)
	if err != nil {
		t.Fatal(err)
	}
	presence := func(tab string, leave bool) []any {
		return shareRequest(f, owner, "POST", path+"/presence", map[string]any{"tabId": tab, "leave": leave}, "", 200)["viewers"].([]any)
	}
	presence("owner-first", false)
	presence("owner-second", false)
	if viewers := presence("owner-first", true); len(viewers) != 3 || viewers[0].(map[string]any)["userId"] != owner.userID {
		t.Fatal("presence failed to deduplicate tabs or merge public viewers", viewers)
	}
	polled := shareRequest(f, nil, "POST", "/api/v1/public-shares/poll", anon, "", 200)
	if len(polled["viewers"].([]any)) != 3 {
		t.Fatal(polled)
	}
	for _, raw := range polled["viewers"].([]any) {
		if _, exists := raw.(map[string]any)["userId"]; exists {
			t.Fatal("public presence exposed userId", raw)
		}
	}
	after, err := os.ReadFile(f.path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("polling or presence wrote controller state", err)
	}
	account["leave"] = true
	leaving := shareRequest(f, visitor, "POST", "/api/v1/public-shares/poll", account, "", 200)
	if len(leaving["viewers"].([]any)) != 3 {
		t.Fatal("one tab's leave removed another tab", leaving)
	}
	account["tabId"] = "second"
	leaving = shareRequest(f, nil, "POST", "/api/v1/public-shares/poll", account, "", 200)
	if len(leaving["viewers"].([]any)) != 2 {
		t.Fatal(leaving)
	}
	f.clock = f.clock.Add(presenceTTL)
	if viewers := presence("owner-second", false); len(viewers) != 1 {
		t.Fatal("expired viewers remained visible", viewers)
	}
	checkedAccount(owner, "POST", path+"/shares/"+live["id"].(string)+"/revoke", map[string]any{}, 200)
	shareRequest(f, nil, "POST", "/api/v1/public-shares/poll", anon, "", 410)
}

func TestCollaborationEditorUsesBoundKubernetesCluster(t *testing.T) {
	f, cluster := clusterFixture(t)
	clusterFakeWorker(t, f, cluster, "worker-collaboration")
	project := f.owner.project("Kubernetes collaboration")
	path := "/api/v1/projects/" + project
	editor := newAccount(f.f, "cluster-editor-share@example.test", "register", f.owner.invite(project, "editor", ""))
	checkedAccount(f.owner, "POST", path+"/locations", map[string]any{"machineId": cluster, "cwd": "/workspace"}, 201)
	input := map[string]any{"projectId": project, "machineId": cluster, "harnessId": "codex", "cwd": "/workspace", "title": "Bound execution"}
	session := checkedAccount(editor, http.MethodPost, "/api/v1/sessions", input, 201)
	if session["machineId"] != cluster || f.f.server.store.state.Sessions[session["id"].(string)].WorkerMachineID != "worker-collaboration" {
		t.Fatal("bound logical cluster did not dispatch to its worker", session)
	}
}

func TestCollaborationLegacyInvitationPersistence(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "legacy-link-owner@example.test", "bootstrap", "")
	project := owner.project("Legacy invitations")
	open := owner.invite(project, "viewer", "")
	spent := owner.invite(project, "viewer", "")
	newAccount(f, "legacy-link-viewer@example.test", "register", spent)
	zero := owner.invite(project, "viewer", "")

	f.server.store.mu.Lock()
	old := f.server.store.state
	deleteToken := func(token string) *Invitation {
		hash := digest([]byte(token))
		for _, record := range old.Invitations {
			if record.TokenHash == hash {
				record.TokenCipher = nil
				record.Invitation.MaxUses = 0
				record.Invitation.UsedCount = 0
				return &record.Invitation
			}
		}
		panic("fixture invitation missing")
	}
	deleteToken(open)
	deleteToken(spent)
	deleteToken(zero).ExpiresAt = &time.Time{}
	old.SessionShares = nil
	data, err := json.Marshal(old)
	if err == nil {
		err = f.server.store.save(old, data)
	}
	f.server.store.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	f.restart()
	for _, token := range []string{spent, zero} {
		shareRequest(f, nil, "POST", "/api/v1/invitations/preview", map[string]any{"inviteToken": token}, "", 400)
	}
	body := shareRequest(f, nil, "POST", "/api/v1/invitations/preview", map[string]any{"inviteToken": open}, "", 200)
	expiry, err := time.Parse(time.RFC3339Nano, body["expiresAt"].(string))
	if err != nil || !expiry.Equal(f.clock.Add(7*24*time.Hour)) || body["maxUses"] != float64(1) {
		t.Fatal("legacy invitation defaults changed", body)
	}
	newAccount(f, "legacy-link-new@example.test", "register", open)
	shareRequest(f, nil, "POST", "/api/v1/invitations/preview", map[string]any{"inviteToken": open}, "", 400)
}

func TestCollaborationPublicAttachmentCutoffAndEventRedaction(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 4)
	enableM1(f, machine, node, report)
	owner := newAccount(f, "public-attachment-owner@example.test", "bootstrap", "")
	id, _ := f.open(machine, "/work")
	img := []byte("\x89PNG\r\n\x1a\nexample")
	asset := uploadMessageAsset(t, owner, id, "image.png", img)
	f.event(machine, node, id, "shared-image", "user_message", map[string]any{
		"attachments": []MessageAttachment{{AssetID: asset}}, "senderName": "Example", "senderAvatar": "avatar",
		"isAnonymous": true, "cwd": "/work", "machineId": machine, "worktreeBranch": "example", "parentSessionId": "parent", "sessionId": id,
	})
	share := owner.createShare(id, map[string]any{"scope": "public", "permission": "read", "contentMode": "snapshot", "maxViews": 1})
	hidden := uploadMessageAsset(t, owner, id, "later.png", img)
	f.event(machine, node, id, "later-image", "user_message", map[string]any{"attachments": []MessageAttachment{{AssetID: hidden}}})
	query := url.Values{"shareToken": {share["shareToken"].(string)}, "visitorId": {"attachment-tab"}, "preview": {"1"}}
	download := func(id string, want int) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "http://controller/api/v1/public-shares/attachments/"+id+"?"+query.Encode(), nil)
		f.server.ServeHTTP(w, r)
		expect(t, w.Code, want, w.Body.String())
		return w
	}
	download(asset, 410)
	opened := shareRequest(f, nil, "POST", "/api/v1/public-shares/open", map[string]any{"shareToken": share["shareToken"], "visitorId": "attachment-tab"}, "", 200)
	events := opened["events"].([]any)
	if len(events) != 1 {
		t.Fatal(events)
	}
	data := events[0].(map[string]any)["data"].(map[string]any)
	for _, key := range []string{"cwd", "machineId", "worktreeBranch", "parentSessionId", "sessionId"} {
		if _, exists := data[key]; exists {
			t.Fatal("public event exposed", key, data)
		}
	}
	if data["senderName"] != "Example" || data["senderAvatar"] != "avatar" || data["isAnonymous"] != true || len(data["attachments"].([]any)) != 1 {
		t.Fatal(data)
	}
	private := checkedAccount(owner, "GET", "/api/v1/sessions/"+id+"/events", nil, 200)["events"].([]any)[0].(map[string]any)
	if private["data"].(map[string]any)["cwd"] != "/work" {
		t.Fatal("public projection changed the stored event", private)
	}
	query.Set("viewToken", opened["viewToken"].(string))
	view := download(asset, 200)
	if !bytes.Equal(view.Body.Bytes(), img) || view.Header().Get("Content-Type") != "image/png" ||
		!strings.HasPrefix(view.Header().Get("Content-Disposition"), "inline") || view.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatal("public preview did not stream the image", view.Header())
	}
	query.Del("preview")
	view = download(asset, 200)
	if !bytes.Equal(view.Body.Bytes(), img) || !strings.HasPrefix(view.Header().Get("Content-Disposition"), "attachment") {
		t.Fatal("public download did not stream the file", view.Header())
	}
	download(hidden, 404)
	query.Set("visitorId", "different-visitor")
	download(asset, 410)
	query.Set("visitorId", "attachment-tab")
	query.Set("accessToken", "not-allowed")
	download(asset, 400)
	query.Del("accessToken")
	checkedAccount(owner, "POST", "/api/v1/sessions/"+id+"/shares/"+share["id"].(string)+"/revoke", map[string]any{}, 200)
	download(asset, 410)
}

func TestCollaborationSessionShareInputValidation(t *testing.T) {
	f := setup(t)
	machine, _, _ := f.machine("linux", 2)
	owner := newAccount(f, "share-input-owner@example.test", "bootstrap", "")
	id, _ := f.open(machine, "/work")
	path := "/api/v1/sessions/" + id + "/shares"
	for _, fields := range []map[string]any{
		{},
		{"maxViews": 0},
		{"maxViews": -1},
		{"maxViews": 1000001},
		{"unlimitedViews": true, "maxViews": 1},
		{"unlimitedViews": true, "permanent": true, "expiresInSeconds": 10},
		{"unlimitedViews": true, "upToSequence": -1},
		{"unlimitedViews": true, "upToSequence": 1},
	} {
		fields["scope"], fields["permission"], fields["contentMode"] = "public", "read", "snapshot"
		checkedAccount(owner, "POST", path, fields, 400)
	}
	checkedAccount(owner, "POST", path, map[string]any{"scope": "public", "permission": "read", "contentMode": "snapshot",
		"unlimitedViews": true, "maxViews": 0, "upToSequence": 0}, 201)
}

func TestCollaborationPrivateGitCredentialMachineBoundary(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "credential-project-owner@example.test", "bootstrap", "")
	project := owner.project("Git credential boundaries")
	admin := newAccount(f, "credential-project-admin@example.test", "register", owner.invite(project, "admin", ""))
	ownerMachine, ownerNode, ownerReport := accountMachine(t, owner)
	adminMachine, adminNode, adminReport := accountMachine(t, admin)
	enableM1(f, ownerMachine, ownerNode, ownerReport)
	enableM1(f, adminMachine, adminNode, adminReport)
	path := "/api/v1/projects/" + project
	location := func(c *accountClient, machine string) string {
		return checkedAccount(c, "POST", path+"/locations", map[string]any{"machineId": machine, "cwd": "/work/repo", "mode": "managed"}, 201)["id"].(string)
	}
	ownerLoc, adminLoc := location(owner, ownerMachine), location(admin, adminMachine)
	credential := createPrivateProfile(t, admin, "credentials", "credential", map[string]any{"name": "Git", "type": "api_key", "secret": "fixture-admin-secret"})
	checkedAccount(admin, "PATCH", path, map[string]any{"gitCredentialId": credential,
		"repoManifest": map[string]any{"primaryRemoteUrl": "https://repo.example.test/team.git"}}, 200)
	for _, request := range []struct {
		path  string
		input map[string]any
	}{
		{path + "/locations/" + ownerLoc + "/sync", map[string]any{}},
		{"/api/v1/sessions", map[string]any{"machineId": ownerMachine, "projectId": project, "cwd": "/work/repo", "harnessId": "codex", "title": "Cross-owner checkout"}},
	} {
		before := len(f.server.store.state.Commands)
		response := checkedAccount(admin, "POST", request.path, request.input, 403)
		if errorCode(response) != "CREDENTIAL_MACHINE_MISMATCH" || len(f.server.store.state.Commands) != before {
			t.Fatal(response)
		}
	}
	checkedAccount(admin, "POST", path+"/locations/"+adminLoc+"/sync", map[string]any{}, 202)
	status, body := f.request("GET", "/api/v1/machines/"+adminMachine+"/commands", adminNode, "", nil)
	expect(t, status, 200, body)
	items := body["commands"].([]any)
	command := items[len(items)-1].(map[string]any)
	if command["payload"].(map[string]any)["gitCredential"].(map[string]any)["secret"] != "fixture-admin-secret" {
		t.Fatal("own machine did not receive the Git credential")
	}
}

func TestCollaborationWorktreeWorkspaceFileScope(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 6)
	enableM1(f, machine, node, report)
	owner := newAccount(f, "worktree-project-owner@example.test", "bootstrap", "")
	project := owner.project("Private worktrees")
	editor := newAccount(f, "worktree-project-editor@example.test", "register", owner.invite(project, "editor", ""))
	admin := newAccount(f, "worktree-project-admin@example.test", "register", owner.invite(project, "admin", ""))
	path := "/api/v1/projects/" + project
	checkedAccount(owner, "POST", path+"/locations", map[string]any{"machineId": machine, "cwd": "/work"}, 201)
	open := map[string]any{"machineId": machine, "projectId": project, "cwd": "/work", "harnessId": "codex", "title": "Private worktree", "worktree": true}
	id := checkedAccount(owner, "POST", "/api/v1/sessions", open, 201)["id"].(string)
	cwd := "/work/.aib-worktrees/" + id
	f.event(machine, node, id, "ready-worktree-scope", "worktree_ready", map[string]any{"cwd": cwd, "branch": "aib/" + id})
	open["cwd"], open["worktree"] = cwd, false
	checkedAccount(editor, "POST", "/api/v1/sessions", open, 403)
	files := map[string]any{"projectId": project, "cwd": cwd, "query": "private"}
	checkedAccount(editor, "POST", "/api/v1/machines/"+machine+"/workspace-files", files, 404)
	owner.shareProject(id, "read")
	checkedAccount(editor, "POST", "/api/v1/sessions", open, 201)

	probe := func(c *accountClient, machine, node, kind string, input map[string]any, wantedCwd, wantedScope string) {
		t.Helper()
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			raw, _ := json.Marshal(input)
			r := httptest.NewRequest("POST", "http://controller/api/v1/machines/"+machine+"/"+strings.ReplaceAll(kind, "_", "-"), bytes.NewReader(raw))
			r.AddCookie(c.cookie)
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-CSRF-Token", c.csrf)
			r.Header.Set("Origin", "http://localhost:5173")
			w := httptest.NewRecorder()
			f.server.ServeHTTP(w, r)
			done <- w
		}()
		deadline := time.After(2 * time.Second)
		var command Command
		for command.ID == "" {
			f.server.store.mu.Lock()
			for _, queued := range f.server.store.state.Commands {
				if queued.Command.MachineID == machine && queued.Command.Type == kind && queued.Result == nil {
					command = queued.Command
				}
			}
			f.server.store.mu.Unlock()
			if command.ID != "" {
				break
			}
			select {
			case response := <-done:
				t.Fatalf("workspace request denied: %d %s", response.Code, response.Body.String())
			case <-deadline:
				t.Fatal("workspace command was not queued")
			case <-time.After(time.Millisecond):
			}
		}
		if command.Payload["cwd"] != wantedCwd || command.Payload["scopeCwd"] != wantedScope {
			t.Fatal(command)
		}
		reply := map[string]any{"ok": true, "workspaceFiles": map[string]any{"cwd": wantedCwd, "files": []any{}, "truncated": false}}
		if kind == "workspace_probe" {
			reply = map[string]any{"ok": true, "workspaceProbe": map[string]any{"roots": []string{"/work"}, "currentCwd": wantedCwd, "entries": []any{}}}
		}
		m3Ack(t, f, machine, node, command.ID, reply)
		select {
		case response := <-done:
			expect(t, response.Code, 200, response.Body.String())
		case <-time.After(2 * time.Second):
			t.Fatal("workspace request did not receive the Node result")
		}
	}
	probe(owner, machine, node, "workspace_files", files, cwd, cwd)
	probe(editor, machine, node, "workspace_files", files, cwd, cwd)
	adminMachine, adminNode, adminReport := accountMachine(t, admin)
	enableM1(f, adminMachine, adminNode, adminReport)
	root := "/work/.aib-workspaces/projects/" + project
	probe(admin, adminMachine, adminNode, "workspace_probe", map[string]any{"projectId": project}, root, root)
}

func TestCollaborationMemberDepartureStopsOwnedSessionsAndDeniesDeviceRequests(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 6)
	enableM1(f, machine, node, report)
	owner := newAccount(f, "departure-owner@example.test", "bootstrap", "")
	project := owner.project("Departing contributor")
	admin := newAccount(f, "departure-admin@example.test", "register", owner.invite(project, "admin", ""))
	path := "/api/v1/projects/" + project
	checkedAccount(owner, "POST", path+"/locations", map[string]any{"machineId": machine, "cwd": "/work"}, 201)
	device := createPrivateProfile(t, admin, "device-resources", "device", map[string]any{"name": "Project SSH", "type": "ssh", "endpoint": "ssh://builder.example.test"})
	checkedAccount(admin, "POST", path+"/bound-devices", map[string]any{"deviceId": device, "mode": "ask"}, 201)
	open := map[string]any{"machineId": machine, "projectId": project, "cwd": "/work", "harnessId": "codex", "title": "Shared machine"}
	adminSession := checkedAccount(admin, "POST", "/api/v1/sessions", open, 201)["id"].(string)
	f.event(machine, node, adminSession, "departing-running", "status", map[string]any{"status": "running"})
	ownerSession := checkedAccount(owner, "POST", "/api/v1/sessions", open, 201)["id"].(string)
	f.event(machine, node, ownerSession, "surviving-running", "status", map[string]any{"status": "running"})

	const permissionID = "devperm_leaving"
	const otherPermission = "devperm_other"
	result := make(chan bool, 1)
	f.server.store.mu.Lock()
	rec := f.server.store.state.Sessions[ownerSession]
	rec.UnderlyingStatus, rec.Session.Status = "running", "waiting_permission"
	rec.PendingPermissions[permissionID] = []string{"allow", "deny"}
	rec.PendingPermissions[otherPermission] = []string{"allow", "deny"}
	err := f.server.systemEvent(rec, "permission_request", "", map[string]any{
		"requestId": permissionID, "details": map[string]any{"deviceId": device},
	})
	f.server.devicePermissions = map[string]devicePermissionWaiter{
		permissionID: {sessionID: ownerSession, machineID: machine, result: result},
	}
	f.server.store.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}

	checkedAccount(owner, "POST", path+"/members/"+admin.userID+"/remove", map[string]any{}, 200)
	st := &f.server.store.state
	stopped := st.Sessions[adminSession]
	if stopped.Session.Status != "interrupted" || stopped.Session.Error != "The session owner left the project; execution was stopped." {
		t.Fatal(stopped.Session)
	}
	live := st.Sessions[ownerSession]
	if _, pending := live.PendingPermissions[permissionID]; pending || len(live.PendingPermissions[otherPermission]) == 0 ||
		live.Session.Status != "waiting_permission" || len(st.Projects[project].BoundDevices) != 0 {
		t.Fatal(live.Session.Status, live.PendingPermissions, st.Projects[project].BoundDevices)
	}
	select {
	case allowed := <-result:
		if allowed {
			t.Fatal("approval remained valid after device withdrawal")
		}
	default:
		t.Fatal("the pending device waiter was never notified")
	}
	foundClose := false
	for _, queued := range st.Commands {
		if queued.Command.SessionID == adminSession && queued.Command.Type == "close" && !queued.Retired {
			foundClose = true
		}
	}
	if !foundClose {
		t.Fatal("departing member's execution on the owner's machine was not stopped")
	}
}
func TestCollaborationPresenceFocusSequence(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 4)
	enableV2(f, machine, node, report)
	owner := newAccount(f, "focus-owner@example.test", "bootstrap", "")
	project := owner.project("Shared focus")
	editor := newAccount(f, "focus-editor@example.test", "register", owner.invite(project, "editor", ""))
	reader := newAccount(f, "focus-snapshot@example.test", "register", owner.invite(project, "viewer", ""))
	checkedAccount(owner, "POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": machine, "cwd": "/work"}, 201)
	id := checkedAccount(owner, "POST", "/api/v1/sessions", map[string]any{
		"projectId": project, "machineId": machine, "cwd": "/work", "title": "Presence focus", "harnessId": "codex",
	}, 201)["id"].(string)
	for _, event := range []string{"focus-one", "focus-two", "focus-three"} {
		f.event(machine, node, id, event, "notice", nil)
	}
	owner.createShare(id, map[string]any{"scope": "project", "audience": "members", "memberIds": []string{editor.userID},
		"contentMode": "live", "permission": "read", "unlimitedViews": true})
	owner.createShare(id, map[string]any{"scope": "project", "audience": "members", "memberIds": []string{reader.userID},
		"contentMode": "snapshot", "upToSequence": 1, "permission": "read", "unlimitedViews": true})
	publicLive := owner.createShare(id, map[string]any{"scope": "public", "contentMode": "live", "permission": "read", "maxViews": 1})
	publicSnapshot := owner.createShare(id, map[string]any{"scope": "public", "contentMode": "snapshot", "upToSequence": 1, "permission": "read", "maxViews": 1})

	assertFocus := func(response map[string]any, key string, want int) {
		t.Helper()
		for _, item := range response["viewers"].([]any) {
			viewer := item.(map[string]any)
			if viewer["key"] != key {
				continue
			}
			got, present := viewer["focusSequence"]
			if want == 0 && present || want != 0 && got != float64(want) {
				t.Fatalf("viewer %s focus=%v, want %d (zero omitted)", key, got, want)
			}
			return
		}
		t.Fatalf("missing presence viewer %s", key)
	}

	liveInput := map[string]any{"shareToken": publicLive["shareToken"], "visitorId": "live-focus", "focusSequence": -1}
	shareRequest(f, nil, "POST", "/api/v1/public-shares/open", liveInput, "", 400)
	liveInput["focusSequence"] = 99
	opened := shareRequest(f, nil, "POST", "/api/v1/public-shares/open", liveInput, "", 200)
	liveInput["viewToken"] = opened["viewToken"]
	assertFocus(opened, "visitor:live-focus", 3)

	snapshotInput := map[string]any{"shareToken": publicSnapshot["shareToken"], "visitorId": "snapshot-focus", "focusSequence": 99}
	opened = shareRequest(f, nil, "POST", "/api/v1/public-shares/open", snapshotInput, "", 200)
	snapshotInput["viewToken"] = opened["viewToken"]
	assertFocus(opened, "visitor:snapshot-focus", 1)
	assertFocus(opened, "visitor:live-focus", 0)

	before, err := os.ReadFile(f.path)
	if err != nil || bytes.Contains(before, []byte(`"focusSequence"`)) {
		t.Fatal("focus persisted during public share open", err)
	}
	heartbeat := func(client *accountClient, tab string, focus, wantStatus int) map[string]any {
		return shareRequest(f, client, "POST", "/api/v1/sessions/"+id+"/presence",
			map[string]any{"tabId": tab, "focusSequence": focus}, "", wantStatus)
	}
	poll := func(input map[string]any, focus, wantStatus int) map[string]any {
		input["focusSequence"] = focus
		return shareRequest(f, nil, "POST", "/api/v1/public-shares/poll", input, "", wantStatus)
	}

	heartbeat(owner, "first", -1, 400)
	// Both tabs update under the same fixture timestamp.
	heartbeat(owner, "first", 2, 200)
	heartbeat(owner, "second", 99, 200)
	assertFocus(heartbeat(editor, "editor", 2, 200), owner.userID, 3)
	assertFocus(heartbeat(owner, "second", 0, 200), editor.userID, 2)
	assertFocus(heartbeat(editor, "editor", 2, 200), owner.userID, 0)
	heartbeat(owner, "second", 3, 200)

	poll(liveInput, -1, 400)
	assertFocus(poll(liveInput, 99, 200), owner.userID, 3)
	assertFocus(heartbeat(owner, "second", 3, 200), "visitor:live-focus", 3)
	projectView := heartbeat(reader, "reader", 99, 200)
	assertFocus(projectView, reader.userID, 1)
	assertFocus(projectView, owner.userID, 0)
	assertFocus(projectView, "visitor:live-focus", 0)
	publicView := poll(snapshotInput, 99, 200)
	assertFocus(publicView, "visitor:snapshot-focus", 1)
	assertFocus(publicView, owner.userID, 0)
	assertFocus(publicView, "visitor:live-focus", 0)
	assertFocus(poll(liveInput, 0, 200), owner.userID, 3)
	assertFocus(heartbeat(owner, "second", 3, 200), "visitor:live-focus", 0)

	after, err := os.ReadFile(f.path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("presence or public poll changed controller state", err)
	}
}
