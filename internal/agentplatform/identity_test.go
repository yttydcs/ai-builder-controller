package agentplatform

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testPassword = "this-is-a-test-password-123"

type accountClient struct {
	f            *fixture
	cookie       *http.Cookie
	csrf, userID string
}

func accountRequest(f *fixture, method, path string, body any, cookie *http.Cookie, csrf, key, proof, origin string) (int, map[string]any, []*http.Cookie) {
	f.t.Helper()
	raw, _ := json.Marshal(body)
	r := httptest.NewRequest(method, "http://controller"+path, bytes.NewReader(raw))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-AIBuilder-Request", "1")
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	if cookie != nil {
		r.AddCookie(cookie)
	}
	if csrf != "" {
		r.Header.Set("X-CSRF-Token", csrf)
	}
	if key != "" {
		r.Header.Set("Idempotency-Key", key)
	}
	if proof != "" {
		r.Header.Set("Authorization", "Bearer "+proof)
	}
	w := httptest.NewRecorder()
	f.server.ServeHTTP(w, r)
	var value map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &value); err != nil {
		f.t.Fatalf("non-JSON account response: %d", w.Code)
	}
	return w.Code, value, w.Result().Cookies()
}
func newAccount(f *fixture, email, mode, invite string) *accountClient {
	f.t.Helper()
	proof := ""
	if mode == "bootstrap" {
		proof = ownerToken
	}
	status, value, cookies := accountRequest(f, "POST", "/api/v1/auth/"+mode, map[string]any{"email": email, "name": "Test Account", "password": testPassword, "inviteToken": invite}, nil, "", "", proof, "http://localhost:5173")
	expect(f.t, status, 200, value)
	if len(cookies) != 1 || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteLaxMode {
		f.t.Fatal("unsafe account cookie")
	}
	return &accountClient{f: f, cookie: cookies[0], csrf: value["csrfToken"].(string), userID: value["user"].(map[string]any)["id"].(string)}
}
func (c *accountClient) request(method, path string, value any) (int, map[string]any) {
	key := ""
	if method == "POST" || method == "PATCH" {
		key = c.f.key()
	}
	return c.withKey(method, path, value, key)
}
func (c *accountClient) withKey(method, path string, value any, key string) (int, map[string]any) {
	status, result, _ := accountRequest(c.f, method, path, value, c.cookie, c.csrf, key, "", "http://localhost:5173")
	return status, result
}
func (c *accountClient) project(name string) string {
	c.f.t.Helper()
	status, value := c.request("POST", "/api/v1/projects", map[string]any{"name": name})
	expect(c.f.t, status, 201, value)
	return value["id"].(string)
}
func (c *accountClient) invite(project, role, email string) string {
	c.f.t.Helper()
	status, value := c.request("POST", "/api/v1/projects/"+project+"/invitations", map[string]any{"role": role, "email": email})
	expect(c.f.t, status, 201, value)
	return value["inviteToken"].(string)
}

func TestAccountBootstrapClaimsOnlyLegacyResourcesAndPersists(t *testing.T) {
	f := setup(t)
	machine, node, _ := f.machine("linux", 8)
	id, _ := f.open(machine, "/work")
	originalHash := f.server.store.state.Machines[machine].TokenHash
	status, value, _ := accountRequest(f, "POST", "/api/v1/auth/bootstrap", map[string]any{"email": "first@example.test", "name": "First", "password": testPassword}, nil, "", "", "wrong-owner-proof", "http://localhost:5173")
	expect(t, status, 401, value)
	first := newAccount(f, "First@Example.Test", "bootstrap", "")
	if f.server.store.state.Machines[machine].Machine.OwnerID != first.userID || f.server.store.state.Sessions[id].Session.OwnerID != first.userID || f.server.store.state.Machines[machine].TokenHash != originalHash {
		t.Fatal("legacy identity or node credentials changed")
	}
	status, value = f.request("GET", "/api/v1/machines/"+machine+"/commands", node, "", nil)
	expect(t, status, 200, value)
	status, value, _ = accountRequest(f, "POST", "/api/v1/auth/bootstrap", map[string]any{"email": "takeover@example.test", "name": "Other", "password": testPassword}, nil, "", "", ownerToken, "http://localhost:5173")
	expect(t, status, 409, value)
	f.restart()
	status, value = first.request("GET", "/api/v1/auth/me", nil)
	expect(t, status, 200, value)
	if value["user"].(map[string]any)["email"] != "first@example.test" {
		t.Fatal("email normalization or auth persistence failed")
	}
	status, value = f.request("GET", "/api/v1/machines", ownerToken, "", nil)
	expect(t, status, 200, value)
	if len(value["machines"].([]any)) != 1 {
		t.Fatal("legacy owner lost its claimed machine")
	}
}

func TestAccountsProjectRolesDirectoryIsolationAndRevocation(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 8)
	enableV2(f, machine, node, report)
	owner := newAccount(f, "owner@example.test", "bootstrap", "")
	project := owner.project("Shared")
	status, value := owner.request("POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": machine, "cwd": "/work/shared"})
	expect(t, status, 201, value)
	viewer := newAccount(f, "viewer@example.test", "register", owner.invite(project, "viewer", "viewer@example.test"))
	editor := newAccount(f, "editor@example.test", "register", owner.invite(project, "editor", ""))
	status, value = viewer.request("GET", "/api/v1/machines", nil)
	expect(t, status, 200, value)
	roots := value["machines"].([]any)[0].(map[string]any)["roots"].([]any)
	if len(roots) != 1 || roots[0] != "/work/shared" {
		t.Fatal("shared viewer saw unrelated machine roots")
	}
	input := map[string]any{"machineId": machine, "harnessId": "codex", "cwd": "/work/shared", "projectId": project, "title": "Shared conversation", "modelId": "model-real"}
	status, value = viewer.request("POST", "/api/v1/sessions", input)
	expect(t, status, 403, value)
	input["cwd"] = "/work/shared/subdir"
	status, value = editor.request("POST", "/api/v1/sessions", input)
	expect(t, status, 403, value)
	input["cwd"] = "/work/other"
	status, value = editor.request("POST", "/api/v1/sessions", input)
	expect(t, status, 403, value)
	input["cwd"] = "/work/shared"
	status, value = editor.request("POST", "/api/v1/sessions", input)
	expect(t, status, 201, value)
	sessionID := value["id"].(string)
	command := f.server.store.state.Commands[len(f.server.store.state.Commands)-1].Command
	if command.Payload["scopeCwd"] != "/work/shared" || command.Payload["projectId"] != project || command.Payload["modelId"] != "model-real" {
		t.Fatal("missing trusted project/model payload")
	}
	editor.shareProject(sessionID, "write")
	f.event(machine, node, sessionID, "ready-shared", "status", map[string]any{"status": "idle"})
	key := f.key()
	status, value = editor.withKey("POST", "/api/v1/sessions/"+sessionID+"/messages", map[string]any{"text": "hello", "modelId": "model-next", "skillIds": []string{"skill_opaque"}}, key)
	expect(t, status, 202, value)
	status, value = viewer.request("GET", "/api/v1/sessions/"+sessionID+"/events", nil)
	expect(t, status, 200, value)
	status, value = viewer.request("POST", "/api/v1/sessions/"+sessionID+"/interrupt", map[string]any{})
	expect(t, status, 403, value)
	privateID, _ := f.open(machine, "/work/private")
	status, value = editor.request("GET", "/api/v1/sessions/"+privateID, nil)
	expect(t, status, 404, value)
	status, value = owner.request("POST", "/api/v1/projects/"+project+"/members/"+editor.userID+"/remove", map[string]any{})
	expect(t, status, 200, value)
	status, value = editor.withKey("POST", "/api/v1/sessions/"+sessionID+"/messages", map[string]any{"text": "hello", "modelId": "model-next", "skillIds": []string{"skill_opaque"}}, key)
	expect(t, status, 404, value)
	status, value = editor.request("GET", "/api/v1/sessions/"+sessionID+"/events", nil)
	expect(t, status, 200, value)
	status, value = f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(t, status, 200, value)
	f.restart()
	status, value = viewer.request("GET", "/api/v1/projects/"+project, nil)
	expect(t, status, 200, value)
}

func TestAccountCookieCsrfExpiryAndGenericLogin(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "owner@example.test", "bootstrap", "")
	for _, origin := range []string{"", "https://untrusted.example"} {
		status, value, _ := accountRequest(f, "POST", "/api/v1/projects", map[string]any{"name": "forged"}, owner.cookie, owner.csrf, f.key(), "", origin)
		expect(t, status, 403, value)
	}
	status, value, _ := accountRequest(f, "POST", "/api/v1/projects", map[string]any{"name": "forged"}, owner.cookie, "", f.key(), "", "http://localhost:5173")
	expect(t, status, 403, value)
	for _, email := range []string{"owner@example.test", "missing@example.test"} {
		status, value, _ := accountRequest(f, "POST", "/api/v1/auth/login", map[string]any{"email": email, "password": "incorrect"}, nil, "", "", "", "http://localhost:5173")
		expect(t, status, 401, value)
		if value["error"].(map[string]any)["code"] != "INVALID_CREDENTIALS" {
			t.Fatal("login leaks account existence")
		}
	}
	status, value, cookies := accountRequest(f, "POST", "/api/v1/auth/login", map[string]any{"email": "owner@example.test", "password": testPassword}, nil, "", "", "", "http://localhost:5173")
	expect(t, status, 200, value)
	if cookies[0].Value == owner.cookie.Value {
		t.Fatal("login did not rotate session ID")
	}
	status, value = owner.request("POST", "/api/v1/auth/logout", map[string]any{})
	expect(t, status, 200, value)
	status, value = owner.request("GET", "/api/v1/auth/me", nil)
	expect(t, status, 401, value)
	owner.cookie = cookies[0]
	owner.csrf = valueString(value, "csrfToken")
	f.clock = f.clock.Add(13 * time.Hour)
	status, value = owner.request("GET", "/api/v1/auth/me", nil)
	expect(t, status, 401, value)
}
func valueString(value map[string]any, key string) string {
	result, _ := value[key].(string)
	return result
}

func enableV2(f *fixture, machine, node string, report map[string]any) {
	f.t.Helper()
	h := report["harnesses"].([]Harness)
	h[0].Capabilities.Inspect = true
	report["harnesses"] = h
	status, value := f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(f.t, status, 200, value)
}

func TestInvitationSingleUseExpiryRevocationAndActorReplay(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "owner@example.test", "bootstrap", "")
	project := owner.project("A")
	token := owner.invite(project, "editor", "")
	other := newAccount(f, "other@example.test", "register", token)
	status, value, _ := accountRequest(f, "POST", "/api/v1/auth/register", map[string]any{"email": "third@example.test", "name": "Third", "password": testPassword, "inviteToken": token}, nil, "", "", "", "http://localhost:5173")
	expect(t, status, 400, value)
	key := f.key()
	status, first := owner.withKey("POST", "/api/v1/projects", map[string]any{"name": "same body"}, key)
	expect(t, status, 201, first)
	status, second := other.withKey("POST", "/api/v1/projects", map[string]any{"name": "same body"}, key)
	expect(t, status, 201, second)
	if first["id"] == second["id"] {
		t.Fatal("idempotency response leaked between accounts")
	}
	status, value = other.request("GET", "/api/v1/projects/"+first["id"].(string), nil)
	expect(t, status, 404, value)
	status, value = owner.request("POST", "/api/v1/projects/"+project+"/invitations", map[string]any{"role": "viewer", "expiresInSeconds": 1})
	expect(t, status, 201, value)
	expired := value["inviteToken"].(string)
	f.clock = f.clock.Add(2 * time.Second)
	status, value, _ = accountRequest(f, "POST", "/api/v1/invitations/preview", map[string]any{"inviteToken": expired}, nil, "", "", "", "http://localhost:5173")
	expect(t, status, 400, value)
	status, value = owner.request("POST", "/api/v1/projects/"+project+"/invitations", map[string]any{"role": "viewer"})
	expect(t, status, 201, value)
	invID := value["invitation"].(map[string]any)["id"].(string)
	revoked := value["inviteToken"].(string)
	status, value = owner.request("POST", "/api/v1/projects/"+project+"/invitations/"+invID+"/revoke", map[string]any{})
	expect(t, status, 200, value)
	status, value = other.request("POST", "/api/v1/invitations/accept", map[string]any{"inviteToken": revoked})
	expect(t, status, 400, value)
}

func TestLegacyStateMigrationPreservesHistoryAndCiphertext(t *testing.T) {
	f := setup(t)
	machine, node, _ := f.machine("linux", 4)
	session, _ := f.open(machine, "/work")
	f.event(machine, node, session, "native-one", "native_session", map[string]any{"nativeSessionId": "native-preserved"})
	old, err := cloneState(f.server.store.state)
	if err != nil {
		t.Fatal(err)
	}
	old.Version = 1
	old.Users = nil
	old.AccountSessions = nil
	old.Projects = nil
	old.Locations = nil
	old.Invitations = nil
	old.Operations = nil
	for _, m := range old.Machines {
		m.Machine.OwnerID = ""
	}
	for _, s := range old.Sessions {
		s.Session.OwnerID = ""
	}
	for _, e := range old.Enrollments {
		e.OwnerID = ""
	}
	replays := map[string]replay{}
	for key, r := range old.Replays {
		_, uuid, ok := strings.Cut(key, ":")
		if !ok {
			uuid = key
		}
		r.OwnerID = ""
		replays[uuid] = r
	}
	old.Replays = replays
	data, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	f.server.Close()
	f.server = nil
	if err := os.WriteFile(f.path, data, 0600); err != nil {
		t.Fatal(err)
	}
	f.restart()
	if f.server.store.state.Version != 3 || f.server.store.state.Sessions[session].Session.NativeSessionID != "native-preserved" || f.server.store.state.Machines[machine].TokenHash != old.Machines[machine].TokenHash {
		t.Fatal("migration changed native identity/credentials")
	}
	for key, r := range replays {
		if !bytes.Equal(f.server.store.state.Replays[key].Response, r.Response) {
			t.Fatal("migration changed encrypted replay")
		}
	}
	backups, err := filepath.Glob(f.path + ".v1-*.bak")
	if err != nil || len(backups) != 1 {
		t.Fatal("missing content-addressed migration backup")
	}
	backup, err := os.ReadFile(backups[0])
	if err != nil || !bytes.Equal(data, backup) {
		t.Fatal("backup did not preserve original bytes")
	}
	owner := newAccount(f, "owner@example.test", "bootstrap", "")
	f.restart()
	status, value := owner.request("GET", "/api/v1/sessions/"+session, nil)
	expect(t, status, 200, value)
}

func TestInspectionPublicResultScopeRestartAndLateAcknowledgement(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 4)
	owner := newAccount(f, "owner@example.test", "bootstrap", "")
	status, value := owner.request("POST", "/api/v1/machines/"+machine+"/harnesses/codex/inspect", map[string]any{"kind": "catalog", "cwd": "/work"})
	expect(t, status, 422, value)
	harnesses := report["harnesses"].([]Harness)
	harnesses[0].Capabilities.Inspect = true
	report["harnesses"] = harnesses
	status, value = f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(t, status, 200, value)
	status, value = owner.request("POST", "/api/v1/machines/"+machine+"/harnesses/codex/inspect", map[string]any{"kind": "catalog", "cwd": "/work"})
	expect(t, status, 202, value)
	id := value["operation"].(map[string]any)["id"].(string)
	data := map[string]any{"kind": "catalog", "capabilities": InspectCapabilities{Models: true, ModelSelection: true}, "models": []map[string]any{{"id": "real-model", "name": "Real Model"}}}
	result := map[string]any{"ok": true, "data": data}
	status, value = f.request("POST", "/api/v1/machines/"+machine+"/commands/"+id+"/result", node, "", result)
	expect(t, status, 200, value)
	status, value = f.request("POST", "/api/v1/machines/"+machine+"/commands/"+id+"/result", node, "", result)
	expect(t, status, 200, value)
	status, value = owner.request("GET", "/api/v1/operations/"+id, nil)
	expect(t, status, 200, value)
	if value["status"] != "succeeded" {
		t.Fatal("missing typed catalog result")
	}
	f.restart()
	status, value = owner.request("GET", "/api/v1/operations/"+id, nil)
	expect(t, status, 200, value)
	status, value = owner.request("POST", "/api/v1/machines/"+machine+"/harnesses/codex/inspect", map[string]any{"kind": "native_sessions", "cwd": "/work"})
	expect(t, status, 202, value)
	late := value["operation"].(map[string]any)["id"].(string)
	report["instanceId"] = "instance-2"
	status, value = f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(t, status, 200, value)
	status, value = f.request("POST", "/api/v1/machines/"+machine+"/commands/"+late+"/result", node, "", map[string]any{"ok": true, "data": map[string]any{"kind": "native_sessions", "capabilities": InspectCapabilities{NativeSessions: true}, "nativeSessions": []NativeSession{{ID: "native", Title: "history", Cwd: "/work"}}}})
	expect(t, status, 200, value)
	status, value = owner.request("GET", "/api/v1/operations/"+late, nil)
	expect(t, status, 200, value)
	if value["status"] != "failed" || value["result"] != nil {
		t.Fatal("late result revived an obsolete operation")
	}
}

func TestMemberRemovalWithdrawsContributedMachinesAndRejectsInvitationReplay(t *testing.T) {
	f := setup(t)
	owner := newAccount(f, "owner@example.test", "bootstrap", "")
	project := owner.project("Contributions")
	contributor := newAccount(f, "contributor@example.test", "register", owner.invite(project, "admin", ""))
	status, value := contributor.request("POST", "/api/v1/enrollment-tokens", map[string]any{"name": "contributed"})
	expect(t, status, 201, value)
	report := f.report("linux", "contributor-instance", 4)
	report["harnesses"].([]Harness)[0].Capabilities.Inspect = true
	delete(report, "activeSessionIds")
	report["name"] = "contributed"
	status, value = f.request("POST", "/api/v1/machines/enroll", value["enrollmentToken"].(string), "", report)
	expect(t, status, 201, value)
	machine := value["machineId"].(string)
	status, value = contributor.request("POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": machine, "cwd": "/work/project"})
	expect(t, status, 201, value)
	input := map[string]any{"machineId": machine, "harnessId": "codex", "cwd": "/work/project", "projectId": project, "title": "Work on contributed machine"}
	status, value = owner.request("POST", "/api/v1/sessions", input)
	expect(t, status, 201, value)
	session := value["id"].(string)
	status, value = owner.request("POST", "/api/v1/projects/"+project+"/members/"+contributor.userID+"/remove", map[string]any{})
	expect(t, status, 200, value)
	if got := f.server.store.state.Sessions[session].Session.Status; got != "interrupted" {
		t.Fatal("session was not interrupted on member removal", got)
	}
	status, value = contributor.request("GET", "/api/v1/projects/"+project, nil)
	expect(t, status, 404, value)
	status, value = owner.request("POST", "/api/v1/sessions", input)
	expect(t, status, 403, value)
	for _, loc := range f.server.store.state.Locations {
		if loc.ProjectID == project && loc.MachineID == machine {
			t.Fatal("successful removal retained contributed execution authority")
		}
	}
	status, value = contributor.request("GET", "/api/v1/machines", nil)
	expect(t, status, 200, value)
	if len(value["machines"].([]any)) != 1 {
		t.Fatal("member removal lost account-owned machine")
	}
	otherProject := owner.project("Replay target")
	token := owner.invite(otherProject, "viewer", "")
	key := f.key()
	status, value = contributor.withKey("POST", "/api/v1/invitations/accept", map[string]any{"inviteToken": token}, key)
	expect(t, status, 200, value)
	status, value = owner.request("POST", "/api/v1/projects/"+otherProject+"/members/"+contributor.userID+"/remove", map[string]any{})
	expect(t, status, 200, value)
	status, value = contributor.withKey("POST", "/api/v1/invitations/accept", map[string]any{"inviteToken": token}, key)
	expect(t, status, 403, value)
	status, value = contributor.request("POST", "/api/v1/invitations/accept", map[string]any{"inviteToken": token})
	expect(t, status, 403, value)
	f.restart()
}

func TestMachineOwnerCanWithdrawLocationWithoutProjectMembership(t *testing.T) {
	f := setup(t)
	machine, _, _ := f.machine("linux", 4)
	owner := newAccount(f, "owner@example.test", "bootstrap", "")
	project := owner.project("Owned environment")
	status, value := owner.request("POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": machine, "cwd": "/work/project"})
	expect(t, status, 201, value)
	location := value["id"].(string)
	// Simulate a stale grant from an older controller; physical machine ownership
	// must remain sufficient to withdraw it without reading project history.
	newOwner := newAccount(f, "next-owner@example.test", "register", owner.invite(project, "viewer", ""))
	p := f.server.store.state.Projects[project]
	p.Project.OwnerID = newOwner.userID
	p.Members = map[string]membership{newOwner.userID: {Role: "owner", JoinedAt: f.clock}}
	status, value = owner.request("POST", "/api/v1/projects/"+project+"/locations/"+location+"/remove", map[string]any{})
	expect(t, status, 200, value)
	if f.server.store.state.Locations[location] != nil {
		t.Fatal("machine owner could not withdraw its grant")
	}
	f.restart()
}

func TestHttpsCookiePrefixAndInspectionExpiryRejectIncompleteReports(t *testing.T) {
	f := setup(t)
	f.server.auth.publicOrigin = "https://app.example.test"
	status, value, cookies := accountRequest(f, "POST", "/api/v1/auth/bootstrap", map[string]any{"email": "owner@example.test", "name": "Owner", "password": testPassword}, nil, "", "", ownerToken, "https://app.example.test")
	expect(t, status, 200, value)
	if len(cookies) != 1 || cookies[0].Name != secureSessionCookie || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].Domain != "" || cookies[0].Path != "/" {
		t.Fatal("HTTPS account cookie lacks host-bound safeguards")
	}
	owner := &accountClient{f: f, cookie: cookies[0], csrf: value["csrfToken"].(string), userID: value["user"].(map[string]any)["id"].(string)}
	machine, node, report := f.machine("linux", 4)
	harnesses := report["harnesses"].([]Harness)
	harnesses[0].Capabilities.Inspect = true
	report["harnesses"] = harnesses
	status, value = f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(t, status, 200, value)
	status, value = owner.request("POST", "/api/v1/machines/"+machine+"/harnesses/codex/inspect", map[string]any{"kind": "native_sessions", "cwd": "/work/project"})
	expect(t, status, 202, value)
	id := value["operation"].(map[string]any)["id"].(string)
	status, value = f.request("POST", "/api/v1/machines/"+machine+"/commands/"+id+"/result", node, "", map[string]any{"ok": true, "data": map[string]any{"kind": "native_sessions"}})
	expect(t, status, 400, value)
	outside := map[string]any{"ok": true, "data": map[string]any{"kind": "native_sessions", "capabilities": InspectCapabilities{NativeSessions: true}, "nativeSessions": []NativeSession{{ID: "outside", Cwd: "/work/other", Title: "Must not leak"}}}}
	status, value = f.request("POST", "/api/v1/machines/"+machine+"/commands/"+id+"/result", node, "", outside)
	expect(t, status, 400, value)
	f.clock = f.clock.Add(61 * time.Second)
	status, value = owner.request("GET", "/api/v1/operations/"+id, nil)
	expect(t, status, 200, value)
	if value["status"] != "expired" {
		t.Fatal("stale operation remained pending")
	}
	status, value = f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(t, status, 200, value)
	status, value = owner.request("POST", "/api/v1/machines/"+machine+"/harnesses/codex/inspect", map[string]any{"kind": "catalog", "cwd": "/work"})
	expect(t, status, 202, value)
	late := map[string]any{"ok": true, "data": map[string]any{"kind": "native_sessions", "capabilities": InspectCapabilities{NativeSessions: true}}}
	status, value = f.request("POST", "/api/v1/machines/"+machine+"/commands/"+id+"/result", node, "", late)
	expect(t, status, 200, value)
	status, value = f.request("POST", "/api/v1/machines/"+machine+"/commands/"+id+"/result", node, "", late)
	expect(t, status, 200, value)
	f.restart()
}

func TestProjectNativeHistoryRequiresExplicitSharingAndScopesCursor(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 16)
	enableV2(f, machine, node, report)
	owner := newAccount(f, "owner@example.test", "bootstrap", "")
	project := owner.project("Shared history")
	otherProject := owner.project("Other project")
	for _, p := range []string{project, otherProject} {
		status, value := owner.request("POST", "/api/v1/projects/"+p+"/locations", map[string]any{"machineId": machine, "cwd": "/work/same"})
		expect(t, status, 201, value)
	}
	viewer := newAccount(f, "viewer@example.test", "register", owner.invite(project, "viewer", ""))
	editor := newAccount(f, "editor@example.test", "register", owner.invite(project, "editor", ""))
	privateID, _ := f.open(machine, "/work/same")
	f.event(machine, node, privateID, "private-native", "native_session", map[string]any{"nativeSessionId": "private-native-id"})
	open := func(p, native string) string {
		status, value := owner.request("POST", "/api/v1/sessions", map[string]any{"machineId": machine, "harnessId": "codex", "cwd": "/work/same", "projectId": p, "resumeSessionId": native, "title": "Explicitly shared"})
		expect(t, status, 201, value)
		id := value["id"].(string)
		f.event(machine, node, id, "native-"+id, "native_session", map[string]any{"nativeSessionId": native})
		return id
	}
	open(otherProject, "other-project-native-id")
	owner.shareProject(open(project, "shared-native-id"), "read")
	harnesses := report["harnesses"].([]Harness)
	harnesses[0].Capabilities.Inspect = true
	report["harnesses"] = harnesses
	status, value := f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
	expect(t, status, 200, value)
	for _, native := range []string{"private-native-id", "other-project-native-id", "unknown-cli-native-id"} {
		before := len(f.server.store.state.Commands)
		status, value = viewer.request("POST", "/api/v1/machines/"+machine+"/harnesses/codex/inspect", map[string]any{"kind": "native_session", "cwd": "/work/same", "projectId": project, "nativeSessionId": native})
		expect(t, status, 404, value)
		status, value = editor.request("POST", "/api/v1/sessions", map[string]any{"machineId": machine, "harnessId": "codex", "cwd": "/work/same", "projectId": project, "resumeSessionId": native, "title": "Forbidden implicit share"})
		expect(t, status, 404, value)
		if len(f.server.store.state.Commands) != before {
			t.Fatal("unauthorized native read/resume was queued")
		}
	}
	status, value = viewer.request("POST", "/api/v1/machines/"+machine+"/harnesses/codex/inspect", map[string]any{"kind": "native_sessions", "cwd": "/work/same", "projectId": project})
	expect(t, status, 202, value)
	id := value["operation"].(map[string]any)["id"].(string)
	result := InspectResult{Kind: "native_sessions", Capabilities: InspectCapabilities{NativeSessions: true}, NativeSessions: []NativeSession{{ID: "private-native-id", Title: "Private", Cwd: "/work/same"}, {ID: "other-project-native-id", Title: "Other project", Cwd: "/work/same"}, {ID: "unknown-cli-native-id", Title: "CLI private", Cwd: "/work/same"}, {ID: "shared-native-id", Title: "Explicit shared", Cwd: "/work/same"}}, NextCursor: "provider-private-native-id-cursor"}
	status, value = f.request("POST", "/api/v1/machines/"+machine+"/commands/"+id+"/result", node, "", map[string]any{"ok": true, "data": result})
	expect(t, status, 200, value)
	status, value = viewer.request("GET", "/api/v1/operations/"+id, nil)
	expect(t, status, 200, value)
	data := value["result"].(map[string]any)
	items := data["nativeSessions"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["id"] != "shared-native-id" {
		t.Fatal("same-directory private or other-project history leaked")
	}
	cursor := data["nextCursor"].(string)
	if strings.Contains(cursor, "private-native-id") {
		t.Fatal("provider cursor exposed a private native ID")
	}
	encoded, _ := json.Marshal(f.server.store.state.Operations[id])
	for _, private := range []string{"private-native-id", "other-project-native-id", "unknown-cli-native-id"} {
		if bytes.Contains(encoded, []byte(private)) {
			t.Fatal("unshared native history was persisted in another actor's operation")
		}
	}
	status, value = viewer.request("POST", "/api/v1/machines/"+machine+"/harnesses/codex/inspect", map[string]any{"kind": "native_sessions", "cwd": "/work/same", "projectId": project, "cursor": cursor})
	expect(t, status, 202, value)
	nextID := value["operation"].(map[string]any)["id"].(string)
	for _, c := range f.server.store.state.Commands {
		if c.Command.ID == nextID && c.Command.Payload["cursor"] != "provider-private-native-id-cursor" {
			t.Fatal("opaque cursor was not restored inside the correct node scope")
		}
	}
	status, value = editor.request("POST", "/api/v1/machines/"+machine+"/harnesses/codex/inspect", map[string]any{"kind": "native_sessions", "cwd": "/work/same", "projectId": project, "cursor": cursor})
	expect(t, status, 400, value)
	status, value = viewer.request("POST", "/api/v1/machines/"+machine+"/harnesses/codex/inspect", map[string]any{"kind": "native_session", "cwd": "/work/same", "projectId": project, "nativeSessionId": "shared-native-id"})
	expect(t, status, 202, value)
	readID := value["operation"].(map[string]any)["id"].(string)
	detail := InspectResult{Kind: "native_session", Capabilities: InspectCapabilities{NativeHistory: true}, NativeSession: &NativeSessionDetail{ID: "shared-native-id", Title: "Shared", Cwd: "/work/same", UpdatedAt: "2026-11-28T01:02:03Z", Messages: []NativeMessage{{Role: "user", Text: "shared prompt"}}}}
	status, value = f.request("POST", "/api/v1/machines/"+machine+"/commands/"+readID+"/result", node, "", map[string]any{"ok": true, "data": detail})
	expect(t, status, 200, value)
	status, value = viewer.request("GET", "/api/v1/operations/"+readID, nil)
	expect(t, status, 200, value)
	if value["result"].(map[string]any)["nativeSession"].(map[string]any)["updatedAt"] != "2026-11-28T01:02:03Z" {
		t.Fatal("real Node detail.updatedAt was not preserved")
	}
	f.restart()
}

func TestLegacyMigrationRejectsForeignOwnershipWithoutChangingBytes(t *testing.T) {
	f := setup(t)
	machine, _, _ := f.machine("linux", 4)
	old, err := cloneState(f.server.store.state)
	if err != nil {
		t.Fatal(err)
	}
	old.Version = 1
	old.Users = nil
	old.AccountSessions = nil
	old.Projects = nil
	old.Locations = nil
	old.Invitations = nil
	old.Operations = nil
	for _, e := range old.Enrollments {
		e.OwnerID = ""
	}
	replays := map[string]replay{}
	for key, r := range old.Replays {
		_, uuid, _ := strings.Cut(key, ":")
		r.OwnerID = ""
		replays[uuid] = r
	}
	old.Replays = replays
	old.Machines[machine].Machine.OwnerID = "user_foreign_v2"
	data, _ := json.Marshal(old)
	f.server.Close()
	f.server = nil
	if err := os.WriteFile(f.path, data, 0600); err != nil {
		t.Fatal(err)
	}
	server, err := NewServer(Config{StateFile: f.path, AdminToken: ownerToken})
	if err == nil {
		server.Close()
		t.Fatal("foreign version-2 ownership was silently claimed as legacy")
	}
	after, _ := os.ReadFile(f.path)
	if !bytes.Equal(data, after) {
		t.Fatal("failed migration changed original bytes")
	}
}

func TestLegacyNodeRejectsNewControlPayloadsWithoutBreakingPrivateConversation(t *testing.T) {
	f := setup(t)
	machine, node, _ := f.machine("linux", 4)
	owner := newAccount(f, "owner@example.test", "bootstrap", "")
	project := owner.project("Needs modern Node")
	status, value := owner.request("POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": machine, "cwd": "/work/project"})
	expect(t, status, 201, value)
	for _, input := range []map[string]any{{"machineId": machine, "harnessId": "codex", "cwd": "/work/project", "projectId": project, "title": "Shared"}, {"machineId": machine, "harnessId": "codex", "cwd": "/work", "modelId": "unsupported-context", "title": "Typed"}} {
		before := len(f.server.store.state.Commands)
		status, value = owner.request("POST", "/api/v1/sessions", input)
		expect(t, status, 422, value)
		if value["error"].(map[string]any)["code"] != "NODE_UPDATE_REQUIRED" || len(f.server.store.state.Commands) != before {
			t.Fatal("new control payload was delegated to a legacy Node")
		}
	}
	status, value = owner.request("POST", "/api/v1/sessions", map[string]any{"machineId": machine, "harnessId": "codex", "cwd": "/work", "title": "Legacy private"})
	expect(t, status, 201, value)
	id := value["id"].(string)
	f.event(machine, node, id, "legacy-idle", "status", map[string]any{"status": "idle"})
	for _, body := range []map[string]any{{"text": "typed model", "modelId": "model"}, {"text": "typed skill", "skillIds": []string{"skill"}}} {
		before := len(f.server.store.state.Commands)
		status, value = owner.request("POST", "/api/v1/sessions/"+id+"/messages", body)
		expect(t, status, 422, value)
		if len(f.server.store.state.Commands) != before {
			t.Fatal("legacy Node received typed new arguments")
		}
	}
	status, value = owner.request("POST", "/api/v1/sessions/"+id+"/messages", map[string]any{"text": "unchanged old conversation"})
	expect(t, status, 202, value)
}
