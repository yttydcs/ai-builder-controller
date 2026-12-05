package agentplatform

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const ownerToken = "test-owner-credential-at-least-32-characters"

type fixture struct {
	t      *testing.T
	server *Server
	path   string
	clock  time.Time
	seq    int
}

func setup(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, path: filepath.Join(t.TempDir(), "state.json"), clock: time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)}
	f.restart()
	t.Cleanup(func() {
		if f.server != nil {
			if err := f.server.Close(); err != nil {
				t.Error(err)
			}
		}
	})
	return f
}
func (f *fixture) restart() {
	f.t.Helper()
	if f.server != nil {
		if err := f.server.Close(); err != nil {
			f.t.Fatal(err)
		}
	}
	server, err := NewServer(Config{StateFile: f.path, AdminToken: ownerToken, AllowedOrigins: []string{"http://localhost:5173"}, Now: func() time.Time { return f.clock }})
	if err != nil {
		f.t.Fatal(err)
	}
	f.server = server
}
func (f *fixture) key() string { f.seq++; return fmt.Sprintf("%032x", f.seq) }
func (f *fixture) request(method, path, token, key string, value any) (int, map[string]any) {
	f.t.Helper()
	var body []byte
	if value != nil {
		var err error
		body, err = json.Marshal(value)
		if err != nil {
			f.t.Fatal(err)
		}
	}
	return f.raw(method, path, token, key, body)
}
func (f *fixture) raw(method, path, token, key string, body []byte) (int, map[string]any) {
	f.t.Helper()
	r := httptest.NewRequest(method, "http://controller"+path, bytes.NewReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	if key != "" {
		r.Header.Set("Idempotency-Key", key)
	}
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	f.server.ServeHTTP(w, r)
	var decoded map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &decoded); err != nil {
		f.t.Fatalf("%s %s returned non-JSON %d: %s", method, path, w.Code, w.Body.String())
	}
	return w.Code, decoded
}
func expect(t *testing.T, status, want int, value any) {
	t.Helper()
	if status != want {
		t.Fatalf("status=%d want=%d body=%v", status, want, value)
	}
}
func (f *fixture) report(osName, instance string, capacity int) map[string]any {
	root := "/work"
	if osName == "windows" {
		root = `C:\work`
	}
	return map[string]any{"os": osName, "arch": "amd64", "version": "1", "instanceId": instance, "capacity": capacity, "roots": []string{root}, "harnesses": []Harness{{ID: "codex", Name: "Codex", Protocol: "codex-app-server", Available: true, Capabilities: Capabilities{Prompt: true, Interrupt: true, Permissions: true, Resume: true}}}, "activeSessionIds": []string{}}
}
func (f *fixture) machine(osName string, capacity int) (string, string, map[string]any) {
	f.t.Helper()
	status, issue := f.request("POST", "/api/v1/enrollment-tokens", ownerToken, f.key(), map[string]any{"name": "machine"})
	expect(f.t, status, 201, issue)
	body := f.report(osName, "instance-1", capacity)
	delete(body, "activeSessionIds")
	body["name"] = "machine"
	status, enrolled := f.request("POST", "/api/v1/machines/enroll", issue["enrollmentToken"].(string), "", body)
	expect(f.t, status, 201, enrolled)
	delete(body, "name")
	body["activeSessionIds"] = []string{}
	return enrolled["machineId"].(string), enrolled["nodeToken"].(string), body
}
func (f *fixture) open(machine, cwd string) (string, map[string]any) {
	f.t.Helper()
	status, result := f.request("POST", "/api/v1/sessions", ownerToken, f.key(), map[string]any{"machineId": machine, "harnessId": "codex", "cwd": cwd, "title": "Session"})
	expect(f.t, status, 201, result)
	return result["id"].(string), result
}
func (f *fixture) event(machine, node, session, id, kind string, data map[string]any) {
	f.t.Helper()
	status, result := f.request("POST", "/api/v1/machines/"+machine+"/sessions/"+session+"/events", node, "", map[string]any{"events": []IncomingEvent{{EventID: id, Type: kind, Data: data}}})
	expect(f.t, status, 200, result)
}

func TestEnrollmentOwnershipRevocationAndOffline(t *testing.T) {
	f := setup(t)
	status, value := f.request("GET", "/api/v1/machines", "", "", nil)
	expect(t, status, 401, value)
	status, value = f.request("GET", "/healthz", "", "", nil)
	expect(t, status, 200, value)
	if value["product"] != "ai-builder-agent-platform" {
		t.Fatal(value)
	}
	key := f.key()
	status, issue := f.request("POST", "/api/v1/enrollment-tokens", ownerToken, key, map[string]any{"name": "one-use", "expiresInSeconds": 10})
	expect(t, status, 201, issue)
	status, replay := f.request("POST", "/api/v1/enrollment-tokens", ownerToken, key, map[string]any{"name": "one-use", "expiresInSeconds": 10})
	expect(t, status, 201, replay)
	if issue["enrollmentToken"] != replay["enrollmentToken"] {
		t.Fatal("credential replay changed")
	}
	body := f.report("linux", "one", 1)
	delete(body, "activeSessionIds")
	body["name"] = "first"
	status, enrolled := f.request("POST", "/api/v1/machines/enroll", issue["enrollmentToken"].(string), "", body)
	expect(t, status, 201, enrolled)
	status, value = f.request("POST", "/api/v1/machines/enroll", issue["enrollmentToken"].(string), "", body)
	expect(t, status, 401, value)
	a := enrolled["machineId"].(string)
	at := enrolled["nodeToken"].(string)
	b, bt, _ := f.machine("linux", 1)
	status, value = f.request("GET", "/api/v1/machines/"+a+"/commands", bt, "", nil)
	expect(t, status, 403, value)
	status, value = f.request("GET", "/api/v1/sessions", at, "", nil)
	expect(t, status, 401, value)
	f.clock = f.clock.Add(31 * time.Second)
	status, value = f.request("POST", "/api/v1/sessions", ownerToken, f.key(), map[string]any{"machineId": b, "harnessId": "codex", "cwd": "/work", "title": "offline"})
	expect(t, status, 409, value)
	status, value = f.request("POST", "/api/v1/machines/"+a+"/revoke", ownerToken, f.key(), map[string]any{})
	expect(t, status, 200, value)
	status, value = f.request("POST", "/api/v1/machines/"+a+"/heartbeat", at, "", f.report("linux", "one", 1))
	expect(t, status, 403, value)
	contents, err := os.ReadFile(f.path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(contents, []byte(at)) || bytes.Contains(contents, []byte(issue["enrollmentToken"].(string))) {
		t.Fatal("credential stored in plaintext")
	}
	if runtime.GOOS != "windows" {
		info, _ := os.Stat(f.path)
		if info.Mode().Perm() != 0600 {
			t.Fatal(info.Mode())
		}
	}
}

func TestRootsCapacityAndForeignEvents(t *testing.T) {
	f := setup(t)
	linux, lt, _ := f.machine("linux", 1)
	windows, wt, _ := f.machine("windows", 2)
	first, _ := f.open(linux, "/work/project")
	f.open(windows, `c:\WORK\project`)
	for _, cwd := range []string{"/work-other", "/work/../etc", "relative", "C:\\work"} {
		status, value := f.request("POST", "/api/v1/sessions", ownerToken, f.key(), map[string]any{"machineId": linux, "harnessId": "codex", "cwd": cwd, "title": "denied"})
		expect(t, status, 403, value)
	}
	for _, cwd := range []string{`C:\work-other`, `C:\work\..\secret`, `C:work`, `C:\work\file:stream`, `C:\work\dir.`, `\\?\C:\work`} {
		status, value := f.request("POST", "/api/v1/sessions", ownerToken, f.key(), map[string]any{"machineId": windows, "harnessId": "codex", "cwd": cwd, "title": "denied"})
		expect(t, status, 403, value)
	}
	status, value := f.request("POST", "/api/v1/sessions", ownerToken, f.key(), map[string]any{"machineId": linux, "harnessId": "codex", "cwd": "/work/project2", "title": "capacity"})
	expect(t, status, 409, value)
	status, value = f.request("POST", "/api/v1/machines/"+windows+"/sessions/"+first+"/events", wt, "", map[string]any{"events": []IncomingEvent{{EventID: "foreign", Type: "notice"}}})
	expect(t, status, 403, value)
	status, value = f.request("POST", "/api/v1/machines/"+linux+"/sessions/"+first+"/events", lt, "", map[string]any{"events": []IncomingEvent{{EventID: "unknown", Type: "not-a-v1-type"}}})
	expect(t, status, 400, value)
}

func TestCommandIdempotencyAndOnePromptPerSession(t *testing.T) {
	f := setup(t)
	machine, node, _ := f.machine("linux", 2)
	session, _ := f.open(machine, "/work/a")
	f.event(machine, node, session, "idle-1", "status", map[string]any{"status": "idle"})
	key := f.key()
	status, first := f.request("POST", "/api/v1/sessions/"+session+"/messages", ownerToken, key, map[string]string{"text": "hello"})
	expect(t, status, 202, first)
	status, replayed := f.request("POST", "/api/v1/sessions/"+session+"/messages", ownerToken, key, map[string]string{"text": "hello"})
	expect(t, status, 202, replayed)
	if first["commandId"] != replayed["commandId"] {
		t.Fatal("command replay duplicated")
	}
	status, value := f.request("POST", "/api/v1/sessions/"+session+"/messages", ownerToken, key, map[string]string{"text": "different"})
	expect(t, status, 409, value)
	status, value = f.request("POST", "/api/v1/sessions/"+session+"/messages", ownerToken, f.key(), map[string]string{"text": "another"})
	expect(t, status, 409, value)
	status, commands := f.request("GET", "/api/v1/machines/"+machine+"/commands", node, "", nil)
	expect(t, status, 200, commands)
	if len(commands["commands"].([]any)) != 2 {
		t.Fatal(commands)
	}
	path := "/api/v1/machines/" + machine + "/commands/" + first["commandId"].(string) + "/result"
	status, value = f.request("POST", path, node, "", map[string]any{"ok": false, "error": "busy; native turn still running"})
	expect(t, status, 200, value)
	status, value = f.request("POST", path, node, "", map[string]any{"ok": false, "error": "busy; native turn still running"})
	expect(t, status, 200, value)
	status, value = f.request("POST", path, node, "", map[string]any{"ok": true})
	expect(t, status, 409, value)
	status, value = f.request("GET", "/api/v1/sessions/"+session, ownerToken, "", nil)
	expect(t, status, 200, value)
	if value["status"] != "running" {
		t.Fatal("a rejected command fabricated process termination", value)
	}
	f.restart()
	status, replayed = f.request("POST", "/api/v1/sessions/"+session+"/messages", ownerToken, key, map[string]string{"text": "hello"})
	expect(t, status, 202, replayed)
	if first["commandId"] != replayed["commandId"] {
		t.Fatal("restart lost idempotency")
	}
}

func TestEventReplayPaginationPermissionAndRestart(t *testing.T) {
	f := setup(t)
	machine, node, heartbeat := f.machine("linux", 2)
	session, _ := f.open(machine, "/work")
	f.event(machine, node, session, "idle", "status", map[string]any{"status": "idle"})
	f.event(machine, node, session, "idle", "status", map[string]any{"status": "idle"})
	permission := map[string]any{"requestId": "request-1", "title": "Read a file?", "options": []map[string]string{{"id": "allow", "name": "Allow once"}, {"id": "deny", "name": "Deny"}}}
	f.event(machine, node, session, "permission", "permission_request", permission)
	status, value := f.request("POST", "/api/v1/sessions/"+session+"/permissions", ownerToken, f.key(), map[string]string{"requestId": "request-1", "optionId": "other"})
	expect(t, status, 409, value)
	status, value = f.request("POST", "/api/v1/sessions/"+session+"/permissions", ownerToken, f.key(), map[string]string{"requestId": "request-1", "optionId": "allow"})
	expect(t, status, 202, value)
	status, value = f.request("POST", "/api/v1/sessions/"+session+"/permissions", ownerToken, f.key(), map[string]string{"requestId": "request-1", "optionId": "deny"})
	expect(t, status, 409, value)
	status, value = f.request("GET", "/api/v1/sessions/"+session+"/events?after=0&limit=1", ownerToken, "", nil)
	expect(t, status, 200, value)
	if len(value["events"].([]any)) != 1 || value["nextSequence"] != float64(1) {
		t.Fatal(value)
	}
	status, value = f.request("POST", "/api/v1/machines/"+machine+"/sessions/"+session+"/events", node, "", map[string]any{"events": []IncomingEvent{{EventID: "idle", Type: "status", Data: map[string]any{"status": "running"}}}})
	expect(t, status, 409, value)
	heartbeat["instanceId"] = "instance-2"
	status, value = f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", heartbeat)
	expect(t, status, 200, value)
	f.event(machine, node, session, "old-outbox-running", "status", map[string]any{"status": "running"})
	f.event(machine, node, session, "old-outbox-idle", "status", map[string]any{"status": "idle"})
	f.restart()
	status, value = f.request("GET", "/api/v1/sessions/"+session, ownerToken, "", nil)
	expect(t, status, 200, value)
	if value["status"] != "interrupted" {
		t.Fatal("late outbox revived a lost process", value)
	}
	status, value = f.request("GET", "/api/v1/machines/"+machine+"/commands", node, "", nil)
	expect(t, status, 200, value)
	if len(value["commands"].([]any)) != 0 {
		t.Fatal("old commands redelivered to a new Node instance")
	}
	status, value = f.request("GET", "/api/v1/sessions/"+session+"/events?after=1", ownerToken, "", nil)
	expect(t, status, 200, value)
	if len(value["events"].([]any)) != 4 {
		t.Fatal(value)
	}
}

func TestStrictRequestsCorsAndPersistenceFailure(t *testing.T) {
	f := setup(t)
	status, value := f.request("POST", "/api/v1/enrollment-tokens", ownerToken, f.key(), map[string]any{"name": "test", "command": "shell"})
	expect(t, status, 400, value)
	status, value = f.request("POST", "/api/v1/enrollment-tokens", ownerToken, "", map[string]string{"name": "test"})
	expect(t, status, 400, value)
	status, value = f.raw("POST", "/api/v1/enrollment-tokens", ownerToken, f.key(), []byte("null"))
	expect(t, status, 400, value)
	status, value = f.raw("POST", "/api/v1/enrollment-tokens", ownerToken, f.key(), []byte(strings.Repeat("x", (1<<20)+1)))
	expect(t, status, 413, value)
	r := httptest.NewRequest("OPTIONS", "http://controller/api/v1/sessions", nil)
	r.Header.Set("Origin", "https://evil.invalid")
	r.Header.Set("Access-Control-Request-Method", "POST")
	w := httptest.NewRecorder()
	f.server.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal(w.Code)
	}
	r = httptest.NewRequest("OPTIONS", "http://controller/api/v1/sessions", nil)
	r.Header.Set("Origin", "http://localhost:5173")
	r.Header.Set("Access-Control-Request-Method", "POST")
	r.Header.Set("Access-Control-Request-Headers", "Authorization, Content-Type, Idempotency-Key")
	w = httptest.NewRecorder()
	f.server.ServeHTTP(w, r)
	if w.Code != 204 || w.Header().Get("Access-Control-Allow-Origin") != "http://localhost:5173" {
		t.Fatal(w.Code, w.Header())
	}
	old := f.server.store.path
	f.server.store.path = filepath.Join(t.TempDir(), "missing", "state.json")
	status, value = f.request("POST", "/api/v1/enrollment-tokens", ownerToken, f.key(), map[string]string{"name": "do-not-commit"})
	expect(t, status, 500, value)
	if len(f.server.store.state.Enrollments) != 0 {
		t.Fatal("failed persistence changed memory")
	}
	f.server.store.path = old
	other, err := NewServer(Config{StateFile: f.path, AdminToken: ownerToken})
	if err == nil {
		other.Close()
		t.Fatal("two writers acquired one state file")
	}
}

func TestCorruptForeignStateAndHeartbeatWriteAvoidance(t *testing.T) {
	for _, contents := range []string{"{", `{"version":9}`, `{"version":1}`, `null`} {
		t.Run(contents, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.json")
			if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
				t.Fatal(err)
			}
			server, err := NewServer(Config{StateFile: path, AdminToken: ownerToken})
			if err == nil {
				server.Close()
				t.Fatal("invalid state accepted")
			}
			after, _ := os.ReadFile(path)
			if string(after) != contents {
				t.Fatal("existing state overwritten")
			}
		})
	}
	f := setup(t)
	machine, node, heartbeat := f.machine("linux", 1)
	before, err := os.ReadFile(f.path)
	if err != nil {
		t.Fatal(err)
	}
	f.clock = f.clock.Add(10 * time.Second)
	status, value := f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", heartbeat)
	expect(t, status, 200, value)
	after, _ := os.ReadFile(f.path)
	if !bytes.Equal(before, after) {
		t.Fatal("unchanged liveness heartbeat rewrote history")
	}
	if !f.server.store.state.Machines[machine].Machine.LastSeen.Equal(f.clock) {
		t.Fatal("liveness was not refreshed")
	}
}

func TestControlReserveAndEmptyArrays(t *testing.T) {
	if !usesControlReserve("POST /api/v1/sessions/{id}/close", []byte(`{}`)) || usesControlReserve("POST /api/v1/sessions", []byte(`{}`)) {
		t.Fatal("incorrect control reserve")
	}
	if usesControlReserve("POST /api/v1/machines/{id}/sessions/{sessionId}/events", []byte(`{"events":[{"eventId":"chunk","type":"assistant_delta","text":"hi"}]}`)) {
		t.Fatal("ordinary history consumed control reserve")
	}
	f := setup(t)
	for _, path := range []string{"/api/v1/machines", "/api/v1/sessions"} {
		status, value := f.request(http.MethodGet, path, ownerToken, "", nil)
		expect(t, status, 200, value)
		for _, items := range value {
			if items == nil {
				t.Fatal("empty array serialized as null")
			}
		}
	}
}

func TestExpiredEnrollmentAndTerminalSessionCannotRevive(t *testing.T) {
	f := setup(t)
	status, issue := f.request("POST", "/api/v1/enrollment-tokens", ownerToken, f.key(), map[string]any{"name": "expired", "expiresInSeconds": 1})
	expect(t, status, 201, issue)
	f.clock = f.clock.Add(2 * time.Second)
	body := f.report("linux", "expiry-instance", 1)
	delete(body, "activeSessionIds")
	body["name"] = "expired"
	status, value := f.request("POST", "/api/v1/machines/enroll", issue["enrollmentToken"].(string), "", body)
	expect(t, status, 401, value)
	machine, node, heartbeat := f.machine("linux", 1)
	session, _ := f.open(machine, "/work")
	openCommand := f.server.store.state.Commands[len(f.server.store.state.Commands)-1].Command.ID
	f.event(machine, node, session, "ready", "status", map[string]any{"status": "idle"})
	f.event(machine, node, session, "native", "native_session", map[string]any{"nativeSessionId": "native-history"})
	heartbeat["instanceId"] = "new-instance"
	status, value = f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", heartbeat)
	expect(t, status, 200, value)
	// An old outbox must be drainable after restart, even though its command is
	// retired. Accepting that report never executes the old command again.
	status, value = f.request("POST", "/api/v1/machines/"+machine+"/commands/"+openCommand+"/result", node, "", map[string]bool{"ok": true})
	expect(t, status, 200, value)
	status, resumed := f.request("POST", "/api/v1/sessions", ownerToken, f.key(), map[string]any{"machineId": machine, "harnessId": "codex", "cwd": "/work", "title": "resumed", "resumeSessionId": "native-history"})
	expect(t, status, 201, resumed)
	newSession := resumed["id"].(string)
	f.event(machine, node, newSession, "idle-new", "status", map[string]any{"status": "idle"})
	status, value = f.request("POST", "/api/v1/sessions/"+newSession+"/close", ownerToken, f.key(), map[string]any{})
	expect(t, status, 202, value)
	f.event(machine, node, newSession, "closed-new", "status", map[string]any{"status": "closed"})
	f.event(machine, node, newSession, "late-running", "status", map[string]any{"status": "running"})
	status, value = f.request("GET", "/api/v1/sessions/"+newSession, ownerToken, "", nil)
	expect(t, status, 200, value)
	if value["status"] != "closed" {
		t.Fatal("late status revived a closed session", value)
	}
	status, value = f.request("GET", "/api/v1/workflow-runs", ownerToken, "", nil)
	expect(t, status, 404, value)
}

func TestConcurrentPromptsHaveOneDurableWinner(t *testing.T) {
	f := setup(t)
	machine, node, _ := f.machine("linux", 1)
	session, _ := f.open(machine, "/work")
	f.event(machine, node, session, "ready", "status", map[string]any{"status": "idle"})
	keys := []string{f.key(), f.key()}
	statuses := make(chan int, 2)
	for _, key := range keys {
		go func(key string) {
			r := httptest.NewRequest("POST", "http://controller/api/v1/sessions/"+session+"/messages", strings.NewReader(`{"text":"concurrent"}`))
			r.Header.Set("Authorization", "Bearer "+ownerToken)
			r.Header.Set("Idempotency-Key", key)
			w := httptest.NewRecorder()
			f.server.ServeHTTP(w, r)
			statuses <- w.Code
		}(key)
	}
	a, b := <-statuses, <-statuses
	if !((a == 202 && b == 409) || (a == 409 && b == 202)) {
		t.Fatalf("concurrent results %d %d", a, b)
	}
	if len(f.server.store.state.Commands) != 2 {
		t.Fatal("more than one prompt was queued")
	}
	f.restart()
	if len(f.server.store.state.Commands) != 2 || f.server.store.state.Sessions[session].Session.Status != "running" {
		t.Fatal("the one-prompt transaction was not durable")
	}
}

func TestPermissionDetailsPersistWithoutChangingStructuredInput(t *testing.T) {
	f := setup(t)
	machine, node, _ := f.machine("linux", 1)
	session, _ := f.open(machine, "/work")
	details := map[string]any{
		"command":  []any{"git", "status", "--short"},
		"cwd":      "/work/repository",
		"rawInput": map[string]any{"path": "<unsafe-looking>&file.txt", "flags": []any{true, nil, 3}, "nested": map[string]any{"reason": "检查变更", "bytes": 1024}},
	}
	request := map[string]any{"requestId": "approval-details", "title": "Read repository status?", "details": details, "options": []map[string]string{{"id": "allow", "name": "Allow once", "kind": "allow_once"}, {"id": "deny", "name": "Deny"}}}
	f.event(machine, node, session, "permission-details", "permission_request", request)
	f.restart()
	status, value := f.request("GET", "/api/v1/sessions/"+session+"/events?after=0", ownerToken, "", nil)
	expect(t, status, 200, value)
	events := value["events"].([]any)
	if len(events) != 1 {
		t.Fatal(value)
	}
	stored := events[0].(map[string]any)["data"].(map[string]any)["details"]
	want, _ := json.Marshal(details)
	got, _ := json.Marshal(stored)
	if !bytes.Equal(want, got) {
		t.Fatalf("permission details changed: got %s want %s", got, want)
	}
	status, value = f.request("POST", "/api/v1/sessions/"+session+"/permissions", ownerToken, f.key(), map[string]string{"requestId": "approval-details", "optionId": "allow"})
	expect(t, status, 202, value)
}

func TestClosingSessionRetainsHistoryWithoutReopening(t *testing.T) {
	for _, finalStatus := range []string{"closed", "error", "interrupted"} {
		t.Run(finalStatus, func(t *testing.T) {
			f := setup(t)
			machine, node, _ := f.machine("linux", 1)
			session, _ := f.open(machine, "/work")
			f.event(machine, node, session, "ready", "status", map[string]any{"status": "idle"})
			status, value := f.request("POST", "/api/v1/sessions/"+session+"/close", ownerToken, f.key(), map[string]any{})
			expect(t, status, 202, value)
			for _, lateStatus := range []string{"idle", "running", "waiting_permission", "opening", "disconnected"} {
				f.event(machine, node, session, "late-"+lateStatus, "status", map[string]any{"status": lateStatus})
			}
			f.event(machine, node, session, "late-permission", "permission_request", map[string]any{"requestId": "late-request", "title": "Late approval", "options": []map[string]string{{"id": "allow", "name": "Allow"}}})
			status, value = f.request("GET", "/api/v1/sessions/"+session, ownerToken, "", nil)
			expect(t, status, 200, value)
			if value["status"] != "closing" {
				t.Fatal("late events reopened a closing session", value)
			}
			status, value = f.request("POST", "/api/v1/sessions/"+session+"/messages", ownerToken, f.key(), map[string]string{"text": "must not enter a closing process"})
			expect(t, status, 409, value)
			status, value = f.request("GET", "/api/v1/sessions/"+session+"/events?after=1", ownerToken, "", nil)
			expect(t, status, 200, value)
			if len(value["events"].([]any)) != 6 {
				t.Fatal("late history was discarded", value)
			}
			f.event(machine, node, session, "terminal", "status", map[string]any{"status": finalStatus})
			status, value = f.request("GET", "/api/v1/sessions/"+session, ownerToken, "", nil)
			expect(t, status, 200, value)
			if value["status"] != finalStatus {
				t.Fatal("explicit terminal status not applied", value)
			}
		})
	}
}

func TestLongNativeSessionFileSurvivesRestartAndResume(t *testing.T) {
	for _, osName := range []string{"windows", "linux"} {
		t.Run(osName, func(t *testing.T) {
			f := setup(t)
			machine, node, _ := f.machine(osName, 2)
			cwd := "/work"
			nativeID := "/home/user/.pi/sessions/" + strings.Repeat("nested/", 90) + "history.jsonl"
			if osName == "windows" {
				cwd = `C:\work`
				nativeID = `C:\Users\Owner\.pi\sessions\` + strings.Repeat(`nested\`, 90) + "history.jsonl"
			}
			if len(nativeID) <= 512 {
				t.Fatal("fixture must cover a long sessionFile path")
			}
			session, _ := f.open(machine, cwd)
			f.event(machine, node, session, "native-file", "native_session", map[string]any{"nativeSessionId": nativeID})
			f.restart()
			status, value := f.request("GET", "/api/v1/sessions/"+session, ownerToken, "", nil)
			expect(t, status, 200, value)
			if value["nativeSessionId"] != nativeID {
				t.Fatal("long native sessionFile changed after restart", value)
			}
			status, value = f.request("GET", "/api/v1/sessions/"+session+"/events", ownerToken, "", nil)
			expect(t, status, 200, value)
			stored := value["events"].([]any)[0].(map[string]any)["data"].(map[string]any)["nativeSessionId"]
			if stored != nativeID {
				t.Fatal("native sessionFile was truncated in event history")
			}
			status, resumed := f.request("POST", "/api/v1/sessions", ownerToken, f.key(), map[string]any{"machineId": machine, "harnessId": "codex", "cwd": cwd, "title": "Resume native file", "resumeSessionId": nativeID})
			expect(t, status, 201, resumed)
			status, value = f.request("GET", "/api/v1/machines/"+machine+"/commands", node, "", nil)
			expect(t, status, 200, value)
			found := false
			for _, entry := range value["commands"].([]any) {
				command := entry.(map[string]any)
				if command["sessionId"] == resumed["id"] {
					found = true
					if command["payload"].(map[string]any)["resumeSessionId"] != nativeID {
						t.Fatal("resume payload lost native sessionFile")
					}
				}
			}
			if !found {
				t.Fatal("resume command was not queued")
			}
			overlong := strings.Repeat("x", maxNativeSessionIDChars+1)
			status, value = f.request("POST", "/api/v1/machines/"+machine+"/sessions/"+session+"/events", node, "", map[string]any{"events": []IncomingEvent{{EventID: "native-over-limit", Type: "native_session", Data: map[string]any{"nativeSessionId": overlong}}}})
			expect(t, status, 400, value)
			status, value = f.request("POST", "/api/v1/sessions", ownerToken, f.key(), map[string]any{"machineId": machine, "harnessId": "codex", "cwd": cwd, "title": "Too long", "resumeSessionId": overlong})
			expect(t, status, 400, value)
		})
	}
}
