package agentplatform

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func m4Runtime(t *testing.T, f *remoteFixture, mode string) (project, session, token string) {
	t.Helper()
	enableM1(f.f, f.machine, f.token, f.f.report("linux", "instance-1", 8))
	project = f.owner.project("Mounted devices")
	status, value := f.owner.withKey("PATCH", "/api/v1/projects/"+project, map[string]any{"boundDevices": []ProjectDeviceBinding{{DeviceID: f.device, Mode: mode}}}, f.f.key())
	expect(t, status, 200, value)
	status, value = f.owner.request("POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": f.machine, "cwd": "/work/project"})
	expect(t, status, 201, value)
	status, value = f.owner.request("POST", "/api/v1/sessions", map[string]any{"machineId": f.machine, "harnessId": "codex", "cwd": "/work/project", "projectId": project, "title": "device caller"})
	expect(t, status, 201, value)
	session = value["id"].(string)
	token = runtimeTokenFor(t, f.f, f.machine, f.token, session)
	f.f.event(f.machine, f.token, session, "m4-running", "status", map[string]any{"status": "running"})
	return
}

func m4Request(s *Server, ctx context.Context, token, method, endpoint string, body any) <-chan *httptest.ResponseRecorder {
	raw, _ := json.Marshal(body)
	r := httptest.NewRequest(method, "http://controller"+endpoint, bytes.NewReader(raw)).WithContext(ctx)
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "application/json")
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { w := httptest.NewRecorder(); s.ServeHTTP(w, r); done <- w }()
	return done
}

func m4Response(t *testing.T, done <-chan *httptest.ResponseRecorder, want int) map[string]any {
	t.Helper()
	select {
	case w := <-done:
		var result map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		expect(t, w.Code, want, result)
		return result
	case <-time.After(4 * time.Second):
		t.Fatal("device HTTP request did not finish")
	}
	return nil
}

func m4Permission(t *testing.T, f *remoteFixture, session string) string {
	t.Helper()
	deadline := time.After(4 * time.Second)
	for {
		f.f.server.store.mu.Lock()
		id := ""
		for key := range f.f.server.store.state.Sessions[session].PendingPermissions {
			if strings.HasPrefix(key, "devperm_") {
				id = key
			}
		}
		f.f.server.store.mu.Unlock()
		if id != "" {
			return id
		}
		select {
		case <-deadline:
			t.Fatal("device approval was not emitted")
		case <-time.After(time.Millisecond):
		}
	}
}

func m4RelayResult(t *testing.T, f *remoteFixture, kind string) map[string]any {
	t.Helper()
	frame := remoteRead(t, f.node)
	if frame["type"] != "run_operation" {
		t.Fatal("expected relay operation")
	}
	request := frame["request"].(map[string]any)
	if request["kind"] != kind || request["credential"].(map[string]any)["secret"] != "synthetic-secret-never-in-receipts" {
		t.Fatal("wrong relay request or missing transient credential")
	}
	remoteWrite(t, f.node, RemoteEnvelope{Type: "operation_result", OperationID: frame["operationId"].(string), Result: json.RawMessage(`{"output":"fixture result","exitCode":0,"truncated":false}`)})
	return request
}

// A completed runtime waiter sends a best-effort cancel to release Node work.
func m4DrainCancel(t *testing.T, f *remoteFixture) {
	t.Helper()
	if remoteRead(t, f.node)["type"] != "cancel_operation" {
		t.Fatal("missing operation cleanup")
	}
}

func TestM4ReadOnlyListQueriesLogsAndRelayOffline(t *testing.T) {
	m3Isolate(t)
	f := newRemoteFixture(t, "kubernetes")
	project, session, token := m4Runtime(t, f, "read_only")
	endpoint := "/api/v1/runtime/devices/" + f.device
	list := m4Response(t, m4Request(f.f.server, context.Background(), token, "GET", "/api/v1/runtime/devices", nil), 200)
	devices := list["devices"].([]any)
	if len(devices) != 1 || devices[0].(map[string]any)["mode"] != "read_only" || devices[0].(map[string]any)["source"] != "project" {
		t.Fatal(list)
	}
	for _, operation := range []struct {
		action, kind string
		body         map[string]any
	}{{"query", "pods", map[string]any{"kind": "pods", "namespace": "app", "limit": 10}}, {"logs", "kubernetes_logs", map[string]any{"namespace": "app", "podName": "pod", "tailLines": 200}}} {
		done := m4Request(f.f.server, context.Background(), token, "POST", endpoint+"/"+operation.action, operation.body)
		request := m4RelayResult(t, f, operation.kind)
		if operation.action == "logs" && request["logs"].(map[string]any)["follow"] == true {
			t.Fatal("logs followed")
		}
		m4Response(t, done, 200)
		m4DrainCancel(t, f)
	}
	result := m4Response(t, m4Request(f.f.server, context.Background(), token, "POST", endpoint+"/exec", map[string]any{"namespace": "app", "podName": "pod", "argv": []string{"id"}}), 403)
	if result["error"].(map[string]any)["code"] != "DEVICE_READ_ONLY" {
		t.Fatal(result)
	}
	viewer := newAccount(f.f, "m4-viewer@example.test", "register", f.owner.invite(project, "viewer", ""))
	// A live role downgrade still permits reads and never permits execution.
	f.f.server.store.mu.Lock()
	f.f.server.store.state.Sessions[session].Session.OwnerID = viewer.userID
	f.f.server.store.mu.Unlock()
	result = m4Response(t, m4Request(f.f.server, context.Background(), token, "GET", "/api/v1/runtime/devices", nil), 200)
	if len(result["devices"].([]any)) != 1 {
		t.Fatal(result)
	}
	f.f.server.store.mu.Lock()
	f.f.server.store.state.Sessions[session].Session.OwnerID = f.owner.userID
	settings := RemoteSettings{DeviceID: f.device, ExecutorMachineID: "machine_offline"}
	f.f.server.store.state.Remote = &remoteState{Settings: map[string]RemoteSettings{f.device: settings}, Sessions: map[string]*remoteSessionRecord{}, Operations: map[string]*remoteOperationRecord{}}
	f.f.server.store.mu.Unlock()
	result = m4Response(t, m4Request(f.f.server, context.Background(), token, "POST", endpoint+"/query", map[string]any{"kind": "pods"}), 409)
	if result["error"].(map[string]any)["code"] != "RELAY_OFFLINE" {
		t.Fatal(result)
	}
}

func TestM4AskAllowDenyWatchAndNoNativePermissionCommand(t *testing.T) {
	m3Isolate(t)
	f := newRemoteFixture(t, "kubernetes")
	_, session, token := m4Runtime(t, f, "ask")
	f.f.server.store.mu.Lock()
	f.f.server.store.state.Sessions[session].Session.Capabilities.Permissions = false
	f.f.server.store.mu.Unlock()
	// Register an actual parent watcher before the request blocks.
	status, value := f.owner.request("POST", "/api/v1/sessions", map[string]any{"machineId": f.machine, "harnessId": "codex", "cwd": "/work/project", "projectId": f.f.server.store.state.Sessions[session].Session.ProjectID, "title": "parent"})
	expect(t, status, 201, value)
	parent := value["id"].(string)
	parentToken := runtimeTokenFor(t, f.f, f.machine, f.token, parent)
	// A watcher with queued device references must wake without re-entering the
	// resource mutex held by the device request's initial snapshot read.
	f.f.server.store.mu.Lock()
	f.f.server.store.state.Sessions[parent].Inbox = []InboxEnvelope{{ID: "env_pending_device", Kind: "user", Source: "fixture", Text: "queued device context", References: []ResourceReference{{Kind: "device", ID: f.device}}}}
	f.f.server.store.mu.Unlock()
	status, value = f.f.request("POST", "/api/v1/runtime/sessions/"+session+"/watch", parentToken, f.f.key(), map[string]any{})
	expect(t, status, 200, value)
	f.f.server.store.mu.Lock()
	f.f.server.store.state.Sessions[parent].Session.Status = "idle"
	f.f.server.store.mu.Unlock()
	endpoint := "/api/v1/runtime/devices/" + f.device + "/exec"
	for _, option := range []string{"deny", "allow"} {
		done := m4Request(f.f.server, context.Background(), token, "POST", endpoint, map[string]any{"namespace": "app", "podName": "pod", "argv": []string{"echo", strings.Repeat("safe ", 150) + "end-of-command"}})
		id := m4Permission(t, f, session)
		f.f.server.store.mu.Lock()
		record := f.f.server.store.state.Sessions[session]
		if record.Session.Status != "waiting_permission" {
			t.Fatal("not waiting")
		}
		last := record.Events[len(record.Events)-1]
		if last.Type != "permission_request" || !strings.Contains(last.Data["details"].(map[string]any)["commandSummary"].(string), "end-of-command") {
			t.Fatal("approval hid the end of the command")
		}
		if option == "deny" && (len(f.f.server.store.state.Sessions[parent].Inbox) != 0 || f.f.server.store.state.Sessions[parent].Session.Status != "running") {
			t.Fatal("parent watch did not wake the idle parent")
		}
		f.f.server.store.mu.Unlock()
		status, value = f.owner.request("POST", "/api/v1/runtime/sessions/"+session+"/answer", map[string]any{"requestId": id, "optionId": option})
		expect(t, status, 200, value)
		if option == "allow" {
			m4RelayResult(t, f, "kubernetes_exec")
			m4Response(t, done, 200)
			m4DrainCancel(t, f)
		} else {
			m4Response(t, done, 403)
		}
		status, value = f.owner.request("POST", "/api/v1/sessions/"+session+"/permissions", map[string]any{"requestId": id, "optionId": "allow"})
		expect(t, status, 409, value)
		for _, c := range f.f.server.store.state.Commands {
			if c.Command.Type == "permission" {
				t.Fatal("device approval reached Harness")
			}
		}
		if f.f.server.store.state.Sessions[session].Session.Status != "running" {
			t.Fatal("status not restored")
		}
	}
	raw, err := os.ReadFile(f.f.path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("synthetic-secret-never-in-receipts")) || bytes.Contains(raw, []byte("fixture result")) {
		t.Fatal("runtime credential or output persisted")
	}
	events, _ := json.Marshal(f.f.server.store.state.Sessions[session].Events)
	if bytes.Contains(events, []byte("synthetic-secret-never-in-receipts")) {
		t.Fatal("credential in events")
	}
}

func TestM4TemporaryGrantAndPermissionCancellation(t *testing.T) {
	for _, cancelKind := range []string{"context", "interrupt", "close", "revoke"} {
		t.Run(cancelKind, func(t *testing.T) {
			m3Isolate(t)
			f := newRemoteFixture(t, "ssh")
			project, session, token := m4Runtime(t, f, "ask")
			status, value := f.owner.withKey("PATCH", "/api/v1/projects/"+project, map[string]any{"boundDevices": []any{}}, f.f.key())
			expect(t, status, 200, value)
			m4Response(t, m4Request(f.f.server, context.Background(), token, "POST", "/api/v1/runtime/devices/"+f.device+"/query", map[string]any{}), 404)
			f.f.event(f.machine, f.token, session, "temporary-idle", "status", map[string]any{"status": "idle"})
			status, value = f.owner.request("POST", "/api/v1/sessions/"+session+"/messages", map[string]any{"text": "inspect @device", "references": []any{map[string]any{"kind": "device", "id": f.device}}})
			expect(t, status, 202, value)
			f.f.server.store.mu.Lock()
			f.f.server.store.state.Remote = &remoteState{Settings: map[string]RemoteSettings{f.device: {DeviceID: f.device, SSHHostKeyFingerprint: "SHA256:fixture"}}, Sessions: map[string]*remoteSessionRecord{}, Operations: map[string]*remoteOperationRecord{}}
			f.f.server.store.mu.Unlock()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := m4Request(f.f.server, ctx, token, "POST", "/api/v1/runtime/devices/"+f.device+"/logs", map[string]any{"path": "/var/log/app.log"})
			m4Permission(t, f, session)
			if cancelKind == "context" {
				cancel()
			} else {
				endpoint := "/api/v1/sessions/" + session + "/" + cancelKind
				if cancelKind == "revoke" {
					endpoint = "/api/v1/machines/" + f.machine + "/revoke"
				}
				status, value = f.owner.request("POST", endpoint, map[string]any{})
				if status != 200 && status != 202 {
					t.Fatal(status, value)
				}
			}
			m4Response(t, done, 403)
			f.f.server.store.mu.Lock()
			defer f.f.server.store.mu.Unlock()
			if len(f.f.server.devicePermissions) != 0 || len(f.f.server.store.state.Sessions[session].PendingPermissions) != 0 {
				t.Fatal("permission waiter retained")
			}
		})
	}
}

func TestM4AllowSSHHTTPAndOwnerDirectAccess(t *testing.T) {
	for _, kind := range []string{"ssh", "http", "kubernetes"} {
		t.Run(kind, func(t *testing.T) {
			m3Isolate(t)
			f := newRemoteFixture(t, "ssh")
			if kind != "ssh" {
				endpoint := "https://device.example.test"
				f.device = createPrivateProfile(t, f.owner, "device-resources", "device", map[string]any{"name": "Mounted", "type": kind, "endpoint": endpoint, "credentialId": f.credential})
				if kind == "kubernetes" { // Kubernetes API key credentials are type checked at the grant boundary.
					f.f.server.resources.mu.Lock()
					c := f.f.server.resources.state.Records[f.credential]
					c.CredentialType = "api_key"
					f.f.server.resources.state.Records[f.credential] = c
					f.f.server.resources.mu.Unlock()
				}
			}
			_, _, token := m4Runtime(t, f, "allow")
			f.f.server.store.mu.Lock()
			f.f.server.store.state.Remote = &remoteState{Settings: map[string]RemoteSettings{f.device: {DeviceID: f.device, SSHHostKeyFingerprint: "SHA256:fixture"}}, Sessions: map[string]*remoteSessionRecord{}, Operations: map[string]*remoteOperationRecord{}}
			f.f.server.store.mu.Unlock()
			body := map[string]any{"command": "id"}
			relayKind := "ssh_exec"
			if kind == "http" {
				body = map[string]any{"method": "POST", "path": "/api/jobs", "body": "{}"}
				relayKind = "http_request"
			}
			if kind == "kubernetes" {
				body = map[string]any{"action": "scale", "target": map[string]any{"kind": "Deployment", "namespace": "app", "name": "web"}, "replicas": 2}
				relayKind = "kubernetes_action"
			}
			done := m4Request(f.f.server, context.Background(), token, "POST", "/api/v1/runtime/devices/"+f.device+"/exec", body)
			m4RelayResult(t, f, relayKind)
			m4Response(t, done, 200)
			m4DrainCancel(t, f)
			status, value := f.owner.request("GET", "/api/v1/runtime/devices", nil)
			expect(t, status, 200, value)
			status, value = f.other.request("POST", "/api/v1/runtime/devices/"+f.device+"/query", map[string]any{})
			expect(t, status, 404, value)
		})
	}
}

func TestM4ReadOnlyDeviceRequestBoundaries(t *testing.T) {
	for _, tc := range []struct {
		kind, action string
		input        runtimeDeviceInput
		denied       bool
	}{
		{"ssh", "logs", runtimeDeviceInput{Path: "/var/log/app"}, true},
		{"ssh", "exec", runtimeDeviceInput{Command: "id"}, true},
		{"http", "query", runtimeDeviceInput{Method: "GET", Path: "/health"}, false},
		{"http", "query", runtimeDeviceInput{Method: "HEAD", Path: "/health"}, false},
		{"http", "exec", runtimeDeviceInput{Method: "POST", Path: "/jobs"}, true},
		{"kubernetes", "logs", runtimeDeviceInput{Namespace: "app", PodName: "pod"}, false},
	} {
		_, _, _, err := deviceRequest(runtimeDevice{Type: tc.kind, Mode: "read_only"}, tc.action, tc.input)
		if (err != nil) != tc.denied {
			t.Fatal(tc.kind, tc.action, err)
		}
	}
}

func TestM4PersonalSessionGrantAndBindingChangeAfterApproval(t *testing.T) {
	m3Isolate(t)
	f := newRemoteFixture(t, "kubernetes")
	project, session, token := m4Runtime(t, f, "ask")
	done := m4Request(f.f.server, context.Background(), token, "POST", "/api/v1/runtime/devices/"+f.device+"/exec", map[string]any{"namespace": "app", "podName": "pod", "argv": []string{"id"}})
	id := m4Permission(t, f, session)
	status, value := f.owner.withKey("PATCH", "/api/v1/projects/"+project, map[string]any{"boundDevices": []ProjectDeviceBinding{{DeviceID: f.device, Mode: "read_only"}}}, f.f.key())
	expect(t, status, 200, value)
	status, value = f.owner.request("POST", "/api/v1/sessions/"+session+"/permissions", map[string]any{"requestId": id, "optionId": "allow"})
	expect(t, status, 200, value)
	m4Response(t, done, 409)
	status, value = f.owner.request("POST", "/api/v1/sessions", map[string]any{"machineId": f.machine, "harnessId": "codex", "cwd": "/work", "title": "personal"})
	expect(t, status, 201, value)
	personal := value["id"].(string)
	personalToken := runtimeTokenFor(t, f.f, f.machine, f.token, personal)
	m4Response(t, m4Request(f.f.server, context.Background(), personalToken, "POST", "/api/v1/runtime/devices/"+f.device+"/query", map[string]any{"kind": "pods"}), 404)
	f.f.event(f.machine, f.token, personal, "personal-idle", "status", map[string]any{"status": "idle"})
	status, value = f.owner.request("POST", "/api/v1/sessions/"+personal+"/messages", map[string]any{"text": "inspect device", "references": []ResourceReference{{Kind: "device", ID: f.device}}})
	expect(t, status, 202, value)
	list := m4Response(t, m4Request(f.f.server, context.Background(), personalToken, "GET", "/api/v1/runtime/devices", nil), 200)
	view := list["devices"].([]any)[0].(map[string]any)
	if view["source"] != "session_grant" || view["mode"] != "ask" {
		t.Fatal(list)
	}
	done = m4Request(f.f.server, context.Background(), personalToken, "POST", "/api/v1/runtime/devices/"+f.device+"/exec", map[string]any{"namespace": "app", "podName": "pod", "argv": []string{"id"}})
	id = m4Permission(t, f, personal)
	status, value = f.owner.request("POST", "/api/v1/sessions/"+personal+"/permissions", map[string]any{"requestId": id, "optionId": "deny"})
	expect(t, status, 200, value)
	m4Response(t, done, 403)
}

func TestM4RelayExecutorSelectionPrefersSessionThenOwnerFallback(t *testing.T) {
	m3Isolate(t)
	f := newRemoteFixture(t, "kubernetes")
	other, _, _ := f.f.machine("linux", 4) // Online, but it has no Relay connection.
	s := f.f.server
	s.store.mu.Lock()
	s.resources.mu.Lock()
	defer s.store.mu.Unlock()
	defer s.resources.mu.Unlock()
	d := s.resources.state.Records[f.device]
	source := &sessionRecord{Session: Session{MachineID: other}}
	snapshot, _, err := s.runtimeDeviceSnapshotLocked(d, source)
	if err != nil || snapshot.MachineID != f.machine {
		t.Fatal("did not fall back to connected device-owner Relay", err)
	}
	source.Session.MachineID = f.machine
	snapshot, _, err = s.runtimeDeviceSnapshotLocked(d, source)
	if err != nil || snapshot.MachineID != f.machine {
		t.Fatal("did not prefer caller Relay", err)
	}
	s.store.state.Remote = &remoteState{Settings: map[string]RemoteSettings{f.device: {DeviceID: f.device, ExecutorMachineID: other}}, Sessions: map[string]*remoteSessionRecord{}, Operations: map[string]*remoteOperationRecord{}}
	if _, _, err = s.runtimeDeviceSnapshotLocked(d, source); err == nil {
		t.Fatal("fell back despite fixed offline Relay")
	}
}

func TestM4ControllerRestartExpiresOrphanDeviceApproval(t *testing.T) {
	m3Isolate(t)
	f := setup(t)
	machine, node, report := f.machine("linux", 4)
	enableM1(f, machine, node, report)
	id, _ := f.open(machine, "/work")
	f.server.store.mu.Lock()
	next, err := cloneState(f.server.store.state)
	if err != nil {
		t.Fatal(err)
	}
	record := next.Sessions[id]
	record.PendingPermissions["devperm_orphan"] = []string{"allow", "deny"}
	record.Session.Status = "waiting_permission"
	err = f.server.saveRuntimeState(next)
	f.server.store.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	f.restart()
	record = f.server.store.state.Sessions[id]
	if len(record.PendingPermissions) != 0 || record.Session.Status != "running" {
		t.Fatal("orphan device approval survived restart")
	}
}

func TestM4ExecutorRevocationDeniesApprovalFromAnotherMachine(t *testing.T) {
	m3Isolate(t)
	f := newRemoteFixture(t, "kubernetes")
	project, _, _ := m4Runtime(t, f, "ask")
	machine, node, report := f.f.machine("linux", 4)
	enableM1(f.f, machine, node, report)
	status, value := f.owner.request("POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": machine, "cwd": "/work/project"})
	expect(t, status, 201, value)
	status, value = f.owner.request("POST", "/api/v1/sessions", map[string]any{"machineId": machine, "harnessId": "codex", "cwd": "/work/project", "projectId": project, "title": "remote caller"})
	expect(t, status, 201, value)
	session := value["id"].(string)
	token := runtimeTokenFor(t, f.f, machine, node, session)
	f.f.event(machine, node, session, "remote-caller-running", "status", map[string]any{"status": "running"})
	done := m4Request(f.f.server, context.Background(), token, "POST", "/api/v1/runtime/devices/"+f.device+"/exec", map[string]any{"namespace": "app", "podName": "pod", "argv": []string{"id"}})
	m4Permission(t, f, session)
	status, value = f.owner.request("POST", "/api/v1/machines/"+f.machine+"/revoke", map[string]any{})
	expect(t, status, 200, value)
	m4Response(t, done, 403)
}

func TestM4HumanApprovalGuardAndStatusPreservation(t *testing.T) {
	m3Isolate(t)
	f := newRemoteFixture(t, "kubernetes")
	project, session, token := m4Runtime(t, f, "ask")
	status, value := f.owner.request("POST", "/api/v1/sessions", map[string]any{"machineId": f.machine, "harnessId": "codex", "cwd": "/work/project", "projectId": project, "title": "peer"})
	expect(t, status, 201, value)
	peerToken := runtimeTokenFor(t, f.f, f.machine, f.token, value["id"].(string))

	done := m4Request(f.f.server, context.Background(), token, "POST", "/api/v1/runtime/devices/"+f.device+"/exec", map[string]any{"namespace": "app", "podName": "pod", "argv": []string{"id"}})
	id := m4Permission(t, f, session)

	for _, agentToken := range []string{token, peerToken} {
		code, resp := f.f.request("POST", "/api/v1/runtime/sessions/"+session+"/answer", agentToken, f.f.key(), map[string]any{"requestId": id, "optionId": "allow"})
		expect(t, code, 403, resp)
		if resp["error"].(map[string]any)["code"] != "HUMAN_APPROVAL_REQUIRED" {
			t.Fatal("expected HUMAN_APPROVAL_REQUIRED, got", resp)
		}
	}

	status, value = f.owner.request("POST", "/api/v1/sessions/"+session+"/messages", map[string]any{"text": "follow up after approval", "queueIfBusy": true})
	expect(t, status, 202, value)

	f.f.event(f.machine, f.token, session, "mid-approval-running", "status", map[string]any{"status": "running"})
	f.f.event(f.machine, f.token, session, "mid-approval-idle", "status", map[string]any{"status": "idle"})
	f.f.server.store.mu.Lock()
	record := f.f.server.store.state.Sessions[session]
	if record.Session.Status != "waiting_permission" || len(record.Inbox) != 1 {
		f.f.server.store.mu.Unlock()
		t.Fatalf("status=%s inbox=%d while device approval still pending", record.Session.Status, len(record.Inbox))
	}
	f.f.server.store.mu.Unlock()

	status, value = f.owner.request("POST", "/api/v1/sessions/"+session+"/permissions", map[string]any{"requestId": id, "optionId": "deny"})
	expect(t, status, 200, value)
	m4Response(t, done, 403)

	f.f.server.store.mu.Lock()
	defer f.f.server.store.mu.Unlock()
	record = f.f.server.store.state.Sessions[session]
	if len(record.Inbox) != 0 || record.Session.Status != "running" {
		t.Fatalf("expected queued inbox to dispatch after underlying idle restored, got status=%s inbox=%d", record.Session.Status, len(record.Inbox))
	}
}
