package agentplatform

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

type remoteFixture struct {
	f                                  *fixture
	owner, other                       *accountClient
	http                               *httptest.Server
	machine, token, device, credential string
	node                               *websocket.Conn
}

func newRemoteFixture(t *testing.T, kind string) *remoteFixture {
	t.Helper()
	f, owner, other := personalClients(t)
	machine, token, _ := f.machine("linux", 2)
	credentialType := "password"
	endpoint := "ssh://host.example.test:22"
	if kind == "kubernetes" {
		credentialType = "api_key"
		endpoint = "https://cluster.example.test:6443"
	}
	credential := createPrivateProfile(t, owner, "credentials", "credential", map[string]any{"name": "Remote credential", "type": credentialType, "secret": "synthetic-secret-never-in-receipts"})
	device := createPrivateProfile(t, owner, "device-resources", "device", map[string]any{"name": "Remote target", "type": kind, "endpoint": endpoint, "credentialId": credential, "username": "operator"})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { f.server.ServeHTTP(w, r) }))
	t.Cleanup(server.Close)
	value := &remoteFixture{f: f, owner: owner, other: other, http: server, machine: machine, token: token, device: device, credential: credential}
	value.node = value.connectNode(t)
	return value
}
func (fixture *remoteFixture) connectNode(t *testing.T) *websocket.Conn {
	t.Helper()
	headers := http.Header{"Authorization": []string{"Bearer " + fixture.token}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(fixture.http.URL, "http")+"/api/v1/machines/"+fixture.machine+"/remote-relay", &websocket.DialOptions{HTTPHeader: headers})
	if err != nil {
		t.Fatal("relay connection failed")
	}
	conn.SetReadLimit(remoteMessageLimit)
	t.Cleanup(func() { _ = conn.CloseNow() })
	remoteWrite(t, conn, map[string]any{"type": "hello", "protocolVersion": 1, "instanceId": "instance-1"})
	if remoteRead(t, conn)["type"] != "hello_ack" {
		t.Fatal("relay hello was not acknowledged")
	}
	return conn
}
func remoteWrite(t *testing.T, conn *websocket.Conn, value any) {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal("invalid test JSON")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if conn.Write(ctx, websocket.MessageText, raw) != nil {
		t.Fatal("websocket test write failed")
	}
}
func remoteRead(t *testing.T, conn *websocket.Conn) map[string]any {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, raw, err := conn.Read(ctx)
	if err != nil {
		t.Fatal("websocket test read failed")
	}
	var value map[string]any
	if json.Unmarshal(raw, &value) != nil {
		t.Fatal("websocket test JSON failed")
	}
	return value
}
func (fixture *remoteFixture) request(t *testing.T, client *accountClient, method, path string, body any, key string, csrf bool) (int, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal("test JSON failed")
	}
	request, err := http.NewRequest(method, fixture.http.URL+path, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if client != nil {
		request.AddCookie(client.cookie)
	}
	request.Header.Set("Origin", "http://localhost:5173")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-AIBuilder-Request", "1")
	if key == "" {
		key = fixture.f.key()
	}
	request.Header.Set("Idempotency-Key", key)
	if csrf && client != nil {
		request.Header.Set("X-CSRF-Token", client.csrf)
	}
	response, err := fixture.http.Client().Do(request)
	if err != nil {
		t.Fatal("remote HTTP request failed")
	}
	defer response.Body.Close()
	var value map[string]any
	if json.NewDecoder(response.Body).Decode(&value) != nil {
		t.Fatal("remote HTTP JSON response failed")
	}
	return response.StatusCode, value
}
func (fixture *remoteFixture) execution() map[string]any {
	return map[string]any{"expectedDeviceVersion": 1, "expectedSettingsVersion": 0, "executorMachineId": fixture.machine, "expectedInstanceId": "instance-1"}
}
func (fixture *remoteFixture) open(t *testing.T, kind string) (string, map[string]any) {
	t.Helper()
	body := fixture.execution()
	body["kind"] = kind
	if kind != "ssh" {
		body["target"] = map[string]any{"namespace": "app", "podName": "pod", "podUid": "uid-pod", "container": "main"}
		if kind == "kubernetes_exec" {
			body["command"] = []string{"/bin/sh"}
		}
	}
	status, value := fixture.request(t, fixture.owner, "POST", "/api/v1/device-resources/"+fixture.device+"/remote-sessions", body, "", true)
	expect(t, status, 202, "remote open")
	return value["session"].(map[string]any)["id"].(string), body
}
func (fixture *remoteFixture) waitSession(t *testing.T, id, status string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		code, value := fixture.request(t, fixture.owner, "GET", "/api/v1/remote-sessions/"+id, nil, "", false)
		if code == 200 && value["session"].(map[string]any)["status"] == status {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("remote session did not reach expected state")
}
func (fixture *remoteFixture) browser(t *testing.T, id, ticket string) *websocket.Conn {
	t.Helper()
	headers := http.Header{"Origin": []string{"http://localhost:5173"}, "Cookie": []string{fixture.owner.cookie.String()}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(fixture.http.URL, "http")+"/api/v1/remote-sessions/"+id+"/stream", &websocket.DialOptions{HTTPHeader: headers})
	if err != nil {
		t.Fatal("browser websocket failed")
	}
	conn.SetReadLimit(remoteMessageLimit)
	t.Cleanup(func() { _ = conn.CloseNow() })
	remoteWrite(t, conn, map[string]any{"type": "attach", "ticket": ticket})
	return conn
}
func TestRemoteOwnerCSRFSettingsAndEphemeralTicket(t *testing.T) {
	fixture := newRemoteFixture(t, "ssh")
	path := "/api/v1/device-resources/" + fixture.device + "/remote-settings"
	body := map[string]any{"executorMachineId": fixture.machine, "expectedVersion": 0, "expectedDeviceVersion": 1}
	status, _ := fixture.request(t, fixture.other, "GET", path, nil, "", false)
	expect(t, status, 404, "foreign private settings")
	status, _ = fixture.request(t, fixture.owner, "POST", path, body, "", false)
	expect(t, status, 403, "CSRF required")
	key := fixture.f.key()
	status, value := fixture.request(t, fixture.owner, "POST", path, body, key, true)
	expect(t, status, 200, "settings write")
	if value["settings"].(map[string]any)["version"] != float64(1) {
		t.Fatal("settings version mismatch")
	}
	status, value = fixture.request(t, fixture.owner, "POST", path, body, key, true)
	expect(t, status, 200, "settings replay")
	if value["settings"].(map[string]any)["version"] != float64(1) {
		t.Fatal("replay incremented settings")
	}
	status, _ = fixture.request(t, fixture.other, "POST", path, body, key, true)
	expect(t, status, 404, "foreign replay")
	status, _ = fixture.request(t, fixture.owner, "POST", path, body, "", true)
	expect(t, status, 409, "stale settings CAS")
	body = fixture.execution()
	body["expectedSettingsVersion"] = 1
	body["kind"] = "ssh"
	status, value = fixture.request(t, fixture.owner, "POST", "/api/v1/device-resources/"+fixture.device+"/remote-sessions", body, "", true)
	expect(t, status, 202, "session open")
	id := value["session"].(map[string]any)["id"].(string)
	frame := remoteRead(t, fixture.node)
	if frame["type"] != "start_session" || frame["open"].(map[string]any)["credential"].(map[string]any)["secret"] != "synthetic-secret-never-in-receipts" {
		t.Fatal("ephemeral grant was not delivered")
	}
	remoteWrite(t, fixture.node, RemoteEnvelope{Type: "session_state", SessionID: id, Epoch: 1, Session: &RemoteSessionState{Status: "active"}})
	fixture.waitSession(t, id, "active")
	attachKey := fixture.f.key()
	status, first := fixture.request(t, fixture.owner, "POST", "/api/v1/remote-sessions/"+id+"/attach", map[string]any{"expectedEpoch": 1}, attachKey, true)
	expect(t, status, 200, "attach")
	status, second := fixture.request(t, fixture.owner, "POST", "/api/v1/remote-sessions/"+id+"/attach", map[string]any{"expectedEpoch": 1}, attachKey, true)
	expect(t, status, 200, "fresh ephemeral attach")
	if first["ticket"] == second["ticket"] {
		t.Fatal("attach ticket was replayed")
	}
	if _, ok := fixture.f.server.store.state.Replays[fixture.owner.userID+":"+attachKey]; ok {
		t.Fatal("attach entered persistent replay ledger")
	}
	conn := fixture.browser(t, id, first["ticket"].(string))
	state := remoteRead(t, conn)
	if state["type"] != "state" || state["session"].(map[string]any)["status"] != "active" {
		t.Fatal("attach did not supply public state")
	}
	raw, _ := os.ReadFile(fixture.f.path)
	for _, forbidden := range []string{"synthetic-secret-never-in-receipts", first["ticket"].(string), second["ticket"].(string)} {
		if bytes.Contains(raw, []byte(forbidden)) {
			t.Fatal("ephemeral private data persisted")
		}
	}
}
func TestRemoteTerminalBytesResizeAndProfileFence(t *testing.T) {
	fixture := newRemoteFixture(t, "ssh")
	id, _ := fixture.open(t, "ssh")
	_ = remoteRead(t, fixture.node)
	remoteWrite(t, fixture.node, RemoteEnvelope{Type: "session_state", SessionID: id, Epoch: 1, Session: &RemoteSessionState{Status: "active"}})
	fixture.waitSession(t, id, "active")
	status, value := fixture.request(t, fixture.owner, "POST", "/api/v1/remote-sessions/"+id+"/attach", map[string]any{"expectedEpoch": 1}, "", true)
	expect(t, status, 200, "attach")
	conn := fixture.browser(t, id, value["ticket"].(string))
	_ = remoteRead(t, conn)
	output := base64.StdEncoding.EncodeToString([]byte("synthetic-PTY-content-must-not-persist"))
	remoteWrite(t, fixture.node, RemoteEnvelope{Type: "output", SessionID: id, Epoch: 1, Data: output})
	frame := remoteRead(t, conn)
	if frame["type"] != "output" || frame["sequence"] != float64(1) {
		t.Fatal("output did not stream with a safe sequence")
	}
	input := base64.StdEncoding.EncodeToString([]byte("test-input\r"))
	remoteWrite(t, conn, map[string]any{"type": "input", "data": input})
	frame = remoteRead(t, fixture.node)
	if frame["type"] != "input" || frame["data"] != input || frame["sessionId"] != id {
		t.Fatal("input was not relayed")
	}
	remoteWrite(t, conn, map[string]any{"type": "resize", "cols": 120, "rows": 40})
	frame = remoteRead(t, fixture.node)
	if frame["type"] != "resize" || frame["cols"] != float64(120) {
		t.Fatal("resize was not relayed")
	}
	raw, _ := os.ReadFile(fixture.f.path)
	if bytes.Contains(raw, []byte("synthetic-PTY-content-must-not-persist")) || bytes.Contains(raw, []byte(output)) || bytes.Contains(raw, []byte(input)) {
		t.Fatal("terminal data persisted")
	}
	status, _ = fixture.owner.request("POST", "/api/v1/credentials/"+fixture.credential, map[string]any{"name": "Rotated", "type": "password", "secret": "rotated-private-material", "expectedVersion": 1})
	expect(t, status, 200, "credential rotation")
	fixture.waitSession(t, id, "lost")
	status, _ = fixture.request(t, fixture.owner, "POST", "/api/v1/remote-sessions/"+id+"/attach", map[string]any{"expectedEpoch": 1}, "", true)
	expect(t, status, 409, "stale profile cannot attach")
	status, _ = fixture.owner.request("POST", "/api/v1/device-resources/"+fixture.device+"/delete", map[string]any{"expectedVersion": 1})
	expect(t, status, 200, "device removal")
	status, _ = fixture.request(t, fixture.owner, "POST", "/api/v1/remote-sessions/"+id+"/close", map[string]any{"expectedEpoch": 1}, "", true)
	expect(t, status, 200, "close after profile deletion")
}
func TestRemoteKubernetesTypedResultsAndUnknownOnRestart(t *testing.T) {
	fixture := newRemoteFixture(t, "kubernetes")
	body := fixture.execution()
	body["kind"] = "pods"
	body["namespace"] = "app"
	status, value := fixture.request(t, fixture.owner, "POST", "/api/v1/device-resources/"+fixture.device+"/kubernetes/query", body, "", true)
	expect(t, status, 202, "query")
	id := value["operation"].(map[string]any)["id"].(string)
	frame := remoteRead(t, fixture.node)
	if frame["request"].(map[string]any)["namespace"] != "app" {
		t.Fatal("explicit query namespace was overwritten")
	}
	result, _ := json.Marshal(RemoteQueryResult{SampledAt: fixture.f.clock, Partial: false, Pods: []RemotePod{{RemoteObject: RemoteObject{Name: "memory-only-pod", Namespace: "app", UID: "memory-only-uid", ResourceVersion: "10"}, Phase: "Pending", TotalContainers: 1, Containers: []RemoteContainer{{Name: "main", State: "waiting"}}}}})
	remoteWrite(t, fixture.node, RemoteEnvelope{Type: "operation_result", OperationID: id, Result: result})
	deadline := time.Now().Add(5 * time.Second)
	for {
		status, value = fixture.request(t, fixture.owner, "GET", "/api/v1/remote-operations/"+id, nil, "", false)
		expect(t, status, 200, "query receipt")
		if value["operation"].(map[string]any)["status"] == "succeeded" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("typed query result not accepted")
		}
		time.Sleep(10 * time.Millisecond)
	}
	rawState, _ := os.ReadFile(fixture.f.path)
	if bytes.Contains(rawState, []byte("memory-only-pod")) {
		t.Fatal("query contents entered durable state")
	}
	body = fixture.execution()
	body["action"] = "scale"
	body["target"] = RemoteWorkloadTarget{Kind: "Deployment", Namespace: "app", Name: "demo", UID: "uid-demo", ResourceVersion: "7"}
	body["replicas"] = 0
	status, _ = fixture.request(t, fixture.owner, "POST", "/api/v1/device-resources/"+fixture.device+"/kubernetes/actions", body, "", true)
	expect(t, status, 400, "explicit zero confirmation")
	body["confirmScaleToZero"] = true
	status, value = fixture.request(t, fixture.owner, "POST", "/api/v1/device-resources/"+fixture.device+"/kubernetes/actions", body, "", true)
	expect(t, status, 202, "scale request")
	actionID := value["operation"].(map[string]any)["id"].(string)
	frame = remoteRead(t, fixture.node)
	if frame["request"].(map[string]any)["kind"] != "action" {
		t.Fatal("action wire kind mismatch")
	}
	fixture.f.server.remote.close()
	fixture.f.restart()
	status, oldQuery := fixture.request(t, fixture.owner, "GET", "/api/v1/remote-operations/"+id, nil, "", false)
	expect(t, status, 200, "query metadata survived restart")
	if oldQuery["operation"].(map[string]any)["status"] != "expired" {
		t.Fatal("Controller restart pretended to retain in-memory query contents")
	}
	status, value = fixture.request(t, fixture.owner, "GET", "/api/v1/remote-operations/"+actionID, nil, "", false)
	expect(t, status, 200, "restart preserves mutation record")
	if value["operation"].(map[string]any)["status"] != "unknown" {
		t.Fatal("lost mutation was incorrectly replayed or reported successful")
	}
}
func TestRemoteTypedResultAndBoundaryValidation(t *testing.T) {
	for _, raw := range []string{`{"sampledAt":"2026-11-29T00:00:00Z","partial":false,"credential":{"secret":"do-not-accept"}}`, `{"sampledAt":"2026-11-29T00:00:00Z","partial":true,"counts":{"pods":0,"workloads":0,"totalContainers":0,"runningContainers":0,"readyContainers":0}}`, `{"sampledAt":"2026-11-29T00:00:00Z","partial":false,"nextContinue":"next","counts":{"pods":0,"workloads":0,"totalContainers":0,"runningContainers":0,"readyContainers":0}}`} {
		if validateRemoteQueryResult(json.RawMessage(raw)) == nil {
			t.Fatal("invalid or unsanitized query result accepted")
		}
	}
	for _, target := range []*RemotePodTarget{nil, {Namespace: "../../outside", PodName: "pod", PodUID: "uid", Container: "main"}, {Namespace: "app", PodName: "pod", PodUID: "", Container: "main"}} {
		if validateRemoteOpen(&RemoteOpen{Kind: "kubernetes_exec", Target: target, Command: []string{"/bin/sh"}}) == nil {
			t.Fatal("invalid container target accepted")
		}
	}
	request := httptest.NewRequest("GET", "http://private.example.test/api/v1/remote-sessions", nil)
	if (&Server{}).remoteTransport(request) == nil {
		t.Fatal("insecure non-loopback remote transport accepted")
	}
}
