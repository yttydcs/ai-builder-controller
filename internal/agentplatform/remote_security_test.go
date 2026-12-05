package agentplatform

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestRemoteHostTrustBindsObservedSettingsExecutorAndVersions(t *testing.T) {
	fixture := newRemoteFixture(t, "ssh")
	id, _ := fixture.open(t, "ssh")
	_ = remoteRead(t, fixture.node)
	fingerprint := "SHA256:" + base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	challenge := &RemoteHostKeyChallenge{ID: "challenge-observed-one", Host: "host.example.test", Port: 22, Fingerprint: fingerprint, ExpiresAt: fixture.f.clock.Add(time.Minute)}
	remoteWrite(t, fixture.node, RemoteEnvelope{Type: "session_state", SessionID: id, Epoch: 1, Session: &RemoteSessionState{Status: "failed"}, ErrorCode: "SSH_HOST_KEY_UNKNOWN", HostKeyChallenge: challenge})
	fixture.waitSession(t, id, "failed")
	status, value := fixture.request(t, fixture.owner, "GET", "/api/v1/remote-sessions/"+id, nil, "", false)
	expect(t, status, 200, "host challenge")
	if value["session"].(map[string]any)["hostKeyChallenge"] == nil {
		t.Fatal("observed challenge was not exposed to its owner")
	}
	if value["session"].(map[string]any)["errorCode"] != "HOST_KEY_UNKNOWN" {
		t.Fatal("Node host-key code was not normalized")
	}
	machine2, token2, _ := fixture.f.machine("linux", 1)
	second := *fixture
	second.machine, second.token = machine2, token2
	_ = second.connectNode(t)
	status, _ = fixture.request(t, fixture.owner, "POST", "/api/v1/device-resources/"+fixture.device+"/remote-settings", map[string]any{"executorMachineId": machine2, "expectedVersion": 0, "expectedDeviceVersion": 1}, "", true)
	expect(t, status, 200, "change executor")
	body := map[string]any{"challengeId": challenge.ID, "expectedSettingsVersion": 1, "expectedDeviceVersion": 1}
	status, _ = fixture.request(t, fixture.owner, "POST", "/api/v1/device-resources/"+fixture.device+"/ssh-trust", body, "", true)
	expect(t, status, 409, "old executor observation must not be rebound")
	status, _ = fixture.request(t, fixture.owner, "POST", "/api/v1/device-resources/"+fixture.device+"/remote-settings", map[string]any{"executorMachineId": fixture.machine, "expectedVersion": 1, "expectedDeviceVersion": 1}, "", true)
	expect(t, status, 200, "restore explicit executor")
	open := fixture.execution()
	open["expectedSettingsVersion"] = 2
	open["kind"] = "ssh"
	status, value = fixture.request(t, fixture.owner, "POST", "/api/v1/device-resources/"+fixture.device+"/remote-sessions", open, "", true)
	expect(t, status, 202, "new observation")
	id = value["session"].(map[string]any)["id"].(string)
	_ = remoteRead(t, fixture.node)
	challenge.ID = "challenge-observed-two"
	remoteWrite(t, fixture.node, RemoteEnvelope{Type: "session_state", SessionID: id, Epoch: 1, Session: &RemoteSessionState{Status: "failed"}, ErrorCode: "HOST_KEY_UNKNOWN", HostKeyChallenge: challenge})
	fixture.waitSession(t, id, "failed")
	body = map[string]any{"challengeId": challenge.ID, "expectedSettingsVersion": 2, "expectedDeviceVersion": 1}
	key := fixture.f.key()
	status, value = fixture.request(t, fixture.owner, "POST", "/api/v1/device-resources/"+fixture.device+"/ssh-trust", body, key, true)
	expect(t, status, 200, "owner trust CAS")
	settings := value["settings"].(map[string]any)
	if settings["version"] != float64(3) || settings["sshHostKeyFingerprint"] != fingerprint {
		t.Fatal("host trust did not pin exactly the observed key")
	}
	status, _ = fixture.request(t, fixture.other, "POST", "/api/v1/device-resources/"+fixture.device+"/ssh-trust", body, key, true)
	expect(t, status, 404, "foreign trust replay")
	raw, _ := os.ReadFile(fixture.f.path)
	if bytes.Contains(raw, []byte(challenge.ID)) {
		t.Fatal("ephemeral challenge persisted")
	}
}
func TestRemoteNonzeroExitKeepsIndependentRelayAvailable(t *testing.T) {
	fixture := newRemoteFixture(t, "ssh")
	id, _ := fixture.open(t, "ssh")
	_ = remoteRead(t, fixture.node)
	remoteWrite(t, fixture.node, RemoteEnvelope{Type: "session_state", SessionID: id, Epoch: 1, Session: &RemoteSessionState{Status: "active"}})
	fixture.waitSession(t, id, "active")
	exitCode := 3
	remoteWrite(t, fixture.node, RemoteEnvelope{Type: "exit", SessionID: id, Epoch: 1, ErrorCode: "REMOTE_EXIT", ExitCode: &exitCode})
	fixture.waitSession(t, id, "failed")
	_, _ = fixture.open(t, "ssh")
	if remoteRead(t, fixture.node)["type"] != "start_session" {
		t.Fatal("ordinary nonzero process exit broke the relay")
	}
}
func TestRemoteRingReportsGapAndViewDisconnectKeepsSession(t *testing.T) {
	fixture := newRemoteFixture(t, "ssh")
	id, _ := fixture.open(t, "ssh")
	_ = remoteRead(t, fixture.node)
	remoteWrite(t, fixture.node, RemoteEnvelope{Type: "session_state", SessionID: id, Epoch: 1, Session: &RemoteSessionState{Status: "active"}})
	fixture.waitSession(t, id, "active")
	data := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("x"), 32<<10))
	for i := 0; i < 9; i++ {
		remoteWrite(t, fixture.node, RemoteEnvelope{Type: "output", SessionID: id, Epoch: 1, Data: data})
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		fixture.f.server.remote.mu.Lock()
		sequence := fixture.f.server.remote.buffers[id].sequence
		fixture.f.server.remote.mu.Unlock()
		if sequence == 9 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("output ring did not settle")
		}
		time.Sleep(10 * time.Millisecond)
	}
	status, value := fixture.request(t, fixture.owner, "POST", "/api/v1/remote-sessions/"+id+"/attach", map[string]any{"expectedEpoch": 1}, "", true)
	expect(t, status, 200, "ring attach")
	browser := fixture.browser(t, id, value["ticket"].(string))
	if remoteRead(t, browser)["type"] != "state" {
		t.Fatal("missing initial state")
	}
	gap := remoteRead(t, browser)
	if gap["type"] != "gap" || gap["sequence"] != float64(1) {
		t.Fatal("truncated output was not reported")
	}
	for i := 2; i <= 9; i++ {
		frame := remoteRead(t, browser)
		if frame["type"] != "output" || frame["sequence"] != float64(i) {
			t.Fatal("bounded output replay order changed")
		}
	}
	_ = browser.CloseNow()
	fixture.waitSession(t, id, "active")
}
func TestRemoteAttachIsSingleUseExpiresAndBindsCookie(t *testing.T) {
	fixture := newRemoteFixture(t, "ssh")
	id, _ := fixture.open(t, "ssh")
	_ = remoteRead(t, fixture.node)
	remoteWrite(t, fixture.node, RemoteEnvelope{Type: "session_state", SessionID: id, Epoch: 1, Session: &RemoteSessionState{Status: "active"}})
	fixture.waitSession(t, id, "active")
	issue := func() string {
		status, value := fixture.request(t, fixture.owner, "POST", "/api/v1/remote-sessions/"+id+"/attach", map[string]any{"expectedEpoch": 1}, "", true)
		expect(t, status, 200, "attach ticket")
		return value["ticket"].(string)
	}
	ticket := issue()
	first := fixture.browser(t, id, ticket)
	_ = remoteRead(t, first)
	second := fixture.browser(t, id, ticket)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	_, _, err := second.Read(ctx)
	cancel()
	if err == nil {
		t.Fatal("single-use ticket was accepted twice")
	}
	ticket = issue()
	fixture.f.server.remote.mu.Lock()
	key := digest([]byte(ticket))
	stored := fixture.f.server.remote.tickets[key]
	stored.expires = fixture.f.clock.Add(-time.Second)
	fixture.f.server.remote.tickets[key] = stored
	fixture.f.server.remote.mu.Unlock()
	expired := fixture.browser(t, id, ticket)
	ctx, cancel = context.WithTimeout(context.Background(), 3*time.Second)
	_, _, err = expired.Read(ctx)
	cancel()
	if err == nil {
		t.Fatal("expired attach ticket accepted")
	}
	status, auth, cookies := accountRequest(fixture.f, "POST", "/api/v1/auth/login", map[string]any{"email": "resource-owner@example.test", "password": testPassword}, nil, "", "", "", "http://localhost:5173")
	expect(t, status, 200, "second account session")
	fresh := &accountClient{f: fixture.f, cookie: cookies[0], csrf: auth["csrfToken"].(string), userID: fixture.owner.userID}
	ticket = issue()
	headers := http.Header{"Origin": []string{"http://localhost:5173"}, "Cookie": []string{fresh.cookie.String()}}
	ctx, cancel = context.WithTimeout(context.Background(), 3*time.Second)
	conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(fixture.http.URL, "http")+"/api/v1/remote-sessions/"+id+"/stream", &websocket.DialOptions{HTTPHeader: headers})
	cancel()
	if err != nil {
		t.Fatal("same-owner WS handshake failed")
	}
	defer conn.CloseNow()
	remoteWrite(t, conn, map[string]any{"type": "attach", "ticket": ticket})
	ctx, cancel = context.WithTimeout(context.Background(), 3*time.Second)
	_, _, err = conn.Read(ctx)
	cancel()
	if err == nil {
		t.Fatal("ticket crossed account cookie sessions")
	}
	ctx, cancel = context.WithTimeout(context.Background(), 3*time.Second)
	_, response, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(fixture.http.URL, "http")+"/api/v1/remote-sessions/"+id+"/stream", &websocket.DialOptions{HTTPHeader: http.Header{"Cookie": []string{fixture.owner.cookie.String()}}})
	cancel()
	if err == nil || response == nil || response.StatusCode != 403 {
		t.Fatal("browser stream accepted a missing Origin")
	}
}
func TestRemoteLateTypedResultCannotReviveExpiredOperation(t *testing.T) {
	fixture := newRemoteFixture(t, "kubernetes")
	body := fixture.execution()
	body["kind"] = "pods"
	status, value := fixture.request(t, fixture.owner, "POST", "/api/v1/device-resources/"+fixture.device+"/kubernetes/query", body, "", true)
	expect(t, status, 202, "query")
	id := value["operation"].(map[string]any)["id"].(string)
	_ = remoteRead(t, fixture.node)
	fixture.f.server.store.mu.Lock()
	fixture.f.server.store.state.Remote.Operations[id].ExpiresAt = fixture.f.clock.Add(-time.Second)
	fixture.f.server.store.mu.Unlock()
	status, value = fixture.request(t, fixture.owner, "GET", "/api/v1/remote-operations/"+id, nil, "", false)
	expect(t, status, 200, "expired read")
	if value["operation"].(map[string]any)["status"] != "expired" {
		t.Fatal("expired operation did not expose terminal status")
	}
	result, _ := json.Marshal(RemoteQueryResult{SampledAt: fixture.f.clock})
	remoteWrite(t, fixture.node, RemoteEnvelope{Type: "operation_result", OperationID: id, Result: result})
	time.Sleep(30 * time.Millisecond)
	status, value = fixture.request(t, fixture.owner, "GET", "/api/v1/remote-operations/"+id, nil, "", false)
	expect(t, status, 200, "late result read")
	if value["operation"].(map[string]any)["status"] != "expired" {
		t.Fatal("late result revived an expired operation")
	}
}
func TestRemoteWrongInstanceAndInsecureForwardedTLSFailClosed(t *testing.T) {
	fixture := newRemoteFixture(t, "ssh")
	body := fixture.execution()
	body["kind"] = "ssh"
	body["expectedInstanceId"] = "old-instance"
	status, _ := fixture.request(t, fixture.owner, "POST", "/api/v1/device-resources/"+fixture.device+"/remote-sessions", body, "", true)
	expect(t, status, 409, "instance CAS")
	request, _ := http.NewRequest("GET", fixture.http.URL+"/api/v1/remote-sessions", nil)
	request.Host = "public.example.test"
	request.Header.Set("X-Forwarded-Proto", "https")
	request.AddCookie(fixture.owner.cookie)
	response, err := fixture.http.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 400 {
		t.Fatal("untrusted forwarded TLS was accepted")
	}
	status, value := fixture.request(t, fixture.owner, "GET", "/api/v1/machines", nil, "", false)
	expect(t, status, 200, "computed relay capability")
	found := false
	for _, item := range value["machines"].([]any) {
		entry := item.(map[string]any)
		if entry["id"] == fixture.machine {
			found = entry["remoteRelay"].(map[string]any)["connected"] == true
		}
	}
	if !found {
		t.Fatal("owned relay was not advertised")
	}
	fixture.f.server.store.mu.Lock()
	var projectID string
	for id := range fixture.f.server.store.state.Projects {
		projectID = id
		break
	}
	fixture.f.server.store.mu.Unlock()
	status, _ = fixture.owner.request("POST", "/api/v1/projects/"+projectID+"/locations", map[string]any{"machineId": fixture.machine, "cwd": "/work"})
	expect(t, status, 201, "share only the project location")
	status, value = fixture.request(t, fixture.other, "GET", "/api/v1/machines", nil, "", false)
	expect(t, status, 200, "foreign machines")
	if len(value["machines"].([]any)) == 0 {
		t.Fatal("shared-machine projection test did not exercise a machine")
	}
	for _, item := range value["machines"].([]any) {
		if item.(map[string]any)["remoteRelay"] != nil {
			t.Fatal("relay capability leaked to a project member")
		}
	}
}
func TestRemoteQueryCacheHasExplicitOwnerAndGlobalByteBounds(t *testing.T) {
	broker := &remoteBroker{s: &Server{now: time.Now}, results: map[string]remoteCachedResult{}}
	shared := make([]byte, 2<<20)
	for i := 0; i < 16; i++ {
		broker.results[string(rune('a'+i))] = remoteCachedResult{owner: "owner", data: shared, expires: time.Now().Add(time.Minute)}
	}
	broker.resultBytes = 32 << 20
	if broker.canCacheLocked("owner", 1) {
		t.Fatal("owner query-cache byte limit exceeded")
	}
	broker.resultBytes = 128 << 20
	if broker.canCacheLocked("another-owner", 1) {
		t.Fatal("global query-cache byte limit exceeded")
	}
}
func TestRemoteNewSessionTitlesDisambiguateTerminalsAndContainerTargets(t *testing.T) {
	fixture := newRemoteFixture(t, "ssh")
	first, _ := fixture.open(t, "ssh")
	_ = remoteRead(t, fixture.node)
	second, _ := fixture.open(t, "ssh")
	_ = remoteRead(t, fixture.node)
	fixture.f.server.store.mu.Lock()
	one := fixture.f.server.store.state.Remote.Sessions[first].Session.Title
	two := fixture.f.server.store.state.Remote.Sessions[second].Session.Title
	fixture.f.server.store.mu.Unlock()
	if one == two || !strings.HasSuffix(one, "终端 1") || !strings.HasSuffix(two, "终端 2") {
		t.Fatal("independent SSH terminals are indistinguishable")
	}
	title := remoteSessionTitle(&remoteState{Sessions: map[string]*remoteSessionRecord{}}, "Cluster", "device", "kubernetes_exec", &RemotePodTarget{Container: "web"})
	if !strings.Contains(title, "web") || !strings.Contains(title, "终端 1") {
		t.Fatal("exec title lost its container context")
	}
	if remotePublicCode("LIMIT") != "LIMIT" || !strings.Contains(remoteErrorMessage("LIMIT"), "重连中继") {
		t.Fatal("relay history limit lost its actionable message")
	}
}
func TestRemoteOversizedResultCodeIsSanitizedAndActionable(t *testing.T) {
	code := remotePublicCode("RESULT_TOO_LARGE")
	if code != "RESULT_LIMIT" || remotePublicCode(code) != code || remoteErrorMessage(code) != "结果过大，缩小分页后重读。" {
		t.Fatal("oversized metadata response lost its safe pagination guidance")
	}
}
func TestRemoteCompletedLogsCanAttachReplayWithoutPretendingActive(t *testing.T) {
	fixture := newRemoteFixture(t, "kubernetes")
	id, _ := fixture.open(t, "kubernetes_logs")
	_ = remoteRead(t, fixture.node)
	data := base64.StdEncoding.EncodeToString([]byte("completed-tail-memory-only\n"))
	remoteWrite(t, fixture.node, RemoteEnvelope{Type: "output", SessionID: id, Epoch: 1, Data: data})
	exit := 0
	remoteWrite(t, fixture.node, RemoteEnvelope{Type: "exit", SessionID: id, Epoch: 1, ExitCode: &exit})
	fixture.waitSession(t, id, "closed")
	status, value := fixture.request(t, fixture.owner, "POST", "/api/v1/remote-sessions/"+id+"/attach", map[string]any{"expectedEpoch": 1}, "", true)
	expect(t, status, 200, "completed tail attach")
	conn := fixture.browser(t, id, value["ticket"].(string))
	state := remoteRead(t, conn)
	if state["type"] != "state" || state["session"].(map[string]any)["status"] != "closed" {
		t.Fatal("completed log replay pretended to be active")
	}
	output := remoteRead(t, conn)
	if output["type"] != "output" || output["data"] != data {
		t.Fatal("completed logs lost their buffered output")
	}
	if remoteRead(t, conn)["type"] != "exit" {
		t.Fatal("completed logs did not report completion")
	}
	fixture.waitSession(t, id, "closed")
	status, _ = fixture.owner.request("POST", "/api/v1/credentials/"+fixture.credential, map[string]any{"name": "Rotated cluster credential", "type": "api_key", "secret": "new-selected-cluster-secret", "expectedVersion": 1})
	expect(t, status, 200, "rotate cluster credential")
	status, _ = fixture.request(t, fixture.owner, "POST", "/api/v1/remote-sessions/"+id+"/attach", map[string]any{"expectedEpoch": 1}, "", true)
	expect(t, status, 409, "old profile cannot replay cached logs")
	raw, _ := os.ReadFile(fixture.f.path)
	if bytes.Contains(raw, []byte(data)) || bytes.Contains(raw, []byte("completed-tail-memory-only")) {
		t.Fatal("completed log contents persisted")
	}
}
