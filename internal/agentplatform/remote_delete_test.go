package agentplatform

import (
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func remoteDeleteCode(t *testing.T, value map[string]any, code string) {
	t.Helper()
	if value["error"].(map[string]any)["code"] != code {
		t.Fatal("unexpected deletion error code")
	}
}

func TestRemoteDeleteOwnerCASAndReplay(t *testing.T) {
	fixture := newRemoteFixture(t, "ssh")
	body := fixture.execution()
	body["kind"] = "ssh"
	openKey := fixture.f.key()
	openPath := "/api/v1/device-resources/" + fixture.device + "/remote-sessions"
	status, value := fixture.request(t, fixture.owner, "POST", openPath, body, openKey, true)
	expect(t, status, 202, "open")
	id := value["session"].(map[string]any)["id"].(string)
	_ = remoteRead(t, fixture.node)
	path := "/api/v1/remote-sessions/" + id
	input := map[string]any{"expectedEpoch": 1}
	status, value = fixture.request(t, fixture.owner, "POST", path+"/delete", input, "", true)
	expect(t, status, 409, "connecting cannot be deleted")
	remoteDeleteCode(t, value, "SESSION_ACTIVE")
	remoteWrite(t, fixture.node, RemoteEnvelope{Type: "session_state", SessionID: id, Epoch: 1, Session: &RemoteSessionState{Status: "active"}})
	fixture.waitSession(t, id, "active")
	status, value = fixture.request(t, fixture.owner, "POST", path+"/delete", input, "", true)
	expect(t, status, 409, "active cannot be deleted")
	remoteDeleteCode(t, value, "SESSION_ACTIVE")
	fixture.waitSession(t, id, "active")
	remoteWrite(t, fixture.node, RemoteEnvelope{Type: "exit", SessionID: id, Epoch: 1})
	fixture.waitSession(t, id, "closed")
	status, _ = fixture.request(t, fixture.other, "POST", path+"/delete", input, "", true)
	expect(t, status, 404, "project viewer cannot delete owner history")
	status, _ = fixture.request(t, fixture.owner, "POST", path+"/delete", input, "", false)
	expect(t, status, 403, "delete requires CSRF")
	status, _ = fixture.request(t, fixture.owner, "POST", path+"/delete", map[string]any{"expectedEpoch": 2}, "", true)
	expect(t, status, 409, "delete requires current epoch")
	for _, invalid := range []any{nil, map[string]any{}, map[string]any{"expectedEpoch": nil}, map[string]any{"expectedEpoch": 0}, map[string]any{"expectedEpoch": -1}, map[string]any{"expectedEpoch": 1.5}, map[string]any{"expectedEpoch": int64(9007199254740992)}, map[string]any{"expectedEpoch": 1, "force": true}} {
		status, _ = fixture.request(t, fixture.owner, "POST", path+"/delete", invalid, "", true)
		expect(t, status, 400, "invalid delete body")
	}
	key := fixture.f.key()
	status, value = fixture.request(t, fixture.owner, "POST", path+"/delete", input, key, true)
	expect(t, status, 200, "delete terminal metadata")
	deleted := value["deleted"].(map[string]any)
	if deleted["id"] != id || deleted["epoch"] != float64(1) || deleted["deletedAt"] != fixture.f.clock.Format(time.RFC3339Nano) || len(value) != 1 {
		t.Fatal("invalid safe deletion receipt")
	}
	for _, retryKey := range []string{key, fixture.f.key()} {
		status, replay := fixture.request(t, fixture.owner, "POST", path+"/delete", input, retryKey, true)
		expect(t, status, 200, "same deletion is stable")
		if replay["deleted"].(map[string]any)["deletedAt"] != deleted["deletedAt"] {
			t.Fatal("retry changed deletion timestamp")
		}
	}
	status, _ = fixture.request(t, fixture.other, "POST", path+"/delete", input, key, true)
	expect(t, status, 404, "foreign actor cannot replay deletion")
	status, _ = fixture.request(t, fixture.owner, "POST", path+"/delete", map[string]any{"expectedEpoch": 2}, key, true)
	expect(t, status, 409, "changed delete body conflicts with receipt")
	for _, suffix := range []string{"", "/stream", "/attach", "/close"} {
		method := "POST"
		if suffix == "" || suffix == "/stream" {
			method = "GET"
		}
		status, _ = fixture.request(t, fixture.owner, method, path+suffix, input, "", true)
		expect(t, status, 404, "deleted record is unavailable")
	}
	for _, query := range []string{"", "?deviceId=" + fixture.device} {
		status, list := fixture.request(t, fixture.owner, "GET", "/api/v1/remote-sessions"+query, nil, "", false)
		expect(t, status, 200, "list")
		if len(list["sessions"].([]any)) != 0 {
			t.Fatal("deleted metadata remained visible")
		}
	}
	status, value = fixture.request(t, fixture.owner, "POST", openPath, body, openKey, true)
	expect(t, status, 410, "old open key must not reopen deleted process")
	remoteDeleteCode(t, value, "REMOTE_SESSION_DELETED")
	fixture.f.restart()
	status, _ = fixture.request(t, fixture.owner, "GET", path, nil, "", false)
	expect(t, status, 404, "deleted metadata survives restart")
	status, value = fixture.request(t, fixture.owner, "POST", openPath, body, openKey, true)
	expect(t, status, 410, "deleted open receipt survives restart")
	remoteDeleteCode(t, value, "REMOTE_SESSION_DELETED")
	raw, err := os.ReadFile(fixture.f.path)
	if err != nil || strings.Contains(string(raw), "synthetic-secret-never-in-receipts") {
		t.Fatal("state read failed or persisted a credential")
	}
}

func TestRemoteDeleteFailedLostAndOldStateCompatibility(t *testing.T) {
	fixture := newRemoteFixture(t, "ssh")
	for _, terminal := range []string{"failed", "lost"} {
		id, _ := fixture.open(t, "ssh")
		_ = remoteRead(t, fixture.node)
		remoteWrite(t, fixture.node, RemoteEnvelope{Type: "session_state", SessionID: id, Epoch: 1, Session: &RemoteSessionState{Status: terminal}})
		fixture.waitSession(t, id, terminal)
		fixture.f.server.store.mu.Lock()
		rec := fixture.f.server.store.state.Remote.Sessions[id]
		raw, err := json.Marshal(rec)
		fixture.f.server.store.mu.Unlock()
		if err != nil || strings.Contains(string(raw), "deletedAt") {
			t.Fatal("old undeleted records must omit the optional field")
		}
		fixture.f.restart()
		status, _ := fixture.request(t, fixture.owner, "POST", "/api/v1/remote-sessions/"+id+"/delete", map[string]any{"expectedEpoch": 1}, "", true)
		expect(t, status, 200, "terminal record loaded without deletedAt remains deletable")
		fixture.node = fixture.connectNode(t)
	}
}

func TestRemoteDeleteClosedLogsDiscardsTicketsAndRingWithoutNodeClose(t *testing.T) {
	fixture := newRemoteFixture(t, "kubernetes")
	id, _ := fixture.open(t, "kubernetes_logs")
	_ = remoteRead(t, fixture.node)
	remoteWrite(t, fixture.node, RemoteEnvelope{Type: "output", SessionID: id, Epoch: 1, Sequence: 1, Data: base64.StdEncoding.EncodeToString([]byte("synthetic log"))})
	remoteWrite(t, fixture.node, RemoteEnvelope{Type: "exit", SessionID: id, Epoch: 1})
	fixture.waitSession(t, id, "closed")
	path := "/api/v1/remote-sessions/" + id
	status, ticket := fixture.request(t, fixture.owner, "POST", path+"/attach", map[string]any{"expectedEpoch": 1}, "", true)
	expect(t, status, 200, "closed log replay ticket")
	status, _ = fixture.request(t, fixture.owner, "POST", path+"/delete", map[string]any{"expectedEpoch": 1}, "", true)
	expect(t, status, 200, "delete retained log")
	broker := fixture.f.server.remote
	broker.mu.Lock()
	_, ring := broker.buffers[id]
	_, retainedTicket := broker.tickets[digest([]byte(ticket["ticket"].(string)))]
	broker.mu.Unlock()
	if ring || retainedTicket {
		t.Fatal("deletion retained output or attach capability")
	}
	// A late exit must neither restore the ring nor disconnect unrelated sessions.
	remoteWrite(t, fixture.node, RemoteEnvelope{Type: "exit", SessionID: id, Epoch: 1})
	other, _ := fixture.open(t, "kubernetes_exec")
	frame := remoteRead(t, fixture.node)
	if frame["type"] != "start_session" || frame["sessionId"] != other {
		t.Fatal("deletion sent a Node close or replayed a terminal")
	}
}

func TestRemoteDeleteRetentionPreservesOpenReceipt(t *testing.T) {
	fixture := newRemoteFixture(t, "ssh")
	body := fixture.execution()
	body["kind"] = "ssh"
	openKey := fixture.f.key()
	openPath := "/api/v1/device-resources/" + fixture.device + "/remote-sessions"
	status, value := fixture.request(t, fixture.owner, "POST", openPath, body, openKey, true)
	expect(t, status, 202, "open")
	id := value["session"].(map[string]any)["id"].(string)
	_ = remoteRead(t, fixture.node)
	remoteWrite(t, fixture.node, RemoteEnvelope{Type: "exit", SessionID: id, Epoch: 1})
	fixture.waitSession(t, id, "closed")
	status, _ = fixture.request(t, fixture.owner, "POST", "/api/v1/remote-sessions/"+id+"/delete", map[string]any{"expectedEpoch": 1}, "", true)
	expect(t, status, 200, "delete")
	s := fixture.f.server
	setAge := func(age time.Duration) {
		t.Helper()
		s.store.mu.Lock()
		err := s.remoteCommitLocked(func(next *state) error {
			rec := next.Remote.Sessions[id]
			deletedAt := fixture.f.clock.Add(-age)
			rec.Session.CreatedAt = deletedAt.Add(-2 * time.Hour)
			rec.Session.UpdatedAt = deletedAt.Add(-time.Hour)
			rec.DeletedAt = &deletedAt
			return nil
		})
		s.store.mu.Unlock()
		if err != nil {
			t.Fatal("synthetic tombstone age could not be set")
		}
	}
	setAge(6 * 24 * time.Hour)
	s.remote.reconcile()
	s.store.mu.Lock()
	retained := s.store.state.Remote.Sessions[id] != nil
	s.store.mu.Unlock()
	if !retained {
		t.Fatal("tombstone expired before seven days")
	}
	setAge(8 * 24 * time.Hour)
	s.remote.reconcile()
	s.store.mu.Lock()
	retained = s.store.state.Remote.Sessions[id] != nil
	s.store.mu.Unlock()
	if retained {
		t.Fatal("expired tombstone was not pruned")
	}
	fixture.f.restart()
	status, value = fixture.request(t, fixture.owner, "POST", openPath, body, openKey, true)
	expect(t, status, 410, "old open remains deleted after tombstone pruning and restart")
	remoteDeleteCode(t, value, "REMOTE_SESSION_DELETED")
}

func TestRemoteDeleteFencesDelayedOpenDelivery(t *testing.T) {
	fixture := newRemoteFixture(t, "ssh")
	body := fixture.execution()
	body["kind"] = "ssh"
	raw, _ := json.Marshal(body)
	path := "/api/v1/device-resources/" + fixture.device + "/remote-sessions"
	r := httptest.NewRequest("POST", path, nil)
	r.SetPathValue("id", fixture.device)
	r.Header.Set("Idempotency-Key", fixture.f.key())
	s := fixture.f.server
	s.store.mu.Lock()
	s.resources.mu.Lock()
	status, value, after, err := s.remoteRequestLocked(r, raw, principal{UserID: fixture.owner.userID})
	s.resources.mu.Unlock()
	s.store.mu.Unlock()
	if err != nil || status != 202 || after == nil {
		t.Fatal("synthetic delayed open was not committed")
	}
	id := value.(map[string]any)["session"].(RemoteSession).ID
	status, _ = fixture.request(t, fixture.owner, "POST", "/api/v1/remote-sessions/"+id+"/close", map[string]any{"expectedEpoch": 1}, "", true)
	expect(t, status, 200, "close before open delivery")
	if remoteRead(t, fixture.node)["type"] != "close_session" {
		t.Fatal("fixture close was not delivered")
	}
	status, _ = fixture.request(t, fixture.owner, "POST", "/api/v1/remote-sessions/"+id+"/delete", map[string]any{"expectedEpoch": 1}, "", true)
	expect(t, status, 200, "delete before delayed delivery")
	after()
	next, _ := fixture.open(t, "ssh")
	frame := remoteRead(t, fixture.node)
	if frame["type"] != "start_session" || frame["sessionId"] != next {
		t.Fatal("a delayed open resurrected a deleted process")
	}
}

func TestRemoteDeleteValidationRestrictsErrorReceipts(t *testing.T) {
	f, owner, other := personalClients(t)
	f.server.store.mu.Lock()
	copy, err := cloneState(f.server.store.state)
	f.server.store.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	key := owner.userID + ":" + f.key()
	for _, status := range []int{400, 401, 403, 404, 409, 500} {
		copy.Replays[key] = replay{OwnerID: owner.userID, RequestHash: digest([]byte("test")), Status: status, Response: make([]byte, 28)}
		if validateState(copy) == nil {
			t.Fatal("unrelated error status was accepted into the replay ledger")
		}
	}
	copy.Replays[key] = replay{OwnerID: owner.userID, RequestHash: digest([]byte("test")), Status: 410, Response: make([]byte, 28)}
	if validateState(copy) != nil {
		t.Fatal("owner-scoped deletion receipt was rejected")
	}
	value := copy.Replays[key]
	value.OwnerID = ""
	copy.Replays[key] = value
	if validateState(copy) == nil {
		t.Fatal("legacy receipt cannot use deletion exception")
	}
	value.OwnerID = other.userID
	copy.Replays[key] = value
	if validateState(copy) == nil {
		t.Fatal("deletion receipt owner must match its actor key")
	}
}
