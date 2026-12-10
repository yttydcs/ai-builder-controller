package agentplatform

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func dialRealtimeStream(t *testing.T, ts *httptest.Server, headers http.Header) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/v1/stream"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return websocket.Dial(ctx, wsURL, &websocket.DialOptions{HTTPHeader: headers})
}

func readStreamFrame(t *testing.T, conn *websocket.Conn, timeout time.Duration) map[string]any {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	_, raw, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read ws frame: %v", err)
	}
	var frame map[string]any
	if err := json.Unmarshal(raw, &frame); err != nil {
		t.Fatalf("unmarshal ws frame %q: %v", string(raw), err)
	}
	return frame
}

func writeStreamFrame(t *testing.T, conn *websocket.Conn, payload any) {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal ws frame: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := conn.Write(ctx, websocket.MessageText, raw); err != nil {
		t.Fatalf("write ws frame: %v", err)
	}
}

func TestRealtimeStreamAuthAndOriginValidation(t *testing.T) {
	f := setup(t)
	ts := httptest.NewServer(f.server)
	defer ts.Close()

	// Unauthenticated request rejected with 401.
	_, resp, err := dialRealtimeStream(t, ts, http.Header{"Origin": {"http://localhost:5173"}})
	if err == nil {
		t.Fatal("expected unauthenticated dial to fail")
	}
	if resp == nil || resp.StatusCode != 401 {
		t.Fatalf("expected 401, got %v", resp)
	}

	// Disallowed Origin rejected with 403.
	_, resp, err = dialRealtimeStream(t, ts, http.Header{
		"Authorization": {"Bearer " + ownerToken},
		"Origin":        {"https://evil.example.test"},
	})
	if err == nil {
		t.Fatal("expected disallowed origin dial to fail")
	}
	if resp == nil || resp.StatusCode != 403 {
		t.Fatalf("expected 403, got %v", resp)
	}

	// Query string rejected with 403.
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/v1/stream?foo=bar"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, resp, err = websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{
			"Authorization": {"Bearer " + ownerToken},
			"Origin":        {"http://localhost:5173"},
		},
	})
	if err == nil || resp == nil || resp.StatusCode != 403 {
		t.Fatalf("expected 403 for query params, got resp=%v err=%v", resp, err)
	}
}

func TestRealtimeStreamCatchupLiveEventsAndOverview(t *testing.T) {
	f := setup(t)
	f.server.streamHub.overviewDebounce = 30 * time.Millisecond
	ts := httptest.NewServer(f.server)
	defer ts.Close()

	machineID, nodeToken, _ := f.machine("linux", 4)
	sessionID, _ := f.open(machineID, "/work")

	// Append two initial events before connecting.
	f.event(machineID, nodeToken, sessionID, "evt-1", "assistant_message", map[string]any{"text": "first"})
	f.event(machineID, nodeToken, sessionID, "evt-2", "assistant_message", map[string]any{"text": "second"})

	conn, _, err := dialRealtimeStream(t, ts, http.Header{
		"Authorization": {"Bearer " + ownerToken},
		"Origin":        {"http://localhost:5173"},
	})
	if err != nil {
		t.Fatalf("dial stream: %v", err)
	}
	defer conn.CloseNow()

	// Expect immediate ready frame.
	ready := readStreamFrame(t, conn, 2*time.Second)
	if ready["type"] != "ready" || int(ready["protocolVersion"].(float64)) != 1 {
		t.Fatalf("unexpected ready frame: %v", ready)
	}

	// Ping / pong.
	writeStreamFrame(t, conn, map[string]any{"type": "ping"})
	pong := readStreamFrame(t, conn, 2*time.Second)
	if pong["type"] != "pong" {
		t.Fatalf("expected pong, got %v", pong)
	}

	// Subscribe with afterSequence=1 so only event 2 is caught up.
	writeStreamFrame(t, conn, map[string]any{
		"type":     "subscribe",
		"sessions": map[string]int64{sessionID: 1},
		"overview": true,
	})
	catchup := readStreamFrame(t, conn, 2*time.Second)
	if catchup["type"] != "session_events" || catchup["sessionId"] != sessionID {
		t.Fatalf("expected catchup session_events, got %v", catchup)
	}
	events := catchup["events"].([]any)
	if len(events) != 1 || int(events[0].(map[string]any)["sequence"].(float64)) != 2 {
		t.Fatalf("expected only sequence 2 in catchup, got %v", events)
	}

	// Append a live event and verify immediate push.
	f.event(machineID, nodeToken, sessionID, "evt-3", "assistant_message", map[string]any{"text": "third"})
	live := readStreamFrame(t, conn, 2*time.Second)
	if live["type"] != "session_events" || live["sessionId"] != sessionID {
		t.Fatalf("expected live session_events, got %v", live)
	}
	liveEvents := live["events"].([]any)
	if len(liveEvents) != 1 || int(liveEvents[0].(map[string]any)["sequence"].(float64)) != 3 {
		t.Fatalf("expected sequence 3 in live push, got %v", liveEvents)
	}

	// Open a second session -> should receive overview_changed with sessions=true.
	session2ID, _ := f.open(machineID, "/work")
	var gotOverview map[string]any
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		frame := readStreamFrame(t, conn, time.Until(deadline))
		if frame["type"] == "overview_changed" {
			gotOverview = frame
			break
		}
	}
	if gotOverview == nil || gotOverview["sessions"] != true {
		t.Fatalf("expected overview_changed with sessions=true, got %v", gotOverview)
	}

	// Unsubscribe from session1 and subscribe to session2; verify immediate empty catch-up
	// frame arrives for empty session2, and session1 events stop arriving.
	writeStreamFrame(t, conn, map[string]any{
		"type":     "subscribe",
		"sessions": map[string]int64{session2ID: 0},
		"overview": false,
	})
	emptyCatchup := readStreamFrame(t, conn, 2*time.Second)
	if emptyCatchup["type"] != "session_events" || emptyCatchup["sessionId"] != session2ID || emptyCatchup["hasMore"] != false {
		t.Fatalf("expected empty session2 catchup frame, got %v", emptyCatchup)
	}
	if len(emptyCatchup["events"].([]any)) != 0 {
		t.Fatalf("expected 0 events in empty session2 catchup, got %v", emptyCatchup["events"])
	}
	f.event(machineID, nodeToken, sessionID, "evt-4", "assistant_message", map[string]any{"text": "ignored"})
	f.event(machineID, nodeToken, session2ID, "evt-s2-1", "assistant_message", map[string]any{"text": "wanted"})

	frame := readStreamFrame(t, conn, 2*time.Second)
	if frame["type"] != "session_events" || frame["sessionId"] != session2ID {
		t.Fatalf("expected only session2 events after resubscribe, got %v", frame)
	}
	if len(frame["events"].([]any)) != 1 {
		t.Fatalf("expected 1 live event for session2, got %v", frame["events"])
	}
}

func TestRealtimeStreamPermissionIsolationAndCookieRevocation(t *testing.T) {
	f := setup(t)
	ts := httptest.NewServer(f.server)
	defer ts.Close()

	// Bootstrap Alice (site admin / owner) and invite Bob as a separate user.
	alice := newAccount(f, "alice@example.test", "bootstrap", "")
	projectID := alice.project("Team")
	inviteToken := alice.invite(projectID, "viewer", "")
	bob := newAccount(f, "bob@example.test", "register", inviteToken)

	// Owner creates a machine and private session owned by Alice.
	machineID, nodeToken, _ := f.machine("linux", 4)
	sessionID, _ := f.open(machineID, "/work")
	f.event(machineID, nodeToken, sessionID, "evt-secret", "assistant_message", map[string]any{"text": "top-secret"})

	// Cookie auth without Origin must be rejected (CSWSH protection).
	_, resp, err := dialRealtimeStream(t, ts, http.Header{
		"Cookie": {bob.cookie.String()},
	})
	if err == nil || resp == nil || resp.StatusCode != 403 {
		t.Fatalf("expected 403 for cookie WS without Origin, got resp=%v err=%v", resp, err)
	}

	// Bob connects with valid cookie + Origin and tries to subscribe to Alice's private session.
	connB, _, err := dialRealtimeStream(t, ts, http.Header{
		"Cookie": {bob.cookie.String()},
		"Origin": {"http://localhost:5173"},
	})
	if err != nil {
		t.Fatalf("dial Bob stream: %v", err)
	}
	defer connB.CloseNow()
	_ = readStreamFrame(t, connB, 2*time.Second) // ready

	writeStreamFrame(t, connB, map[string]any{
		"type":     "subscribe",
		"sessions": map[string]int64{sessionID: 0},
		"overview": false,
	})
	errFrame := readStreamFrame(t, connB, 2*time.Second)
	if errFrame["type"] != "session_error" || errFrame["sessionId"] != sessionID {
		t.Fatalf("expected session_error for unauthorized session, got %v", errFrame)
	}

	// Alice connects with cookie + Origin, then logs out -> WS must close.
	connA, _, err := dialRealtimeStream(t, ts, http.Header{
		"Cookie": {alice.cookie.String()},
		"Origin": {"http://localhost:5173"},
	})
	if err != nil {
		t.Fatalf("dial Alice stream: %v", err)
	}
	defer connA.CloseNow()
	_ = readStreamFrame(t, connA, 2*time.Second) // ready

	logoutReq, _ := http.NewRequest("POST", ts.URL+"/api/v1/auth/logout", bytes.NewReader([]byte(`{}`)))
	logoutReq.Header.Set("Content-Type", "application/json")
	logoutReq.Header.Set("Origin", "http://localhost:5173")
	logoutReq.Header.Set("X-AIBuilder-Request", "1")
	logoutReq.Header.Set("X-CSRF-Token", alice.csrf)
	logoutReq.AddCookie(alice.cookie)
	logoutResp, err := http.DefaultClient.Do(logoutReq)
	if err != nil {
		t.Fatal(err)
	}
	logoutResp.Body.Close()
	if logoutResp.StatusCode != 200 {
		t.Fatalf("logout status=%d", logoutResp.StatusCode)
	}

	// Next read on Alice's WS should fail because logout invalidated her account session.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, _, err := connA.Read(ctx); err == nil {
		t.Fatal("expected Alice's WS connection to be closed after logout")
	}
}

func TestRealtimeStreamSuppressesDeltaAndTelemetryOverviewStormsAndScopesUsers(t *testing.T) {
	f := setup(t)
	f.server.streamHub.overviewDebounce = 30 * time.Millisecond
	ts := httptest.NewServer(f.server)
	defer ts.Close()

	alice := newAccount(f, "alice@example.test", "bootstrap", "")
	projectID := alice.project("PrivateTeam")
	inviteToken := alice.invite(projectID, "viewer", "")
	bob := newAccount(f, "bob@example.test", "register", inviteToken)

	machineID, nodeToken, report := f.machine("linux", 4)
	sessionID, _ := f.open(machineID, "/work")

	// Connect Alice and Bob both subscribed to overview=true.
	connA, _, err := dialRealtimeStream(t, ts, http.Header{
		"Cookie": {alice.cookie.String()},
		"Origin": {"http://localhost:5173"},
	})
	if err != nil {
		t.Fatalf("dial Alice: %v", err)
	}
	defer connA.CloseNow()
	_ = readStreamFrame(t, connA, 2*time.Second) // ready

	connB, _, err := dialRealtimeStream(t, ts, http.Header{
		"Cookie": {bob.cookie.String()},
		"Origin": {"http://localhost:5173"},
	})
	if err != nil {
		t.Fatalf("dial Bob: %v", err)
	}
	defer connB.CloseNow()
	_ = readStreamFrame(t, connB, 2*time.Second) // ready

	writeStreamFrame(t, connA, map[string]any{
		"type":     "subscribe",
		"sessions": map[string]int64{sessionID: 0},
		"overview": true,
	})
	_ = readStreamFrame(t, connA, 2*time.Second) // empty initial catchup

	writeStreamFrame(t, connB, map[string]any{
		"type":     "subscribe",
		"sessions": map[string]int64{},
		"overview": true,
	})

	// 1. Streaming assistant_delta updates Session.UpdatedAt, must push session_events
	// immediately and emit ZERO overview_changed frames.
	f.advance(2 * time.Second)
	f.event(machineID, nodeToken, sessionID, "delta-1", "assistant_delta", map[string]any{"text": "streaming chunk"})
	evFrame := readStreamFrame(t, connA, 2*time.Second)
	if evFrame["type"] != "session_events" {
		t.Fatalf("expected session_events for delta, got %v", evFrame)
	}

	// 2. Heartbeat with changing Resources telemetry must emit ZERO overview_changed frames.
	f.advance(5 * time.Second)
	totalMem := uint64(32 << 30)
	availMem := uint64(14 << 30)
	report["resources"] = &MachineResources{
		LogicalCPUCount:      8,
		TotalMemoryBytes:     &totalMem,
		AvailableMemoryBytes: &availMem,
		SampledAt:            f.now().UTC(),
	}
	hbStatus, hbBody := f.request("POST", "/api/v1/machines/"+machineID+"/heartbeat", nodeToken, "", report)
	expect(t, hbStatus, 200, hbBody)

	// Wait past the 30ms overview debounce window, then send ping -> next frame must be pong
	// (proving ZERO overview_changed frames were queued without cancelling coder/websocket reads).
	time.Sleep(100 * time.Millisecond)
	for name, conn := range map[string]*websocket.Conn{"Alice": connA, "Bob": connB} {
		writeStreamFrame(t, conn, map[string]any{"type": "ping"})
		frame := readStreamFrame(t, conn, 2*time.Second)
		if frame["type"] != "pong" {
			t.Fatalf("%s unexpectedly received %v instead of pong during delta/telemetry", name, frame)
		}
	}

	// 3. Alice opens a new private session -> ONLY Alice receives overview_changed (sessions=true, machines=false);
	// Bob (who cannot read Alice's private session) receives pong with zero overview_changed frames.
	_, _ = f.open(machineID, "/work")
	aliceOverview := readStreamFrame(t, connA, 2*time.Second)
	if aliceOverview["type"] != "overview_changed" || aliceOverview["sessions"] != true || aliceOverview["machines"] != false {
		t.Fatalf("expected Alice overview_changed(sessions=true, machines=false), got %v", aliceOverview)
	}
	time.Sleep(100 * time.Millisecond)
	writeStreamFrame(t, connB, map[string]any{"type": "ping"})
	bobFrame := readStreamFrame(t, connB, 2*time.Second)
	if bobFrame["type"] != "pong" {
		t.Fatalf("Bob should not receive overview_changed for Alice's private session, got %v", bobFrame)
	}
}
