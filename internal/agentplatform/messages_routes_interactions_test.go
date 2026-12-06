package agentplatform

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestMessagesRoutesTopologyAndZeroCostGate(t *testing.T) {
	f, owner, project, machine, _ := nasMessages(t, false)
	var hits atomic.Int32
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer hook.Close()

	src1 := fixtureSource(t, owner, project, "Agent 1 事件源")
	src2 := fixtureSource(t, owner, project, "Agent 2 事件源")
	chA := fixtureChannel(t, owner, project, map[string]any{"webhookUrl": hook.URL, "secret": "s1"}, false, true)["id"].(string)
	sess1 := fixtureSession(t, owner, project, machine)

	// Zero-cost gate: before any route or subscription exists, none of these assets are observed.
	if f.server.messages.hasActiveConsumer("event_source", src1, project, owner.userID, "test.ping") {
		t.Fatal("expected unobserved event_source to return false")
	}
	if f.server.messages.hasActiveConsumer("session", sess1, project, owner.userID, "test.ping") {
		t.Fatal("expected unobserved session to return false")
	}

	// Create an M:N route binding src1 + src2 + sess1 -> chA + in_app.
	created := scriptRequest(t, owner, "POST", "/api/v1/messages/routes", map[string]any{
		"scope":         "project",
		"projectId":     project,
		"name":          "A 审批与通知路由",
		"deliveryClass": "interaction",
		"policy":        map[string]any{"consumeMode": "any", "delayExternalSeconds": 30, "onTimeout": "keep_waiting"},
		"sources": []map[string]any{
			{"sourceKind": "event_source", "sourceRef": src1, "emitterMode": "stream"},
			{"sourceKind": "event_source", "sourceRef": src2, "emitterMode": "stream"},
			{"sourceKind": "session", "sourceRef": sess1, "emitterMode": "lifecycle"},
		},
		"targets": []map[string]any{
			{"targetKind": "channel", "targetId": chA, "messageTemplate": "[路由通知] {{summary}}"},
			{"targetKind": "in_app", "targetId": "project_editors"},
		},
	}, 201)
	routeObj := created["route"].(map[string]any)
	routeID := routeObj["id"].(string)

	// Zero-cost gate now reports active consumers for src1, src2, and sess1!
	if !f.server.messages.hasActiveConsumer("event_source", src1, project, owner.userID, "test.ping") {
		t.Fatal("expected src1 to be observed after creating route")
	}
	if !f.server.messages.hasActiveConsumer("session", sess1, project, owner.userID, "test.ping") {
		t.Fatal("expected sess1 to be observed after creating route")
	}

	// Emit on src1 and verify delivery via M:N route on realtime lane!
	scriptRequest(t, owner, "POST", "/api/v1/event-sources/"+src1+"/emit", map[string]any{
		"summary":   "M:N 路由测试消息",
		"eventType": "test.ping",
		"payload":   map[string]any{"k": "v"},
	}, 201)
	if !fixtureDeliver(t, f) {
		t.Fatal("expected route delivery to process")
	}
	if hits.Load() != 1 {
		var reason string
		if err := f.server.messages.pg.QueryRow(context.Background(), "SELECT last_error FROM aib_event_deliveries LIMIT 1").Scan(&reason); err != nil {
			t.Fatal(err)
		}
		t.Log(reason)
		t.Fatalf("expected 1 webhook delivery via route, got %d", hits.Load())
	}

	// Also add a legacy direct subscription and verify topology projects both cleanly.
	fixtureSubscription(t, owner, src2, "channel", chA, map[string]any{"name": "旧直连订阅"})
	topo := scriptRequest(t, owner, "GET", "/api/v1/messages/topology?scope=project&projectId="+project, nil, 200)
	if len(topo["routes"].([]any)) != 1 {
		t.Fatalf("expected 1 route in topology, got %d", len(topo["routes"].([]any)))
	}
	if len(topo["legacyEdges"].([]any)) != 1 {
		t.Fatalf("expected 1 legacy edge in topology, got %d", len(topo["legacyEdges"].([]any)))
	}

	// Disable route -> zero-cost gate drops src1 and sess1 immediately!
	scriptRequest(t, owner, "POST", "/api/v1/messages/routes/"+routeID, map[string]any{"enabled": false}, 200)
	if f.server.messages.hasActiveConsumer("event_source", src1, project, owner.userID, "test.ping") {
		t.Fatal("expected disabled route to clear src1 from zero-cost index")
	}
	if f.server.messages.hasActiveConsumer("session", sess1, project, owner.userID, "test.ping") {
		t.Fatal("expected disabled route to clear sess1 from zero-cost index")
	}
	// src2 still has an enabled legacy subscription!
	if !f.server.messages.hasActiveConsumer("event_source", src2, project, owner.userID, "test.ping") {
		t.Fatal("expected src2 to stay observed due to active legacy subscription")
	}
}

func TestMessagesApprovalLoopRaceTerminalAndRouteApprovers(t *testing.T) {
	f, owner, project, machine, node := nasMessages(t, false)
	editor := newAccount(f, "approver-b@example.test", "register", owner.invite(project, "editor", ""))
	outsider := newAccount(f, "outsider@example.test", "register", owner.invite(owner.project("Separate project"), "viewer", ""))

	sessionID := fixtureSession(t, owner, project, machine)
	f.event(machine, node, sessionID, "approval-capabilities", "capabilities", map[string]any{
		"resume": true, "interrupt": true, "permissions": true, "prompt": true, "steer": false,
	})
	f.event(machine, node, sessionID, "approval-running", "status", map[string]any{"status": "running"})
	f.event(machine, node, sessionID, "approval-request-1", "permission_request", map[string]any{
		"requestId": "perm_req_1", "title": "Allow the operation?",
		"options": []map[string]any{
			{"id": "allow_once", "name": "Allow once", "kind": "allow_once"},
			{"id": "allow_always", "name": "Always allow", "kind": "allow_always"},
			{"id": "deny", "name": "Deny", "kind": "reject_once"},
		},
	})

	// 1. Owner sees open interaction; externalAllowed is true for allow_once and false for allow_always.
	list := scriptRequest(t, owner, "GET", "/api/v1/messages/interactions?status=open", nil, 200)
	items := list["interactions"].([]any)
	if len(items) != 1 {
		t.Fatalf("expected 1 open interaction, got %d", len(items))
	}
	intr := items[0].(map[string]any)
	intrID := intr["id"].(string)
	opts := intr["options"].([]any)
	if len(opts) != 3 {
		t.Fatalf("expected 3 options, got %d", len(opts))
	}
	if opts[0].(map[string]any)["externalAllowed"] != true || opts[1].(map[string]any)["externalAllowed"] != false {
		t.Fatalf("unexpected externalAllowed flags: %+v", opts)
	}

	// Zero-cost verification: with no external routes, zero aib_events were written!
	var eventCount int
	if err := f.server.messages.pg.QueryRow(context.Background(), "SELECT count(*) FROM aib_events").Scan(&eventCount); err != nil {
		t.Fatal(err)
	}
	if eventCount != 0 {
		t.Fatalf("expected 0 external events when no route observes session, got %d", eventCount)
	}

	// 2. Non-web channel cannot trigger allow_always (WEB_CONFIRMATION_REQUIRED).
	scriptRequest(t, owner, "POST", "/api/v1/messages/interactions/"+intrID+"/respond", map[string]any{
		"optionId": "allow_always",
		"via":      "feishu",
	}, 403)

	// 3. Outsider & unrouted editor cannot approve before route authorization.
	scriptRequest(t, outsider, "POST", "/api/v1/messages/interactions/"+intrID+"/respond", map[string]any{"optionId": "allow_once"}, 403)
	scriptRequest(t, editor, "POST", "/api/v1/messages/interactions/"+intrID+"/respond", map[string]any{"optionId": "allow_once"}, 403)

	// 4. Create an M:N approval route granting project_editors (approver B) access to this session!
	scriptRequest(t, owner, "POST", "/api/v1/messages/routes", map[string]any{
		"scope":         "project",
		"projectId":     project,
		"name":          "双人审批路由",
		"deliveryClass": "interaction",
		"sources":       []map[string]any{{"sourceKind": "session", "sourceRef": sessionID, "emitterMode": "lifecycle"}},
		"targets":       []map[string]any{{"targetKind": "in_app", "targetId": "project_editors"}},
	}, 201)

	// 5. Editor (Approver B) wins the first-valid-wins race with idempotency key!
	won := scriptRequest(t, editor, "POST", "/api/v1/messages/interactions/"+intrID+"/respond", map[string]any{
		"optionId":       "allow_once",
		"idempotencyKey": "idem-b-1",
		"via":            "web",
	}, 200)
	if won["outcome"] != "won" || won["commandId"] == "" {
		t.Fatalf("expected won with commandId, got %+v", won)
	}

	// 6. Idempotent replay with same key returns cached won response cleanly.
	replay := scriptRequest(t, editor, "POST", "/api/v1/messages/interactions/"+intrID+"/respond", map[string]any{
		"optionId":       "allow_once",
		"idempotencyKey": "idem-b-1",
		"via":            "web",
	}, 200)
	if replay["replayed"] != true || replay["outcome"] != "won" {
		t.Fatalf("expected idempotent replay, got %+v", replay)
	}

	// 7. Owner (Approver A) attempts to deny afterwards -> 409 lost_race with authoritative resolution!
	lost := scriptRequest(t, owner, "POST", "/api/v1/messages/interactions/"+intrID+"/respond", map[string]any{
		"optionId": "deny",
	}, 409)
	if lost["outcome"] != "lost_race" {
		t.Fatalf("expected lost_race, got %+v", lost)
	}
	res := lost["interaction"].(map[string]any)["resolution"].(map[string]any)
	if res["optionId"] != "allow_once" {
		t.Fatalf("expected authoritative resolution allow_once, got %+v", res)
	}

	// 8. Second permission request resolved externally in terminal/runtime -> interaction converges to resolved!
	f.event(machine, node, sessionID, "approval-request-2", "permission_request", map[string]any{
		"requestId": "perm_req_2", "title": "Confirm from the terminal?",
		"options": []map[string]any{{"id": "allow_once", "name": "Allow", "kind": "allow_once"}},
	})
	openList := scriptRequest(t, owner, "GET", "/api/v1/messages/interactions?status=open", nil, 200)
	if len(openList["interactions"].([]any)) != 1 {
		t.Fatalf("expected 1 open interaction for perm_req_2, got %d", len(openList["interactions"].([]any)))
	}
	f.event(machine, node, sessionID, "approval-resolved-2", "permission_resolved", map[string]any{"requestId": "perm_req_2"})
	openAfter := scriptRequest(t, owner, "GET", "/api/v1/messages/interactions?status=open", nil, 200)
	if len(openAfter["interactions"].([]any)) != 0 {
		rawJSON, _ := json.Marshal(openAfter)
		t.Fatalf("expected 0 open interactions after runtime permission_resolved, got %s", string(rawJSON))
	}

	f.event(machine, node, sessionID, "approval-request-3", "permission_request", map[string]any{
		"requestId": "perm_req_3", "title": "Concurrent native approval?",
		"options": []map[string]any{{"id": "allow_once", "name": "Allow", "kind": "allow_once"}},
	})
	pending := scriptRequest(t, owner, "GET", "/api/v1/messages/interactions?status=open", nil, 200)["interactions"].([]any)
	path := "/api/v1/messages/interactions/" + pending[0].(map[string]any)["id"].(string) + "/respond"
	start := make(chan struct{})
	results := make(chan int, 2)
	for _, caller := range []*accountClient{owner, editor} {
		go func(c *accountClient) {
			<-start
			status, _ := c.withKey("POST", path, map[string]any{"optionId": "allow_once", "idempotencyKey": "concurrent"}, "race-"+c.userID)
			results <- status
		}(caller)
	}
	close(start)
	first, second := <-results, <-results
	if !(first == 200 && second == 409 || first == 409 && second == 200) {
		t.Fatalf("expected exactly one authoritative response: %d, %d", first, second)
	}

}
