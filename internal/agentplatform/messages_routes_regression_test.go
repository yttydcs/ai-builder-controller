package agentplatform

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestMessageCapabilitiesAndChannelSendHistory(t *testing.T) {
	f, owner, project, _, _ := nasMessages(t, false)
	var sends atomic.Int32
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		sends.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer hook.Close()
	channel := fixtureChannel(t, owner, project, map[string]any{}, false, true)
	path := "/api/v1/channels/" + channel["id"].(string)
	capabilities := channel["capabilities"].(map[string]any)
	if capabilities["send"] != false {
		t.Fatal(channel)
	}
	updated := scriptRequest(t, owner, "POST", path, map[string]any{
		"capabilities": capabilities, "config": map[string]any{"webhookUrl": hook.URL, "secret": "fixture-secret"},
	}, 200)["channel"].(map[string]any)
	if updated["capabilities"].(map[string]any)["send"] != true || updated["capabilityPreferences"] != nil {
		t.Fatal(updated)
	}
	scriptRequest(t, owner, "POST", path+"/test", map[string]string{"text": "first", "to": "recipient-a"}, 200)
	f.setClock(f.now().Add(time.Second))
	scriptRequest(t, owner, "POST", path+"/send", map[string]string{"text": "second", "to": "recipient-b"}, 200)
	result := scriptRequest(t, owner, "GET", path+"/sends?limit=1", nil, 200)["sends"].([]any)
	recent := result[0].(map[string]any)
	if sends.Load() != 2 || len(result) != 1 || recent["channelId"] != channel["id"] || recent["recipientRef"] != "recipient-b" ||
		recent["status"] != "succeeded" || recent["op"] != "send" || recent["contentVersion"] != float64(1) {
		t.Fatal(result)
	}
	viewer := newAccount(f, "history-viewer@example.test", "register", owner.invite(project, "viewer", ""))
	scriptRequest(t, viewer, "GET", path+"/sends", nil, 200)
	outside := newAccount(f, "history-outsider@example.test", "register", owner.invite(owner.project("Other"), "viewer", ""))
	scriptRequest(t, outside, "GET", path+"/sends", nil, 404)
	updated = scriptRequest(t, owner, "POST", path, map[string]any{
		"capabilityPreferences": map[string]bool{"send": false},
	}, 200)["channel"].(map[string]any)
	if updated["capabilities"].(map[string]any)["send"] != false || updated["capabilityPreferences"].(map[string]any)["send"] != false {
		t.Fatal(updated)
	}
	scriptRequest(t, owner, "POST", path, map[string]any{"capabilities": map[string]bool{"send": true}}, 200)
	updated = scriptRequest(t, owner, "GET", path, nil, 200)["channel"].(map[string]any)
	if updated["capabilities"].(map[string]any)["send"] != false {
		t.Fatal("echoing a capability overwrote a preference")
	}
}

func TestMessageRouteAssetDeletionAndVersionedTargetReuse(t *testing.T) {
	f, owner, project, _, _ := nasMessages(t, false)
	a, b := fixtureSource(t, owner, project, "First source"), fixtureSource(t, owner, project, "Second source")
	config := map[string]any{"webhookUrl": "http://127.0.0.1:1/unused"}
	x := fixtureChannel(t, owner, project, config, false, true)["id"].(string)
	y := fixtureChannel(t, owner, project, config, false, true)["id"].(string)
	srcs := []map[string]string{{"sourceKind": "event_source", "sourceRef": a}, {"sourceKind": "event_source", "sourceRef": b}}
	targets := []map[string]string{{"targetKind": "channel", "targetId": x}, {"targetKind": "channel", "targetId": y}}
	input := map[string]any{"projectId": project, "name": "Branches", "sources": srcs, "targets": targets}
	path := "/api/v1/messages/routes"
	for _, bad := range []map[string]any{{"consumeMode": "all"}, {"onTimeout": "deny"}, {"maxConcurrency": 1}} {
		input["policy"] = bad
		scriptRequest(t, owner, "POST", path, input, 400)
	}
	delete(input, "policy")
	route := scriptRequest(t, owner, "POST", path, input, 201)["route"].(map[string]any)
	path += "/" + route["id"].(string)
	scriptRequest(t, owner, "POST", path, map[string]any{"policy": map[string]int{"maxConcurrency": 2}}, 400)
	ids := map[string]string{}
	for _, v := range route["targets"].([]any) {
		m := v.(map[string]any)
		ids[m["targetId"].(string)] = m["id"].(string)
	}
	for _, src := range []string{a, b} {
		scriptRequest(t, owner, "POST", "/api/v1/event-sources/"+src+"/emit", map[string]any{"summary": "Queued"}, 201)
	}
	targets[0]["id"] = ids[x]
	targets[0]["messageTemplate"] = "Updated {{summary}}"
	updated := scriptRequest(t, owner, "POST", path, map[string]any{"expectedVersion": route["version"], "targets": targets}, 200)["route"].(map[string]any)
	for _, v := range updated["targets"].([]any) {
		m := v.(map[string]any)
		if ids[m["targetId"].(string)] != m["id"] {
			t.Fatal("updating a target replaced its identity")
		}
	}
	scriptRequest(t, owner, "POST", path, map[string]any{"expectedVersion": route["version"], "name": "stale"}, 409)
	scriptRequest(t, owner, "POST", "/api/v1/channels/"+x+"/delete", nil, 200)
	scriptRequest(t, owner, "POST", "/api/v1/event-sources/"+a+"/delete", nil, 200)
	scriptRequest(t, owner, "GET", "/api/v1/event-sources/"+a, nil, 404)
	remaining := scriptRequest(t, owner, "GET", path, nil, 200)["route"].(map[string]any)
	if len(remaining["sources"].([]any)) != 1 || len(remaining["targets"].([]any)) != 1 ||
		remaining["targets"].([]any)[0].(map[string]any)["id"] != ids[y] {
		t.Fatal(remaining)
	}
	ctx := context.Background()
	var failed, pending int
	if err := f.server.messages.pg.QueryRow(ctx, `SELECT count(*) FILTER(WHERE status='failed'), count(*) FILTER(WHERE status='pending')
 FROM aib_event_deliveries WHERE route_id=$1`, route["id"]).Scan(&failed, &pending); err != nil || failed != 3 || pending != 1 {
		t.Fatalf("affected deliveries: failed=%d pending=%d err=%v", failed, pending, err)
	}
	if f.server.messages.hasActiveConsumer("event_source", a, project, owner.userID, "test") ||
		!f.server.messages.hasActiveConsumer("event_source", b, project, owner.userID, "test") {
		t.Fatal("deletion did not refresh the consumer snapshot")
	}
}

func TestMessageConsumerIndexPrecisionLegacyAndRefreshRecovery(t *testing.T) {
	f, owner, project, machine, node := nasMessages(t, false)
	sess := fixtureSession(t, owner, project, machine)
	ctx := context.Background()
	d := f.server.messages
	route := scriptRequest(t, owner, "POST", "/api/v1/messages/routes", map[string]any{
		"projectId": project, "name": "Only approvals", "deliveryClass": "interaction",
		"sources": []map[string]any{{"sourceKind": "session", "sourceRef": sess, "eventTypes": []string{"session.permission.requested"}}},
		"targets": []map[string]any{{"targetKind": "in_app", "targetId": "project_editors"}},
	}, 201)["route"].(map[string]any)
	if d.hasActiveConsumer("session", sess, project, owner.userID, "session.turn.completed") ||
		!d.hasActiveConsumer("session", sess, project, owner.userID, "session.permission.requested") {
		t.Fatal("route event type was ignored")
	}
	f.event(machine, node, sess, "indexed-start", "status", map[string]any{"status": "running"})
	f.event(machine, node, sess, "indexed-end", "status", map[string]any{"status": "idle"})
	if entries := f.server.store.state.Sessions[sess].MessageOutbox; len(entries) != 0 {
		t.Fatal("unobserved lifecycle was written to the outbox")
	}

	scriptRequest(t, owner, "POST", "/api/v1/messages/routes", map[string]any{
		"name": "Personal sessions", "sources": []map[string]string{{"sourceKind": "project_sessions"}},
		"targets": []map[string]string{{"targetKind": "in_app", "targetId": owner.userID}},
	}, 201)
	if !d.hasActiveConsumer("session", "other-session", "", owner.userID, "agent.report") ||
		d.hasActiveConsumer("session", "outside-session", "", "user_outside", "agent.report") {
		t.Fatal("personal project_sessions binding crossed owners")
	}
	var source EventSource
	if err := pgx.BeginFunc(ctx, d.pg, func(tx pgx.Tx) error {
		var err error
		source, err = ensureAssetMessageSource(ctx, tx, "project", project, owner.userID, "session", sess, "System session", "lifecycle", f.now())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	channel := fixtureChannel(t, owner, project, map[string]any{"webhookUrl": "http://127.0.0.1:1"}, false, true)["id"].(string)
	sub := fixtureSubscription(t, owner, source.ID, "channel", channel, nil)
	if !d.hasActiveConsumer("session", sess, project, owner.userID, "session.turn.completed") {
		t.Fatal("legacy system subscription did not activate its origin")
	}
	if _, err := d.pg.Exec(ctx, "UPDATE aib_event_subscriptions SET enabled=false WHERE id=$1", sub); err != nil {
		t.Fatal(err)
	}
	if _, err := d.pg.Exec(ctx, "UPDATE aib_message_routes SET enabled=false WHERE id=$1", route["id"]); err != nil {
		t.Fatal(err)
	}
	stale, cancel := context.WithCancel(ctx)
	cancel()
	d.refreshConsumerIndexAfterWrite(stale)
	if !d.indexDirty.Load() {
		t.Fatal("failed refresh was lost")
	}
	workerCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.server.runSessionOutbox(workerCtx)
	}()
	defer func() { stop(); <-done }()
	deadline := time.Now().Add(5 * time.Second)
	for d.hasActiveConsumer("session", sess, project, owner.userID, "session.permission.requested") {
		if time.Now().After(deadline) {
			t.Fatal("worker did not retry the consumer refresh")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestMessageRouteRawPayloadColumnCompatibility(t *testing.T) {
	f, owner, project, _, _ := nasMessages(t, true)
	ctx := context.Background()
	table := tableTestRequest(t, owner, "POST", "/api/v1/tables", map[string]any{
		"projectId": project, "name": "Payloads", "columns": []tableColumnInput{testTableColumn("Raw", "json")},
	}, 201)["table"].(map[string]any)["id"].(string)
	loaded, err := loadTableWithColumns(ctx, f.server.tables.pg, table, false)
	if err != nil {
		t.Fatal(err)
	}
	col := ""
	for _, c := range loaded.Columns {
		if c.Name == "Raw" {
			col = c.ID
		}
	}
	if col == "" {
		t.Fatal("fixture has no Raw column")
	}
	for _, shape := range []string{"nested", "top-level"} {
		source := fixtureSource(t, owner, project, shape)
		target := map[string]any{"targetKind": "table", "targetId": table}
		if shape == "nested" {
			target["targetConfig"] = map[string]string{"rawPayloadColId": col}
		} else {
			target["rawPayloadColId"] = col
		}
		scriptRequest(t, owner, "POST", "/api/v1/messages/routes", map[string]any{
			"projectId": project, "name": shape, "policy": map[string]int{"maxConcurrency": 0},
			"sources": []map[string]string{{"sourceKind": "event_source", "sourceRef": source}}, "targets": []map[string]any{target},
		}, 201)
		event := scriptRequest(t, owner, "POST", "/api/v1/event-sources/"+source+"/emit", map[string]any{
			"summary": "Write raw payload for " + shape, "payload": map[string]string{"shape": shape},
		}, 201)["event"].(map[string]any)

		if !fixtureDeliver(t, f) {
			t.Fatalf("%s payload delivery not queued", shape)
		}
		var status, lastError string
		if err := f.server.messages.pg.QueryRow(ctx, "SELECT status,last_error FROM aib_event_deliveries WHERE event_id=$1", event["id"]).Scan(&status, &lastError); err != nil || status != "succeeded" {
			t.Fatalf("%s raw payload delivery: status=%s error=%s query error=%v", shape, status, lastError, err)
		}
		var rows int
		if err := f.server.tables.pg.QueryRow(ctx, `SELECT count(*) FROM aib_data_rows
 WHERE table_id=$1 AND cells->$2::text->>'shape'=$3`, table, col, shape).Scan(&rows); err != nil || rows != 1 {
			t.Fatalf("%s raw payload wrote %d rows: %v", shape, rows, err)
		}
	}
}

func TestMessageRetiredSourcesAndChannelsKeepAuditHistory(t *testing.T) {
	f, owner, project, _, _ := nasMessages(t, false)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer hook.Close()
	source := fixtureSource(t, owner, project, "Audit source")
	channel := fixtureChannel(t, owner, project, map[string]any{"webhookUrl": hook.URL, "secret": "fixture-key"}, true, true)["id"].(string)
	sourcePath, channelPath := "/api/v1/event-sources/"+source, "/api/v1/channels/"+channel
	fixtureSubscription(t, owner, source, "channel", channel, nil)
	emit := func(summary string) string {
		t.Helper()
		return scriptRequest(t, owner, "POST", sourcePath+"/emit", map[string]any{"summary": summary}, 201)["event"].(map[string]any)["id"].(string)
	}
	first := emit("Send and retain")
	if !fixtureDeliver(t, f) {
		t.Fatal("expected one outbound delivery")
	}
	pending := emit("Retire before delivery")
	tracePath := func(event string) string { return "/api/v1/messages/events/" + event + "/trace" }

	scriptRequest(t, owner, "POST", channelPath+"/delete", nil, 200)
	scriptRequest(t, owner, "POST", sourcePath+"/delete", nil, 200)
	scriptRequest(t, owner, "GET", channelPath, nil, 404)
	scriptRequest(t, owner, "GET", sourcePath, nil, 404)
	channels := scriptRequest(t, owner, "GET", "/api/v1/channels?projectId="+project, nil, 200)["channels"].([]any)
	if len(channels) != 0 {
		t.Fatal(channels)
	}
	var scrubbed bool
	if err := f.server.messages.pg.QueryRow(context.Background(), `SELECT deleted_at IS NOT NULL AND sealed_config IS NULL
 AND webhook_token_hash='' AND NOT enabled AND NOT inbound_enabled AND NOT outbound_enabled
 FROM aib_channels WHERE id=$1`, channel).Scan(&scrubbed); err != nil || !scrubbed {
		t.Fatalf("retired channel retained active settings: %v, %v", scrubbed, err)
	}
	history := scriptRequest(t, owner, "GET", channelPath+"/sends", nil, 200)["sends"].([]any)
	viewer := newAccount(f, "audit-viewer@example.test", "register", owner.invite(project, "viewer", ""))
	trace := scriptRequest(t, viewer, "GET", tracePath(first), nil, 200)
	audit := trace["sends"].([]any)
	if len(trace["events"].([]any)) != 1 || len(audit) != 1 || len(history) != 1 ||
		audit[0].(map[string]any)["id"] != history[0].(map[string]any)["id"] ||
		audit[0].(map[string]any)["channelId"] != channel || audit[0].(map[string]any)["status"] != "succeeded" {
		t.Fatalf("lost audit history: trace=%v sends=%v", trace, history)
	}
	trace = scriptRequest(t, viewer, "GET", tracePath(pending), nil, 200)
	deliveries := trace["deliveries"].([]any)
	if len(deliveries) != 1 || deliveries[0].(map[string]any)["status"] != "failed" || len(trace["sends"].([]any)) != 0 || fixtureDeliver(t, f) {
		t.Fatal(trace)
	}
	outside := newAccount(f, "audit-outsider@example.test", "register", owner.invite(owner.project("Other audit project"), "viewer", ""))
	scriptRequest(t, outside, "GET", tracePath(first), nil, 404)
	scriptRequest(t, outside, "GET", channelPath+"/sends", nil, 404)
}
