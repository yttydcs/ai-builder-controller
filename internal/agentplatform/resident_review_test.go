package agentplatform

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestResidentReviewSystemSharesAndDerivations(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 8)
	enableM1(f, machine, node, report)
	owner := newAccount(f, "system-share-review@example.test", "bootstrap", "")
	created := residentFixture(t, owner, map[string]any{"scope": "system", "name": "Supervisor", "machineId": machine, "cwd": "/work", "harnessId": "codex", "openSession": true})
	root := created["session"].(map[string]any)["id"].(string)
	f.server.store.mu.Lock()
	f.server.store.state.Sessions[root].Session.ResidentScope = "" // Legacy record relies on its slot.
	f.server.store.mu.Unlock()
	token := runtimeTokenFor(t, f, machine, node, root)
	status, result := f.request("POST", "/api/v1/runtime/sessions/start", token, f.key(), map[string]any{"harnessId": "codex", "prompt": "Inspect local state"})
	expect(t, status, 201, result)
	child := result["session"].(map[string]any)
	handoff := scriptRequest(t, owner, "POST", "/api/v1/sessions", map[string]any{"machineId": machine, "cwd": "/work",
		"harnessId": "codex", "title": "Handoff", "handoffFromSessionId": child["id"]}, 201)
	if child["residentScope"] != "system" || handoff["residentScope"] != "system" {
		t.Fatal("derived session lost system scope", child, handoff)
	}
	for _, id := range []string{root, child["id"].(string), handoff["id"].(string)} {
		for _, scope := range []string{"public", "project"} {
			got := scriptRequest(t, owner, "POST", "/api/v1/sessions/"+id+"/shares",
				map[string]any{"scope": scope, "contentMode": "live", "permission": "write", "permanent": true, "unlimitedViews": true}, 403)
			if errorCode(got) != "SYSTEM_SESSION_SHARE_FORBIDDEN" {
				t.Fatal(got)
			}
		}
	}

	ordinary, _ := f.open(machine, "/work")
	public := owner.createShare(ordinary, map[string]any{"scope": "public", "contentMode": "live", "permission": "write", "permanent": true, "unlimitedViews": true})
	body := map[string]any{"shareToken": public["shareToken"], "visitorId": "previous-visitor"}
	view := shareRequest(f, nil, "POST", "/api/v1/public-shares/open", body, "", 200)
	f.server.store.mu.Lock()
	f.server.store.state.Sessions[ordinary].Session.HandoffFromSessionID = root
	f.server.store.mu.Unlock()
	shareRequest(f, nil, "POST", "/api/v1/public-shares/open", body, "", 403)
	body["viewToken"] = view["viewToken"]
	shareRequest(f, nil, "POST", "/api/v1/public-shares/poll", body, "", 403)
	body["text"] = "Public message"
	shareRequest(f, nil, "POST", "/api/v1/public-shares/messages", body, "", 403)
}

func TestResidentReviewPausedLegacyIngestAndRevokedEnvelope(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 5)
	enableM1(f, machine, node, report)
	owner := newAccount(f, "paused-review@example.test", "bootstrap", "")
	project := owner.project("Paused inbox")
	scriptRequest(t, owner, "POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": machine, "cwd": "/work"}, 201)
	a := residentFixture(t, owner, map[string]any{"scope": "project", "projectId": project, "enabled": false, "name": "Paused",
		"machineId": machine, "cwd": "/work", "harnessId": "codex", "openSession": true})
	id := a["session"].(map[string]any)["id"].(string)
	slot := a["agent"].(map[string]any)["id"].(string)
	f.event(machine, node, id, "review-idle", "status", map[string]any{"status": "idle"})
	scriptRequest(t, owner, "POST", "/api/v1/projects/"+project+"/events/ingest", map[string]any{
		"kind": "connector", "source": "example.test", "summary": "Queued schedule", "dedupKey": "queued-review",
	}, 202)
	editor := newAccount(f, "paused-editor@example.test", "register", owner.invite(project, "editor", ""))
	f.server.store.mu.Lock()
	defer f.server.store.mu.Unlock()
	st := &f.server.store.state
	rec := st.Sessions[id]
	if rec.Session.Status != "idle" || len(rec.Inbox) != 1 {
		t.Fatal("legacy ingest woke a paused slot")
	}
	rec.Inbox = append(rec.Inbox, InboxEnvelope{Kind: "connector", EventID: "evt_review", AuthorizedBy: editor.userID,
		SourceScope: "project", ResidentAgentID: slot, Text: "Revoked route event"})
	delete(st.Projects[project].Members, editor.userID)
	st.ResidentAgents[slot].Enabled = true
	ok, err := f.server.pumpSessionInbox(st, rec)
	if err != nil || !ok || len(rec.Inbox) != 0 {
		t.Fatal(ok, err, rec.Inbox)
	}
	for _, c := range st.Commands {
		if c.Command.Type == "message" && strings.Contains(c.Command.Payload["text"].(string), "Revoked route event") {
			t.Fatal("a revoked route was included in the next turn")
		}
	}
}

func TestResidentReviewRolloverEpochRetiresCommands(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 6)
	enableM1(f, machine, node, report)
	owner := newAccount(f, "epoch-review@example.test", "bootstrap", "")
	a := residentFixture(t, owner, map[string]any{"scope": "personal", "name": "Epoch", "machineId": machine, "cwd": "/work", "harnessId": "codex", "openSession": true})
	id := a["session"].(map[string]any)["id"].(string)
	slot := a["agent"].(map[string]any)["id"].(string)
	f.event(machine, node, id, "epoch-ready", "status", map[string]any{"status": "idle"})
	scriptRequest(t, owner, "POST", "/api/v1/sessions/"+id+"/messages", map[string]any{"text": "Queued work"}, 202)
	path := residentAPI + "/" + slot + "/rollover"
	scriptRequest(t, owner, "POST", path, map[string]any{"expectedEpoch": 1}, 200)
	retry := scriptRequest(t, owner, "POST", path, map[string]any{"expectedEpoch": 1}, 409)
	if errorCode(retry) != "EPOCH_CHANGED" {
		t.Fatal(retry)
	}
	code, commands := f.request("GET", "/api/v1/machines/"+machine+"/commands", node, "", nil)
	expect(t, code, 200, commands)
	for _, item := range commands["commands"].([]any) {
		c := item.(map[string]any)
		if c["sessionId"] == id && (c["type"] == "open" || c["type"] == "message") {
			t.Fatal("old epoch command was returned", c)
		}
	}
}

func TestResidentReviewDevicePolicyAndCausalHealth(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 5)
	enableM1(f, machine, node, report)
	owner := newAccount(f, "device-policy-review@example.test", "bootstrap", "")
	project := owner.project("Device review")
	scriptRequest(t, owner, "POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": machine, "cwd": "/work"}, 201)
	device := createPrivateProfile(t, owner, "device-resources", "device", map[string]any{"name": "API fixture", "type": "http", "endpoint": "https://device.example.test"})
	a := residentFixture(t, owner, map[string]any{"scope": "project", "projectId": project, "name": "Guard", "machineId": machine, "cwd": "/work", "harnessId": "codex", "openSession": true,
		"boundDevices": []map[string]any{{"deviceId": device, "mode": "ask"}}})
	id := a["session"].(map[string]any)["id"].(string)
	token := runtimeTokenFor(t, f, machine, node, id)
	idx := messageConsumerIndex{}
	idx.add("personal", "device", device, "", owner.userID, []string{"device.connection.failed"})
	idx.add("project", "session", id, project, owner.userID, []string{"session.failed"})
	f.server.messages = &messageStore{}
	f.server.messages.consumers.Store(&idx)
	defer func() { f.server.messages = nil }()
	f.server.store.mu.Lock()
	st := &f.server.store.state
	st.Projects[project].BoundDevices = []ProjectDeviceBinding{{DeviceID: device, Mode: "allow"}}
	rec := st.Sessions[id]
	rec.AutoRootEventID, rec.AutoHopCount = "evt_review_root", 14
	rec.AutomationScopes = automationScopePointer([]string{"messages", "sessions"})
	f.server.store.mu.Unlock()
	status, got := f.request("GET", "/api/v1/runtime/devices", token, "", nil)
	expect(t, status, 200, got)
	if got["devices"].([]any)[0].(map[string]any)["mode"] != "ask" {
		t.Fatal(got)
	}
	status, got = f.request("POST", "/api/v1/runtime/devices/"+device+"/exec", token, "", map[string]any{"method": "POST", "path": "/health"})
	expect(t, status, 409, got)
	events := f.server.messages.healthEvents
	if len(events) != 1 || events[0].root != "evt_review_root" || events[0].hop != maxAutoHops || len(events[0].scopes) != 2 {
		t.Fatal("device failure lost its cause", events)
	}
	f.server.store.mu.Lock()
	defer f.server.store.mu.Unlock()
	rec = f.server.store.state.Sessions[id]
	if err := f.server.failPoolSession(rec, "Pool", "Unavailable"); err != nil {
		t.Fatal(err)
	}
	if err := f.server.systemEvent(rec, "error", "Second report", nil); err != nil {
		t.Fatal(err)
	}
	failures := 0
	for _, event := range rec.MessageOutbox {
		if event.Kind == "session.failed" {
			failures++
		}
	}
	if failures != 1 {
		t.Fatalf("failure lifecycle entries = %d", failures)
	}
}

func TestResidentReviewWorktreeCapability(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 4)
	enableM1(f, machine, node, report)
	st := &f.server.store.state
	rec := &sessionRecord{Session: Session{MachineID: machine, Cwd: "/work", Worktree: true}, WorktreeIfGit: true}
	for _, supported := range []bool{false, true, false} {
		report["worktreeIfGit"] = supported
		code, got := f.request("POST", "/api/v1/machines/"+machine+"/heartbeat", node, "", report)
		expect(t, code, 200, got)
		payload := map[string]any{}
		if err := f.server.worktreeOpenPayload(st, rec, payload); err != nil {
			t.Fatal(err)
		}
		if payload["worktree"] != true || (payload["worktreeIfGit"] == true) != supported {
			t.Fatal("worktree payload did not negotiate capability", supported, payload)
		}
	}
}
func TestNASResidentReviewFeishuLinkedIdentityAndCooldown(t *testing.T) {
	f, owner, project, machine, node := nasMessages(t, false)
	ctx := context.Background()
	a := residentFixture(t, owner, map[string]any{"scope": "project", "projectId": project, "name": "Thread agent",
		"machineId": machine, "cwd": "/work", "harnessId": "codex", "openSession": true})
	session := a["session"].(map[string]any)["id"].(string)
	slot := a["agent"].(map[string]any)["id"].(string)
	f.event(machine, node, session, "review-thread-busy", "status", map[string]any{"status": "running"})
	wire := scriptRequest(t, owner, "POST", "/api/v1/channels", map[string]any{"name": "Feishu fixture", "provider": "feishu", "projectId": project,
		"inboundEnabled": true, "exclusiveInbound": true, "config": map[string]any{"appId": "cli_review", "appSecret": "fixture-secret", "streamMode": true}}, 201)["channel"].(map[string]any)
	ch := wire["id"].(string)
	db := f.server.messages.pg
	channel, err := loadMessageChannel(ctx, db, ch, false)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := f.server.channelConfiguration(channel)
	if err != nil {
		t.Fatal(err)
	}
	binding := scriptRequest(t, owner, "POST", "/api/v1/messages/identity-bindings", map[string]any{
		"provider": "feishu", "channelId": ch, "externalId": "ou_review",
	}, 201)["binding"].(map[string]any)["id"].(string)
	route := scriptRequest(t, owner, "POST", "/api/v1/messages/routes", map[string]any{"projectId": project, "name": "Conversation fixture",
		"deliveryClass": "conversation", "policy": map[string]any{"cooldownSeconds": 60},
		"sources": []map[string]any{{"sourceKind": "event_source", "sourceRef": channel.SourceID}},
		"targets": []map[string]any{{"targetKind": "resident_agent", "targetId": slot}},
	}, 201)["route"].(map[string]any)
	target := route["targets"].([]any)[0].(map[string]any)["id"].(string)
	if _, err = db.Exec(ctx, `INSERT INTO aib_conversation_links(channel_id,thread_key,session_id,app_id,created_at,route_target_id)
 VALUES($1,'om_root_review',$2,'cli_review',$3,$4)`, ch, session, f.now(), target); err != nil {
		t.Fatal(err)
	}

	receive := func(key string) PlatformEvent {
		t.Helper()
		e, _, err := f.server.receiveChannelEvent(ctx, channel, cfg, eventEmitInput{
			EventType: "im.message.receive_v1", DedupKey: key, Summary: "Thread reply", Sender: "ou_review", feishuAppID: cfg.AppID,
			feishuStreamAuthenticated: true, conversationKeys: []string{"om_root_review"},
		}, "ou_review", nil)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	first, second := receive("om_review_1"), receive("om_review_2")
	var count int
	if err := db.QueryRow(ctx, "SELECT count(*) FROM aib_event_deliveries WHERE event_id=$1 AND ingress_app_id='cli_review' AND ingress_ws_verified AND route_target_id=$2", first.ID, target).Scan(&count); err != nil || count != 1 {
		t.Fatal("trusted route delivery missing or duplicated", count, err)
	}
	if err := db.QueryRow(ctx, "SELECT count(*) FROM aib_event_deliveries WHERE event_id=$1", second.ID).Scan(&count); err != nil || count != 0 {
		t.Fatal("linked thread bypassed cooldown", count, err)
	}
	if !fixtureDeliver(t, f) {
		t.Fatal("no delivery")
	}
	f.server.store.mu.Lock()
	inbox := f.server.store.state.Sessions[session].Inbox
	f.server.store.mu.Unlock()
	if len(inbox) != 1 || inbox[0].Kind != "user" || inbox[0].SenderUserID != owner.userID || inbox[0].AuthorizedBy != owner.userID ||
		inboxExternalIdentity(inbox[0]) != [3]string{"feishu", "cli_review", "ou_review"} {
		t.Fatal("linked reply lost identity", inbox)
	}
	scriptRequest(t, owner, "POST", "/api/v1/messages/identity-bindings/"+binding+"/delete", nil, 200)
	f.event(machine, node, session, "review-thread-idle", "status", map[string]any{"status": "idle"})
	assertResidentInboxDiscarded(t, f, session)
	f.advance(time.Minute)
	scriptRequest(t, owner, "PATCH", residentAPI+"/"+slot, map[string]any{"enabled": false}, 200)
	third := receive("om_review_3")
	if !fixtureDeliver(t, f) {
		t.Fatal("no paused-target receipt")
	}
	var status string
	if err := db.QueryRow(ctx, "SELECT status FROM aib_event_deliveries WHERE event_id=$1", third.ID).Scan(&status); err != nil || status != "skipped" {
		t.Fatal(status, err)
	}
}

func TestNASResidentReviewSystemAssetsAndDeliveryFilters(t *testing.T) {
	f, owner, project, machine, node := nasMessages(t, true)
	f.server.tables.messageRowsChanged = f.server.emitTableMessageChange
	d := f.server.tables
	var stop context.CancelFunc
	d.patchCtx, stop = context.WithCancel(context.Background())
	t.Cleanup(func() { stop(); d.patchWorkers.Wait() })
	systemSession := residentFixture(t, owner, map[string]any{"scope": "system", "name": "Platform approvals", "openSession": true,
		"machineId": machine, "cwd": "/work", "harnessId": "codex"})["session"].(map[string]any)["id"].(string)
	for _, sess := range []string{systemSession, fixtureSession(t, owner, project, machine)} {
		scriptRequest(t, owner, "POST", "/api/v1/sessions/"+sess+"/messages/emit", map[string]any{
			"eventType": "agent.question", "title": "Question", "summary": "Review work",
		}, 201)
	}
	for _, query := range []struct {
		suffix string
		count  float64
	}{{"", 2}, {"?scope=system", 1}, {"?scope=personal", 0}, {"?scope=project", 1}, {"?scope=project&projectId=" + project, 1}} {
		got := scriptRequest(t, owner, "GET", "/api/v1/messages/interactions"+query.suffix, nil, 200)
		if got["openCount"] != query.count || len(got["interactions"].([]any)) != int(query.count) {
			t.Fatal(query, got)
		}
	}
	table := tableTestRequest(t, owner, "POST", "/api/v1/tables", map[string]any{"scope": "system", "name": "Review rows",
		"columns": []tableColumnInput{testTableColumn("Status", "text")}}, 201)["table"].(map[string]any)["id"].(string)
	tablePath := "/api/v1/tables/" + table
	script := newScriptFixture(t, owner, map[string]any{"scope": "system", "machineId": machine})
	scriptPath := "/api/v1/scripts/" + script
	viewer := newAccount(f, "system-assets-viewer@example.test", "register", owner.invite(project, "viewer", ""))
	for _, test := range []struct {
		method, path string
		body         any
	}{
		{"GET", "/api/v1/scripts?scope=system", nil},
		{"GET", "/api/v1/tables?scope=system", nil},
		{"GET", scriptPath, nil},
		{"GET", tablePath, nil},
		{"POST", "/api/v1/scripts", map[string]any{"scope": "system"}},
		{"POST", "/api/v1/tables", map[string]any{"scope": "system", "name": "Denied"}},
		{"POST", scriptPath, map[string]any{"name": "Denied"}},
		{"POST", tablePath, map[string]any{"name": "Denied"}},
		{"POST", scriptPath + "/run", nil},
		{"POST", scriptPath + "/delete", nil},
		{"POST", tablePath + "/delete", nil},
	} {
		got := scriptRequest(t, viewer, test.method, test.path, test.body, 403)
		if errorCode(got) != "SITE_ADMIN_REQUIRED" {
			t.Fatal(test.path, got)
		}
	}
	for _, asset := range []struct{ path, key, id string }{
		{"/api/v1/scripts", "scripts", script}, {"/api/v1/tables", "tables", table},
	} {
		if got := scriptRequest(t, owner, "GET", asset.path, nil, 200)[asset.key].([]any); len(got) != 0 {
			t.Fatal("personal list exposed system assets", got)
		}
		got := scriptRequest(t, owner, "GET", asset.path+"?scope=system", nil, 200)[asset.key].([]any)
		if len(got) != 1 || got[0].(map[string]any)["id"] != asset.id {
			t.Fatal("system asset missing from list", got)
		}
	}
	scriptRequest(t, owner, "GET", scriptPath, nil, 200)
	tableTestRequest(t, owner, "GET", tablePath, nil, 200)
	scriptRequest(t, owner, "POST", scriptPath, map[string]any{"name": "System runner"}, 200)
	tableTestRequest(t, owner, "POST", tablePath, map[string]any{"name": "System input rows"}, 200)
	manual := scriptRunFixture(t, owner, script)
	batchCompleteFixtureScript(t, f, machine, node, manual, "succeeded", "manual system run")
	got := scriptRequest(t, owner, "GET", "/api/v1/script-runs?scope=system", nil, 200)["runs"].([]any)
	if len(got) != 1 || got[0].(map[string]any)["id"] != manual || got[0].(map[string]any)["scope"] != "system" {
		t.Fatal("manual system run missing from system history", got)
	}
	if got := scriptRequest(t, owner, "GET", "/api/v1/script-runs", nil, 200)["runs"].([]any); len(got) != 0 {
		t.Fatal("system run leaked into personal history", got)
	}
	scriptRequest(t, viewer, "GET", "/api/v1/script-runs/"+manual+"/logs", nil, 403)

	row := tableTestRequest(t, owner, "POST", tablePath+"/rows/append", map[string]any{
		"rows": []map[string]any{{"Title": "Batch input"}},
	}, 200)["rowIds"].([]any)[0].(string)
	batch := scriptRequest(t, owner, "POST", batchTestPath, map[string]any{"scope": "system", "name": "System snapshot",
		"sourceKind": "table_view", "sourceRef": table, "targetKind": "script", "targetId": script}, 201)["run"].(map[string]any)["id"].(string)
	advanceBatchFixture(t, f, true)
	batchCompleteFixtureScript(t, f, machine, node, batchScriptID(t, f, batch, row), "succeeded", "system batch run")
	advanceBatchFixture(t, f, true)
	advanceBatchFixture(t, f, true)
	completed := scriptRequest(t, owner, "GET", batchTestPath+"/"+batch, nil, 200)["run"].(map[string]any)
	if completed["status"] != "completed" || completed["succeededItems"] != float64(1) {
		t.Fatal(completed)
	}
	route := scriptRequest(t, owner, "POST", "/api/v1/messages/routes", map[string]any{"scope": "system", "name": "System table to script",
		"sources": []map[string]any{{"sourceKind": "table", "sourceRef": table, "emitterMode": "change"}},
		"targets": []map[string]any{{"targetKind": "script", "targetId": script}}}, 201)["route"].(map[string]any)["id"].(string)
	tableTestRequest(t, owner, "POST", tablePath+"/rows/patch", map[string]any{
		"patches": []map[string]any{{"rowId": row, "cells": map[string]any{"Title": "Routed change"}}},
	}, 200)
	if !fixtureDeliver(t, f) {
		t.Fatal("system table change did not produce a delivery")
	}
	var routedRun, deliveryStatus string
	err := f.server.messages.pg.QueryRow(context.Background(),
		"SELECT result_ref,status FROM aib_event_deliveries WHERE route_id=$1", route).Scan(&routedRun, &deliveryStatus)
	if err != nil || deliveryStatus != "succeeded" || routedRun == "" {
		t.Fatal(routedRun, deliveryStatus, err)
	}
	batchCompleteFixtureScript(t, f, machine, node, routedRun, "succeeded", "system routed run")
	for _, scope := range []string{"personal", "system", "project"} {
		p := ""
		if scope == "project" {
			p = project
		}
		source := scriptRequest(t, owner, "POST", "/api/v1/event-sources", map[string]any{"scope": scope, "projectId": p, "name": "Source " + scope}, 201)["source"].(map[string]any)["id"].(string)
		target := systemSession
		if scope != "system" {
			target = fixtureSession(t, owner, p, machine)
		}
		scriptRequest(t, owner, "POST", "/api/v1/messages/routes", map[string]any{"scope": scope, "projectId": p, "name": "Route " + scope,
			"sources": []map[string]any{{"sourceKind": "event_source", "sourceRef": source}},
			"targets": []map[string]any{{"targetKind": "session", "targetId": target}}}, 201)
		scriptRequest(t, owner, "POST", "/api/v1/event-sources/"+source+"/emit", map[string]any{"summary": scope}, 201)
	}
	for _, query := range []string{"scope=personal", "scope=system", "scope=project", "projectId=" + project} {
		got := scriptRequest(t, owner, "GET", "/api/v1/event-deliveries?"+query, nil, 200)
		want := 1
		if query == "scope=system" {
			want = 2 // Includes the earlier system table route.
		}
		if len(got["deliveries"].([]any)) != want {
			t.Fatal(query, got)
		}
	}
	scriptRequest(t, owner, "POST", "/api/v1/messages/routes/"+route+"/delete", nil, 200)
	scriptRequest(t, owner, "POST", scriptPath+"/delete", map[string]any{}, 200)
	tableTestRequest(t, owner, "POST", tablePath+"/delete", map[string]any{}, 200)
	scriptRequest(t, owner, "GET", scriptPath, nil, 404)
	tableTestRequest(t, owner, "GET", tablePath, nil, 404)
}

func TestNASResidentReviewProjectionAndHistoricalCooldown(t *testing.T) {
	f, owner, project, machine, _ := nasMessages(t, false)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	db := f.server.messages.pg
	a := residentFixture(t, owner, map[string]any{"scope": "project", "projectId": project, "name": "Projection",
		"machineId": machine, "cwd": "/work", "harnessId": "codex", "openSession": true})
	id := a["session"].(map[string]any)["id"].(string)
	slot := a["agent"].(map[string]any)["id"].(string)
	channel := fixtureChannel(t, owner, project, map[string]any{"secret": "fixture"}, true, false)["id"].(string)
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := db.Exec(ctx, "INSERT INTO aib_conversation_links(channel_id,thread_key,session_id,app_id,created_at) VALUES($1,'thread_review',$2,'app_review',$3)", channel, id, f.now()); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, "SELECT session_id FROM aib_conversation_links WHERE channel_id=$1 FOR UPDATE", channel); err != nil {
		t.Fatal(err)
	}
	res := scriptRequest(t, owner, "POST", residentAPI+"/"+slot+"/rollover", map[string]any{"expectedEpoch": 1}, 200)
	newID := res["session"].(map[string]any)["id"].(string)
	projection := make(chan error, 1)
	go func() { projection <- f.server.flushSessionOutbox(ctx) }()
	// With the SQL row still locked, a resident read must acquire state.
	available := make(chan struct{})
	go func() {
		f.server.store.mu.Lock()
		f.server.store.mu.Unlock()
		close(available)
	}()
	select {
	case <-available:
	case <-time.After(time.Second):
		t.Fatal("PostgreSQL projection blocked the state lock")
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-projection; err != nil {
		t.Fatal(err)
	}
	var linked string
	if err := db.QueryRow(ctx, "SELECT session_id FROM aib_conversation_links WHERE channel_id=$1", channel).Scan(&linked); err != nil || linked != newID {
		t.Fatal(linked, err)
	}

	route := scriptRequest(t, owner, "POST", "/api/v1/messages/routes", map[string]any{"projectId": project, "name": "Historic events",
		"policy": map[string]any{"cooldownSeconds": 30}, "sources": []map[string]any{{"sourceKind": "session", "sourceRef": newID}},
		"targets": []map[string]any{{"targetKind": "resident_agent", "targetId": slot}}}, 201)["route"].(map[string]any)["id"].(string)
	f.server.store.mu.Lock()
	rec := f.server.store.state.Sessions[newID]
	rec.MessageOutbox = []SessionMessageOutbox{
		{Kind: "session.turn.completed", Key: "first-historical", CreatedAt: f.now().Add(-2 * time.Hour)},
		{Kind: "session.turn.completed", Key: "second-historical", CreatedAt: f.now().Add(-time.Hour)},
	}
	f.server.store.mu.Unlock()
	if err := f.server.flushSessionOutbox(ctx); err != nil {
		t.Fatal(err)
	}
	var deliveries int
	if err := db.QueryRow(ctx, "SELECT count(*) FROM aib_event_deliveries WHERE route_id=$1 AND created_at=$2", route, f.now()).Scan(&deliveries); err != nil || deliveries != 1 {
		t.Fatal("historical events bypassed the enqueue clock", deliveries, err)
	}
}
func TestNASResidentReviewRetractedCrossScopeInbox(t *testing.T) {
	f, owner, project, machine, node := nasMessages(t, false)
	ctx := context.Background()
	created := residentFixture(t, owner, map[string]any{"scope": "project", "projectId": project, "name": "Cross-scope target",
		"machineId": machine, "cwd": "/work", "harnessId": "codex", "openSession": true})
	session := created["session"].(map[string]any)["id"].(string)
	slot := created["agent"].(map[string]any)["id"].(string)
	source := scriptRequest(t, owner, "POST", "/api/v1/event-sources", map[string]any{"scope": "system", "name": "Retractable source"}, 201)["source"].(map[string]any)["id"].(string)
	scriptRequest(t, owner, "POST", "/api/v1/messages/routes", map[string]any{"scope": "system", "name": "Cross-scope route",
		"sources": []map[string]any{{"sourceKind": "event_source", "sourceRef": source}},
		"targets": []map[string]any{{"targetKind": "resident_agent", "targetId": slot}}}, 201)
	f.event(machine, node, session, "cross-scope-review-running", "status", map[string]any{"status": "running"})
	scriptRequest(t, owner, "POST", "/api/v1/event-sources/"+source+"/emit", map[string]any{"summary": "Retractable incident"}, 201)
	if !fixtureDeliver(t, f) {
		t.Fatal("expected a queued delivery")
	}
	f.server.store.mu.Lock()
	inbox := f.server.store.state.Sessions[session].Inbox
	f.server.store.mu.Unlock()
	if len(inbox) != 1 || inbox[0].EventID == "" || inbox[0].SourceScope != "system" || len(inbox[0].References) != 0 {
		t.Fatal("wrong cross-scope event receipt", inbox)
	}
	scriptRequest(t, owner, "POST", "/api/v1/event-sources/"+source+"/delete", map[string]any{}, 200)
	f.event(machine, node, session, "cross-scope-review-idle", "status", map[string]any{"status": "idle"})
	if err := f.server.flushSessionOutbox(ctx); err != nil {
		t.Fatal(err)
	}
	f.server.store.mu.Lock()
	defer f.server.store.mu.Unlock()
	rec := f.server.store.state.Sessions[session]
	if len(rec.Inbox) != 0 || rec.Session.Status != "idle" {
		t.Fatal("retracted event remained queued or woke resident", rec.Session.Status, rec.Inbox)
	}
}

func TestResidentReviewSystemNativeResume(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 8)
	enableM1(f, machine, node, report)
	admin := newAccount(f, "system-resume-review@example.test", "bootstrap", "")
	project := admin.project("Ordinary project")
	scriptRequest(t, admin, "POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": machine, "cwd": "/work"}, 201)
	member := newAccount(f, "system-resume-member@example.test", "register", admin.invite(project, "editor", ""))
	system := residentFixture(t, admin, map[string]any{"scope": "system", "name": "System history",
		"machineId": machine, "cwd": "/work", "harnessId": "codex", "openSession": true})["session"].(map[string]any)["id"].(string)
	ordinary := fixtureSession(t, admin, "", machine)
	f.event(machine, node, ordinary, "native-review-ordinary", "native_session", map[string]any{"nativeSessionId": "native-review"})
	f.server.store.mu.Lock()
	historical := &f.server.store.state.Sessions[system].Session
	historical.NativeSessionID, historical.ResidentScope, historical.HarnessID = "native-review", "", "other-harness"
	archived := f.now()
	historical.ArchivedAt, historical.Status = &archived, "closed"
	f.server.store.mu.Unlock()
	request := map[string]any{"machineId": machine, "cwd": "/work", "harnessId": "codex", "title": "Native restore", "resumeSessionId": "native-review"}
	if got := scriptRequest(t, member, "POST", "/api/v1/sessions", request, 403); errorCode(got) != "SYSTEM_SESSION_RESTRICTED" {
		t.Fatal(got)
	}
	request["projectId"] = project
	if got := scriptRequest(t, admin, "POST", "/api/v1/sessions", request, 403); errorCode(got) != "SYSTEM_SESSION_RESTRICTED" {
		t.Fatal(got)
	}
	delete(request, "projectId")
	resumed := scriptRequest(t, admin, "POST", "/api/v1/sessions", request, 201)
	if resumed["residentScope"] != "system" {
		t.Fatal(resumed)
	}
	id := resumed["id"].(string)
	if got := scriptRequest(t, admin, "POST", "/api/v1/sessions/"+id+"/shares", map[string]any{
		"scope": "public", "contentMode": "live", "permission": "read", "permanent": true, "unlimitedViews": true,
	}, 403); errorCode(got) != "SYSTEM_SESSION_SHARE_FORBIDDEN" {
		t.Fatal(got)
	}
}

func TestNASResidentReviewInvalidatedInboxBinding(t *testing.T) {
	f, owner, project, machine, node := nasMessages(t, false)
	session := fixtureSession(t, owner, project, machine)
	source := fixtureSource(t, owner, project, "Live source")
	for _, action := range []string{"disable route", "delete route", "delete subscription"} {
		f.event(machine, node, session, strings.ReplaceAll(action, " ", "-")+"-running", "status", map[string]any{"status": "running"})
		var path string
		change := map[string]any{}
		if action == "delete subscription" {
			sub := fixtureSubscription(t, owner, source, "session", session, nil)
			path = "/api/v1/event-subscriptions/" + sub + "/delete"
		} else {
			route := scriptRequest(t, owner, "POST", "/api/v1/messages/routes", map[string]any{"projectId": project, "name": "Revocable Inbox route",
				"sources": []map[string]any{{"sourceKind": "event_source", "sourceRef": source}},
				"targets": []map[string]any{{"targetKind": "session", "targetId": session}}}, 201)["route"].(map[string]any)["id"].(string)
			path = "/api/v1/messages/routes/" + route
			if action == "disable route" {
				change = map[string]any{"enabled": false}
			} else {
				path += "/delete"
			}
		}
		scriptRequest(t, owner, "POST", "/api/v1/event-sources/"+source+"/emit", map[string]any{"summary": action}, 201)
		if !fixtureDeliver(t, f) {
			t.Fatal("missing event delivery")
		}
		f.server.store.mu.Lock()
		pending := slices.Clone(f.server.store.state.Sessions[session].Inbox)
		f.server.store.mu.Unlock()
		if len(pending) != 1 || pending[0].AuthorizedBy != owner.userID || pending[0].EventID == "" ||
			(pending[0].RouteTargetID == "") == (pending[0].SubscriptionID == "") {
			t.Fatal("missing inbox binding provenance", pending)
		}
		if action == "disable route" {
			// An older envelope has no provenance to distinguish it from another binding.
			legacy := pending[0]
			legacy.ID, legacy.RouteID, legacy.RouteTargetID, legacy.AuthorizedBy = "env_legacy_review", "", "", ""
			f.server.store.mu.Lock()
			rec := f.server.store.state.Sessions[session]
			rec.Inbox = append(rec.Inbox, legacy)
			f.server.store.mu.Unlock()
		}
		scriptRequest(t, owner, "POST", path, change, 200)
		scriptRequest(t, owner, "GET", "/api/v1/event-sources/"+source, nil, 200)
		f.event(machine, node, session, strings.ReplaceAll(action, " ", "-")+"-idle", "status", map[string]any{"status": "idle"})
		assertResidentInboxDiscarded(t, f, session)
	}
}

func assertResidentInboxDiscarded(t *testing.T, f *fixture, session string) {
	t.Helper()
	if err := f.server.flushEventInbox(context.Background(), session); err != nil {
		t.Fatal(err)
	}
	f.server.store.mu.Lock()
	defer f.server.store.mu.Unlock()
	rec := f.server.store.state.Sessions[session]
	if len(rec.Inbox) != 0 || rec.Session.Status != "idle" {
		t.Fatal("revoked message remained queued or woke the session", rec.Session.Status, rec.Inbox)
	}
	for _, c := range f.server.store.state.Commands {
		if c.Command.SessionID == session && c.Command.Type == "message" {
			t.Fatal("a revoked inbox entry created a Node message", c.Command.ID)
		}
	}
}

func TestResidentReviewPreallocationUsesCurrentCause(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 8)
	enableM1(f, machine, node, report)
	owner := newAccount(f, "pool-cause-review@example.test", "bootstrap", "")
	project := owner.project("Pool cause project")
	scriptRequest(t, owner, "POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": machine, "cwd": "/work"}, 201)
	parent := fixtureSession(t, owner, project, machine)
	sleeper := fixtureSession(t, owner, project, machine)
	token := runtimeTokenFor(t, f, machine, node, parent)
	idx := messageConsumerIndex{}
	idx.add("project", "project_health", project, project, "", []string{"account_pool.exhausted", "session.failed"})
	f.server.messages = &messageStore{}
	f.server.messages.consumers.Store(&idx)
	defer func() { f.server.messages = nil }()
	f.server.store.mu.Lock()
	st := &f.server.store.state
	st.Machines[machine].Machine.AccountSync = true
	const poolID = "pool_review"
	f.server.resources.state.AccountPools[poolID] = AccountPool{ID: poolID, Name: "Unavailable pool", OwnerID: owner.userID, Provider: "codex"}
	st.Projects[project].Project.AccountPoolIDs = map[string]string{"codex": poolID}
	p := st.Sessions[parent]
	p.AutoRootEventID, p.AutoHopCount = "evt_parent_cause", 13
	p.AutomationScopes = automationScopePointer([]string{"sessions", "messages"})
	f.server.store.mu.Unlock()
	code, got := f.request("POST", "/api/v1/runtime/sessions/start", token, f.key(), map[string]any{
		"harnessId": "codex", "prompt": "Inspect account pool",
	})
	expect(t, code, 201, got)
	child := got["session"].(map[string]any)["id"].(string)
	assertCause := func(rec *sessionRecord, root string, hop int, scopes []string) {
		t.Helper()
		if rec.Session.Status != "error" {
			t.Fatal("pool fixture did not fail synchronously", rec.Session.Status)
		}
		failures := 0
		for _, lifecycle := range rec.MessageOutbox {
			if lifecycle.Kind == "session.failed" {
				failures++
				if lifecycle.RootEventID != root || lifecycle.HopCount != hop || !slices.Equal(lifecycle.AllowedScopes, scopes) {
					t.Fatal("failure lost turn cause", lifecycle)
				}
			}
		}
		if failures != 1 {
			t.Fatal("wanted one failure edge", rec.MessageOutbox)
		}
		events := f.server.messages.healthEvents
		event := events[len(events)-1]
		if event.eventType != "account_pool.exhausted" || event.root != root || event.hop != hop || !slices.Equal(event.scopes, scopes) {
			t.Fatal("account exhaustion lost turn cause", event)
		}
	}
	f.server.store.mu.Lock()
	defer f.server.store.mu.Unlock()
	st = &f.server.store.state
	assertCause(st.Sessions[child], "evt_parent_cause", 15, []string{"sessions", "messages"})
	rec := st.Sessions[sleeper]
	rec.Session.Status, rec.Session.NativeSessionID, rec.Hibernated = "closed", "native-pool-cause", true
	rec.AutoRootEventID, rec.AutoHopCount = "evt_previous_turn", 3
	rec.AutomationScopes = automationScopePointer([]string{"messages", "sessions"})
	rec.Inbox = []InboxEnvelope{{Kind: "connector", Text: "Handle incident", RootEventID: "evt_inbox_cause", AutoHop: 14,
		AutomationScopes: automationScopePointer([]string{"messages", "tables"})}}
	dispatched, err := f.server.pumpSessionInbox(st, rec)
	if err != nil || !dispatched || len(rec.Inbox) != 0 || len(f.server.messages.healthEvents) != 2 {
		t.Fatal(dispatched, err, rec.Inbox, f.server.messages.healthEvents)
	}
	assertCause(rec, "evt_inbox_cause", 15, []string{"messages"})

	p = st.Sessions[parent]
	p.Session.Status, p.Session.Capabilities.Prompt = "idle", false
	p.Inbox = []InboxEnvelope{{Kind: "connector", Text: "Deferred incident", RootEventID: "evt_deferred", AutoHop: 9,
		AutomationScopes: automationScopePointer([]string{"tables"})}}
	dispatched, err = f.server.pumpSessionInbox(st, p)
	if err != nil || dispatched || len(p.Inbox) != 1 || p.InboxError == "" ||
		p.AutoRootEventID != "evt_parent_cause" || p.AutoHopCount != 13 || !slices.Equal(sessionAutomationScopes(p), []string{"sessions", "messages"}) {
		t.Fatal("blocked inbox dispatch replaced the prior turn cause", dispatched, err, p.AutoRootEventID, p.AutoHopCount)
	}
}

func TestResidentReviewHealthWriteRetries(t *testing.T) {
	transient := &pgconn.PgError{Code: "57P03"}
	permanent := &pgconn.PgError{Code: "23503"}
	for _, tc := range []struct {
		name      string
		fail      error
		recover   bool
		wantCalls int
	}{
		{"recovers", transient, true, 2},
		{"bounded", transient, false, 3},
		{"permanent", permanent, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			err := retryHealthWrite(context.Background(), func(context.Context) error {
				calls++
				if tc.recover && calls == 2 {
					return nil
				}
				return tc.fail
			})
			want := tc.fail
			if tc.recover {
				want = nil
			}
			if calls != tc.wantCalls || err != want {
				t.Fatal(calls, err)
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	err := retryHealthWrite(ctx, func(context.Context) error {
		calls++
		cancel()
		return transient
	})
	if !errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatal(calls, err)
	}
}

func TestResidentReviewWatchPreservesAutomationScopesAcrossRollover(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 8)
	enableM1(f, machine, node, report)
	owner := newAccount(f, "watch-rollover@example.test", "bootstrap", "")
	project := owner.project("Watch rollover project")
	scriptRequest(t, owner, "POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": machine, "cwd": "/work"}, 201)

	created := scriptRequest(t, owner, "POST", "/api/v1/resident-agents", map[string]any{
		"scope": "project", "projectId": project, "name": "Ops Router", "roleKind": "router", "openSession": true,
	}, 201)
	agentID := created["agent"].(map[string]any)["id"].(string)
	epoch1Session := created["session"].(map[string]any)["id"].(string)
	epoch1Token := runtimeTokenFor(t, f, machine, node, epoch1Session)

	humanSession := fixtureSession(t, owner, project, machine)
	f.event(machine, node, humanSession, "human-running", "status", map[string]any{"status": "running"})

	f.server.store.mu.Lock()
	s1 := f.server.store.state.Sessions[epoch1Session]
	s1.AutomationScopes = automationScopePointer([]string{"sessions", "memory"})
	s1.AutoRootEventID, s1.AutoHopCount = "evt_watch_root", 4
	f.server.store.mu.Unlock()

	code, watchRes := f.request("POST", "/api/v1/runtime/sessions/"+humanSession+"/watch", epoch1Token, f.key(), map[string]any{})
	expect(t, code, 200, watchRes)

	rolled := scriptRequest(t, owner, "POST", "/api/v1/resident-agents/"+agentID+"/rollover", map[string]any{"expectedEpoch": 1}, 200)
	epoch2Session := rolled["session"].(map[string]any)["id"].(string)

	f.event(machine, node, humanSession, "human-idle", "status", map[string]any{"status": "idle"})
	f.event(machine, node, epoch2Session, "epoch2-idle", "status", map[string]any{"status": "idle"})

	f.server.store.mu.Lock()
	s2 := f.server.store.state.Sessions[epoch2Session]
	gotScopes := slices.Clone(sessionAutomationScopes(s2))
	gotRoot, gotHop := s2.AutoRootEventID, s2.AutoHopCount
	f.server.store.mu.Unlock()

	if !slices.Equal(gotScopes, []string{"sessions", "memory"}) || gotRoot != "evt_watch_root" || gotHop != 5 {
		t.Fatalf("expected automation scopes and root/hop preserved across rollover watch, got scopes=%v root=%q hop=%d", gotScopes, gotRoot, gotHop)
	}
}

func TestNASResidentReviewLazyOpenSeedsDefaultAutomationScopes(t *testing.T) {
	f, owner, project, machine, _ := nasMessages(t, false)
	created := scriptRequest(t, owner, "POST", "/api/v1/resident-agents", map[string]any{
		"scope": "project", "projectId": project, "name": "Lazy Healer", "roleKind": "healer", "machineId": machine, "openSession": false,
	}, 201)
	agentID := created["agent"].(map[string]any)["id"].(string)
	source := fixtureSource(t, owner, project, "Lazy open source")
	scriptRequest(t, owner, "POST", "/api/v1/messages/routes", map[string]any{
		"projectId": project, "name": "Lazy resident route",
		"sources": []map[string]any{{"sourceKind": "event_source", "sourceRef": source}},
		"targets": []map[string]any{{"targetKind": "resident_agent", "targetId": agentID}},
	}, 201)
	emitted := scriptRequest(t, owner, "POST", "/api/v1/event-sources/"+source+"/emit", map[string]any{"summary": "lazy open check"}, 201)
	eventID := emitted["event"].(map[string]any)["id"].(string)
	if !fixtureDeliver(t, f) {
		t.Fatal("missing lazy open event delivery")
	}

	f.server.store.mu.Lock()
	activeID := f.server.store.state.ResidentAgents[agentID].ActiveSessionID
	rec := f.server.store.state.Sessions[activeID]
	hasScopes := rec != nil && rec.AutomationScopes != nil
	gotScopes := slices.Clone(sessionAutomationScopes(rec))
	gotRoot, gotHop := "", 0
	if rec != nil {
		gotRoot, gotHop = rec.AutoRootEventID, rec.AutoHopCount
	}
	f.server.store.mu.Unlock()

	wantScopes := []string{"memory", "files", "tables", "messages", "scripts", "sessions"}
	if !hasScopes || !slices.Equal(gotScopes, wantScopes) || gotRoot != eventID || gotHop != 0 {
		t.Fatalf("expected lazy-opened resident session seeded with default automation scopes and event cause, got hasScopes=%v scopes=%v root=%q hop=%d", hasScopes, gotScopes, gotRoot, gotHop)
	}

	// Verify that a bound Feishu user who is only a project viewer also seeds default
	// automation scopes (and downgrades to connector) when lazily reopening an archived resident session.
	ctx := context.Background()
	db := f.server.messages.pg
	viewer := newAccount(f, "lazy-feishu-viewer@example.test", "register", owner.invite(project, "viewer", ""))
	wire := scriptRequest(t, owner, "POST", "/api/v1/channels", map[string]any{
		"name": "Lazy Feishu fixture", "provider": "feishu", "projectId": project,
		"inboundEnabled": true, "exclusiveInbound": true,
		"config": map[string]any{"appId": "cli_lazy_viewer", "appSecret": "fixture-secret", "streamMode": true},
	}, 201)["channel"].(map[string]any)
	chID := wire["id"].(string)
	channel, err := loadMessageChannel(ctx, db, chID, false)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := f.server.channelConfiguration(channel)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO aib_identity_bindings(id,provider,app_id,external_id,user_id,verified_via,feishu_ws_verified,verified_at,created_at)
 VALUES('ib_lazy_viewer','feishu','cli_lazy_viewer','ou_lazy_viewer',$1,'bot_code',true,$2,$2)`, viewer.userID, f.now()); err != nil {
		t.Fatal(err)
	}
	boundUser, boundVia, err := lookupMessageBinding(ctx, db, "feishu", "cli_lazy_viewer", "ou_lazy_viewer")
	if err != nil {
		t.Fatal(err)
	}
	f.server.store.mu.Lock()
	trustedViewer := trustedMessageBinding(&f.server.store.state, boundUser, boundVia)
	f.server.store.mu.Unlock()
	if boundUser != viewer.userID || !trustedViewer {
		t.Fatalf("expected viewer Feishu binding to be recognized and trusted before write check, got user=%q via=%q trusted=%v", boundUser, boundVia, trustedViewer)
	}
	convRoute := scriptRequest(t, owner, "POST", "/api/v1/messages/routes", map[string]any{
		"projectId": project, "name": "Lazy viewer conversation route", "deliveryClass": "conversation",
		"sources": []map[string]any{{"sourceKind": "event_source", "sourceRef": channel.SourceID}},
		"targets": []map[string]any{{"targetKind": "resident_agent", "targetId": agentID}},
	}, 201)["route"].(map[string]any)
	convTarget := convRoute["targets"].([]any)[0].(map[string]any)["id"].(string)
	if _, err := db.Exec(ctx, `INSERT INTO aib_conversation_links(channel_id,thread_key,session_id,app_id,created_at,route_target_id)
 VALUES($1,'om_lazy_viewer_root',$2,'cli_lazy_viewer',$3,$4)`, chID, activeID, f.now(), convTarget); err != nil {
		t.Fatal(err)
	}
	f.server.store.mu.Lock()
	archived := f.now()
	f.server.store.state.Sessions[activeID].Session.ArchivedAt = &archived
	f.server.store.state.Sessions[activeID].Session.Status = "closed"
	f.server.store.mu.Unlock()

	replyEvt, _, err := f.server.receiveChannelEvent(ctx, channel, cfg, eventEmitInput{
		EventType: "im.message.receive_v1", DedupKey: "om_lazy_viewer_reply", Summary: "Viewer reply",
		Sender: "ou_lazy_viewer", feishuAppID: cfg.AppID, feishuStreamAuthenticated: true,
		conversationKeys: []string{"om_lazy_viewer_root"},
	}, "ou_lazy_viewer", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !fixtureDeliver(t, f) {
		t.Fatal("missing lazy viewer thread delivery")
	}

	f.server.store.mu.Lock()
	reopenedID := f.server.store.state.ResidentAgents[agentID].ActiveSessionID
	reopened := f.server.store.state.Sessions[reopenedID]
	reopenedHasScopes := reopened != nil && reopened.AutomationScopes != nil
	reopenedScopes := slices.Clone(sessionAutomationScopes(reopened))
	var reopenedInbox []InboxEnvelope
	if reopened != nil {
		reopenedInbox = slices.Clone(reopened.Inbox)
	}
	f.server.store.mu.Unlock()

	if reopenedID == activeID || !reopenedHasScopes || !slices.Equal(reopenedScopes, wantScopes) {
		t.Fatalf("expected viewer thread lazy reopen to seed automation scopes, got active=%q->%q hasScopes=%v scopes=%v", activeID, reopenedID, reopenedHasScopes, reopenedScopes)
	}
	if len(reopenedInbox) != 1 || reopenedInbox[0].Kind != "connector" || reopenedInbox[0].EventID != replyEvt.ID {
		t.Fatalf("expected viewer thread reply downgraded to connector envelope, got %+v", reopenedInbox)
	}
}

func TestNASResidentFeishuDirectMentionRecognizesBoundEditor(t *testing.T) {
	f, owner, project, machine, _ := nasMessages(t, false)
	scriptRequest(t, owner, "PATCH", "/api/v1/projects/"+project, map[string]any{"defaultAutoApprove": true}, 200)
	created := scriptRequest(t, owner, "POST", "/api/v1/resident-agents", map[string]any{
		"scope": "project", "projectId": project, "name": "Feishu Detective", "roleKind": "specialist", "machineId": machine, "openSession": true,
	}, 201)
	agentID := created["agent"].(map[string]any)["id"].(string)
	activeID := created["session"].(map[string]any)["id"].(string)

	ctx := context.Background()
	db := f.server.messages.pg
	wire := scriptRequest(t, owner, "POST", "/api/v1/channels", map[string]any{
		"name": "Direct Feishu fixture", "provider": "feishu", "projectId": project,
		"inboundEnabled": true, "exclusiveInbound": true,
		"config": map[string]any{"appId": "cli_direct_detective", "appSecret": "fixture-secret", "streamMode": true},
	}, 201)["channel"].(map[string]any)
	channel, err := loadMessageChannel(ctx, db, wire["id"].(string), false)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := f.server.channelConfiguration(channel)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO aib_identity_bindings(id,provider,app_id,external_id,user_id,verified_via,feishu_ws_verified,verified_at,created_at)
 VALUES('ib_direct_owner','feishu','cli_direct_detective','ou_direct_owner',$1,'bot_code',true,$2,$2)`, owner.userID, f.now()); err != nil {
		t.Fatal(err)
	}
	scriptRequest(t, owner, "POST", "/api/v1/messages/routes", map[string]any{
		"projectId": project, "name": "Direct Feishu resident route", "deliveryClass": "conversation",
		"sources": []map[string]any{{"sourceKind": "event_source", "sourceRef": channel.SourceID}},
		"targets": []map[string]any{{"targetKind": "resident_agent", "targetId": agentID}},
	}, 201)

	evt, _, err := f.server.receiveChannelEvent(ctx, channel, cfg, eventEmitInput{
		EventType: "im.message.receive_v1", DedupKey: "om_direct_owner_msg", Summary: "Check UAT health",
		Sender: "ou_direct_owner", feishuAppID: cfg.AppID, feishuStreamAuthenticated: true,
	}, "ou_direct_owner", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !fixtureDeliver(t, f) {
		t.Fatal("missing direct resident_agent Feishu delivery")
	}

	f.server.store.mu.Lock()
	rec := f.server.store.state.Sessions[activeID]
	inbox := slices.Clone(rec.Inbox)
	autoApprove := rec.Session.AutoApprove
	f.server.store.mu.Unlock()

	if !autoApprove {
		t.Fatal("expected resident session to keep autoApprove=true")
	}
	if len(inbox) != 1 || inbox[0].Kind != "user" || inbox[0].SenderUserID != owner.userID || inbox[0].AutomationScopes != nil || inbox[0].EventID != evt.ID {
		t.Fatalf("expected bound owner direct mention to resident_agent promoted to user envelope without automationScopes, got %+v", inbox)
	}
}
