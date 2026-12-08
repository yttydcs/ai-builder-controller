package agentplatform

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const residentAPI = "/api/v1/resident-agents"

func residentFixture(t *testing.T, owner *accountClient, in map[string]any) map[string]any {
	t.Helper()
	return scriptRequest(t, owner, "POST", residentAPI, in, 201)
}

func TestResidentAgentHierarchyAndScope(t *testing.T) {
	f, owner, other := personalClients(t)
	project := owner.project("Resident project")
	viewer := newAccount(f, "resident-viewer@example.test", "register", owner.invite(project, "viewer", ""))
	create := func(scope, project, name, parent string, order int) string {
		result := residentFixture(t, owner, map[string]any{"scope": scope, "projectId": project, "name": name, "parentAgentId": parent, "sortOrder": order})
		return result["agent"].(map[string]any)["id"].(string)
	}
	root := create("project", project, "Router", "", 2)
	otherRoot := create("project", project, "Other router", "", 1)
	child := create("project", project, "Specialist", root, 0)
	grandchild := create("project", project, "Healer", child, 0)
	leaf := create("project", project, "Worker", grandchild, 0)
	personal := create("personal", "", "Private", "", 0)
	system := create("system", "", "Platform", "", 0)

	scriptRequest(t, owner, "POST", residentAPI, map[string]any{"scope": "project", "projectId": project, "name": "Level five", "parentAgentId": leaf}, 400)
	scriptRequest(t, owner, "PATCH", residentAPI+"/"+root, map[string]any{"parentAgentId": grandchild}, 400)
	scriptRequest(t, owner, "PATCH", residentAPI+"/"+root, map[string]any{"parentAgentId": otherRoot}, 400)
	scriptRequest(t, owner, "PATCH", residentAPI+"/"+personal, map[string]any{"parentAgentId": system}, 400)
	scriptRequest(t, viewer, "PATCH", residentAPI+"/"+root, map[string]any{"enabled": false}, 403)
	scriptRequest(t, other, "PATCH", residentAPI+"/"+personal, map[string]any{"enabled": false}, 404)
	denied := scriptRequest(t, other, "GET", residentAPI+"?scope=system", nil, 403)
	if denied["error"].(map[string]any)["code"] != "SITE_ADMIN_REQUIRED" {
		t.Fatal(denied)
	}
	scriptRequest(t, other, "POST", residentAPI, map[string]any{"scope": "system", "name": "Denied"}, 403)
	if got := scriptRequest(t, owner, "GET", residentAPI, nil, 200)["agents"].([]any); len(got) != 7 {
		t.Fatal(got)
	}
	if got := scriptRequest(t, viewer, "GET", residentAPI, nil, 200)["agents"].([]any); len(got) != 5 {
		t.Fatal(got)
	}
	if got := scriptRequest(t, other, "GET", residentAPI, nil, 200)["agents"].([]any); len(got) != 0 {
		t.Fatal(got)
	}
	scriptRequest(t, owner, "POST", residentAPI+"/"+child+"/delete", map[string]any{}, 200)
	f.restart()
	if st := f.server.store.state; st.Version != 3 || st.ResidentAgents[grandchild].ParentAgentID != root || st.ResidentAgents[child] != nil {
		t.Fatal("resident hierarchy was not persisted in state v3")
	}
}

func TestResidentPersonalDevicesAndFirstTurn(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 5)
	enableM1(f, machine, node, report)
	owner := newAccount(f, "resident-device@example.test", "bootstrap", "")
	device := createPrivateProfile(t, owner, "device-resources", "device", map[string]any{
		"name": "Build service", "type": "http", "endpoint": "https://build.example.test",
	})
	project := owner.project("Invitations")
	other := newAccount(f, "resident-device-other@example.test", "register", owner.invite(project, "viewer", ""))
	bindings := []any{map[string]any{"deviceId": device, "mode": "read_only"}}
	scriptRequest(t, other, "POST", residentAPI, map[string]any{"scope": "personal", "name": "Other", "boundDevices": bindings}, 400)
	created := residentFixture(t, owner, map[string]any{"scope": "personal", "name": "Device guide", "roleKind": "router",
		"machineId": machine, "cwd": "/work", "harnessId": "codex", "instructions": "Check the device status.", "boundDevices": bindings, "openSession": true})
	id := created["agent"].(map[string]any)["id"].(string)
	session := created["session"].(map[string]any)["id"].(string)
	res := scriptRequest(t, owner, "POST", residentAPI+"/"+id+"/ensure-session", map[string]any{}, 200)
	if res["session"].(map[string]any)["id"] != session || res["session"].(map[string]any)["residentEpoch"] != float64(1) {
		t.Fatal(res)
	}
	token := runtimeTokenFor(t, f, machine, node, session)
	status, devices := f.request("GET", "/api/v1/runtime/devices", token, "", nil)
	expect(t, status, 200, devices)
	if got := devices["devices"].([]any); len(got) != 1 || got[0].(map[string]any)["mode"] != "read_only" {
		t.Fatal(devices)
	}
	f.event(machine, node, session, "first-resident-idle", "status", map[string]any{"status": "idle"})
	scriptRequest(t, owner, "POST", "/api/v1/sessions/"+session+"/messages", map[string]any{"text": "Inspect build health."}, 202)
	status, commands := f.request("GET", "/api/v1/machines/"+machine+"/commands", node, "", nil)
	expect(t, status, 200, commands)
	prompt := ""
	for _, raw := range commands["commands"].([]any) {
		command := raw.(map[string]any)
		if command["sessionId"] == session && command["type"] == "message" {
			prompt = command["payload"].(map[string]any)["text"].(string)
		}
	}
	if !strings.Contains(prompt, "<resident_agent_context>") || !strings.Contains(prompt, "Check the device status.") {
		t.Fatal(prompt)
	}
	found := false
	for _, event := range f.server.store.state.Sessions[session].Events {
		if event.Type == "user_message" {
			found = true
			if event.Text != "Inspect build health." {
				t.Fatal(event)
			}
		}
	}
	if !found {
		t.Fatal("no persisted user message")
	}
	scriptRequest(t, owner, "PATCH", residentAPI+"/"+id, map[string]any{"boundDevices": []any{}}, 200)
	status, devices = f.request("GET", "/api/v1/runtime/devices", token, "", nil)
	expect(t, status, 200, devices)
	if len(devices["devices"].([]any)) != 0 {
		t.Fatal("removed device remained visible", devices)
	}
}

func TestResidentUnattendedDelegateTaskKey(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 8)
	enableM1(f, machine, node, report)
	owner := newAccount(f, "delegate-resident@example.test", "bootstrap", "")
	created := residentFixture(t, owner, map[string]any{"scope": "personal", "name": "Router", "machineId": machine,
		"cwd": "/work", "harnessId": "codex", "openSession": true})
	session := created["session"].(map[string]any)["id"].(string)
	token := runtimeTokenFor(t, f, machine, node, session)
	f.server.store.mu.Lock()
	rec := f.server.store.state.Sessions[session]
	rec.AutomationScopes = automationScopePointer([]string{"sessions", "messages"})
	f.server.store.mu.Unlock()
	status, result := f.request("GET", "/api/v1/runtime/targets", token, "", nil)
	expect(t, status, 200, result)
	body := map[string]any{"harnessId": "codex", "prompt": "Investigate build failure.", "uncommittedPatch": "patch", "taskKey": "build-check"}
	status, result = f.request("POST", "/api/v1/runtime/sessions/start", token, f.key(), body)
	expect(t, status, 403, result)
	delete(body, "uncommittedPatch")
	status, result = f.request("POST", "/api/v1/runtime/sessions/start", token, f.key(), body)
	expect(t, status, 201, result)
	child := result["session"].(map[string]any)
	if child["worktree"] != true || child["parentSessionId"] != session {
		t.Fatal(child)
	}
	status, result = f.request("POST", "/api/v1/runtime/sessions/start", token, f.key(), body)
	expect(t, status, 200, result)
	if got := result["session"].(map[string]any)["id"]; got != child["id"] {
		t.Fatal("task retry created another child", result)
	}
	parent := child["id"].(string)
	for depth := 2; depth <= 4; depth++ {
		parentToken := runtimeTokenFor(t, f, machine, node, parent)
		body["taskKey"] = "next-level"
		status, result = f.request("POST", "/api/v1/runtime/sessions/start", parentToken, f.key(), body)
		if depth == 4 {
			expect(t, status, 422, result)
			break
		}
		expect(t, status, 201, result)
		delegate := result["session"].(map[string]any)
		if delegate["delegationDepth"] != float64(depth) {
			t.Fatal(delegate)
		}
		parent = delegate["id"].(string)
	}
	f.restart()
	persisted := f.server.store.state.Sessions[child["id"].(string)]
	if !persisted.WorktreeIfGit || persisted.TaskKey != "build-check" || persisted.AutomationScopes == nil {
		t.Fatal("unattended delegation settings were lost")
	}
}

func TestNASResidentRoutesRolloverAndScopedHealth(t *testing.T) {
	f, owner, project, machine, node := nasMessages(t, false)
	viewer := newAccount(f, "resident-message-viewer@example.test", "register", owner.invite(project, "viewer", ""))
	makeAgent := func(name, role, parent string, open bool) map[string]any {
		return residentFixture(t, owner, map[string]any{"scope": "project", "projectId": project, "name": name, "roleKind": role,
			"parentAgentId": parent, "machineId": machine, "cwd": "/work", "harnessId": "codex", "openSession": open})
	}
	root := makeAgent("Router", "router", "", false)["agent"].(map[string]any)["id"].(string)
	healer := makeAgent("Healer", "healer", root, false)["agent"].(map[string]any)["id"].(string)
	route := func(scope, project, sourceKind, sourceRef, targetKind, target string, extras map[string]any, cooldown int) string {
		t.Helper()
		source := map[string]any{"sourceKind": sourceKind, "sourceRef": sourceRef}
		for k, v := range extras {
			source[k] = v
		}
		result := scriptRequest(t, owner, "POST", "/api/v1/messages/routes", map[string]any{
			"scope": scope, "projectId": project, "name": sourceKind + " test", "deliveryClass": "notification",
			"policy":  map[string]any{"cooldownSeconds": cooldown},
			"sources": []any{source}, "targets": []any{map[string]any{"targetKind": targetKind, "targetId": target}},
		}, 201)
		return result["route"].(map[string]any)["id"].(string)
	}
	sysRoute := route("system", "", "system_health", "", "resident_agent", root,
		map[string]any{"severities": []string{"error"}, "eventTypes": []string{"system.cluster.error"}}, 20)
	route("project", project, "resident_agent", root, "resident_agent", healer,
		map[string]any{"eventTypes": []string{"agent.route"}, "filter": map[string]any{"fieldPath": "routeKey", "equalsValue": "ops"}}, 0)
	route("project", project, "project_health", "", "resident_agent", healer,
		map[string]any{"eventTypes": []string{"session.failed"}, "severities": []string{"critical"}}, 0)

	ctx := context.Background()
	db := f.server.messages.pg
	for _, path := range []string{"/event-sources", "/channels", "/messages/routes", "/messages/runs", "/messages/topology", "/messages/interactions"} {
		scriptRequest(t, viewer, "GET", "/api/v1"+path+"?scope=system", nil, 403)
	}
	scriptRequest(t, viewer, "GET", "/api/v1/messages/routes/"+sysRoute, nil, 403)
	personal := scriptRequest(t, owner, "POST", "/api/v1/event-sources", map[string]any{"scope": "personal", "name": "Personal fixture"}, 201)["source"].(map[string]any)
	systemSource := scriptRequest(t, owner, "POST", "/api/v1/event-sources", map[string]any{"scope": "system", "name": "System fixture"}, 201)["source"].(map[string]any)
	projectSource := fixtureSource(t, owner, project, "Project fixture")
	for _, scope := range []struct {
		query string
		id    any
	}{
		{"scope=personal", personal["id"]}, {"scope=system", systemSource["id"]}, {"scope=project&projectId=" + project, projectSource},
	} {
		list := scriptRequest(t, owner, "GET", "/api/v1/event-sources?"+scope.query, nil, 200)["sources"].([]any)
		if len(list) != 1 || list[0].(map[string]any)["id"] != scope.id {
			t.Fatal(scope.query, list)
		}
	}
	if f.server.messages.hasScopedConsumer("personal", "system_health", "platform", "", owner.userID, "system.cluster.error") {
		t.Fatal("system consumer matched personal scope")
	}
	for _, severity := range []string{"warning", "error", "error"} {
		f.server.emitHealth(healthEvent{scope: "system", kind: "system_health", ref: "platform", eventType: "system.cluster.error",
			severity: severity, subjectKind: "machine", subjectID: "machine_fixture"})
	}
	f.server.flushHealthEvents(ctx)
	var count int
	if err := db.QueryRow(ctx, "SELECT count(*) FROM aib_event_deliveries WHERE route_id=$1", sysRoute).Scan(&count); err != nil || count != 1 {
		t.Fatal("severity/cooldown", count, err)
	}
	if !fixtureDeliver(t, f) {
		t.Fatal("system health did not route to the project resident")
	}
	rec := f.server.store.state.Sessions[f.server.store.state.ResidentAgents[root].ActiveSessionID]
	if rec == nil || len(rec.Inbox) != 1 || f.server.store.state.Projects[project].Project.SuperAgentSessionID != rec.Session.ID {
		t.Fatal("lazy project resident session or compatibility binding missing")
	}
	previous := rec.Session.ID
	rootEvent := rec.Inbox[0].RootEventID
	if rootEvent == "" {
		t.Fatal("root event was not saved in the inbox")
	}
	token := runtimeTokenFor(t, f, machine, node, previous)
	f.event(machine, node, previous, "resident-ready", "status", map[string]any{"status": "idle"})
	for _, topic := range []string{"frontend", "ops"} {
		code, res := f.request("POST", "/api/v1/sessions/"+previous+"/messages/emit", token, "", map[string]any{
			"eventType": "agent.route", "title": "Forward", "summary": "Inspect build", "routeKey": topic, "severity": "error",
		})
		expect(t, code, 201, res)
		event := res["event"].(map[string]any)
		if event["rootEventId"] != rootEvent || event["hopCount"] != float64(1) {
			t.Fatal(event)
		}
	}
	if !fixtureDeliver(t, f) || fixtureDeliver(t, f) {
		t.Fatal("expected a single topic-matching delivery")
	}
	healerSession := f.server.store.state.ResidentAgents[healer].ActiveSessionID
	f.event(machine, node, healerSession, "healer-failed", "status", map[string]any{"status": "error"})
	if err := f.server.flushSessionOutbox(ctx); err != nil {
		t.Fatal(err)
	}
	if !fixtureDeliver(t, f) {
		t.Fatal("no critical healer failure delivery")
	}
	var reason string
	if err := db.QueryRow(ctx, "SELECT last_error FROM aib_event_deliveries WHERE target_id=$1 AND status='skipped'", healer).Scan(&reason); err != nil || !strings.Contains(reason, "self-referential") {
		t.Fatal(reason, err)
	}

	// Watch a running child and queue an envelope while the parent is busy.
	code, childResult := f.request("POST", "/api/v1/runtime/sessions/start", token, f.key(), map[string]any{
		"harnessId": "codex", "prompt": "Inspect build", "taskKey": "build-review",
	})
	expect(t, code, 201, childResult)
	child := childResult["session"].(map[string]any)["id"].(string)
	code, queued := f.request("POST", "/api/v1/runtime/sessions/"+previous+"/send", token, f.key(), map[string]any{"message": "Pending handoff"})
	expect(t, code, 202, queued)
	channel := fixtureChannel(t, owner, project, map[string]any{"secret": "fixture"}, true, false)["id"].(string)
	if _, err := db.Exec(ctx, "INSERT INTO aib_conversation_links(channel_id,thread_key,session_id,app_id,created_at) VALUES($1,'thread_fixture',$2,'app_fixture',$3)", channel, previous, f.now()); err != nil {
		t.Fatal(err)
	}
	res := scriptRequest(t, owner, "POST", residentAPI+"/"+root+"/rollover", map[string]any{"note": "Continue build investigation."}, 200)
	nextID := res["session"].(map[string]any)["id"].(string)
	state := f.server.store.state
	next, old, worker := state.Sessions[nextID], state.Sessions[previous], state.Sessions[child]
	if old.Session.ArchivedAt == nil || old.Session.Status != "interrupted" || len(old.Inbox) != 0 || len(next.Inbox) != 1 ||
		next.Session.HandoffFromSessionID != previous || next.Session.ResidentEpoch != 2 ||
		worker.Session.ParentSessionID != nextID || len(worker.Watches) != 1 || worker.Watches[0].WatcherSessionID != nextID ||
		!strings.Contains(next.ResidentHandoff, "Continue build investigation.") {
		t.Fatal("incomplete rollover")
	}
	nextToken := runtimeTokenFor(t, f, machine, node, nextID)
	code, retried := f.request("POST", "/api/v1/runtime/sessions/start", nextToken, f.key(), map[string]any{"harnessId": "codex", "prompt": "Inspect build", "taskKey": "build-review"})
	expect(t, code, 200, retried)
	if retried["session"].(map[string]any)["id"] != child {
		t.Fatal("rollover lost task identity", retried)
	}
	if err := f.server.flushSessionOutbox(ctx); err != nil {
		t.Fatal(err)
	}
	var link string
	if err := db.QueryRow(ctx, "SELECT session_id FROM aib_conversation_links WHERE channel_id=$1", channel).Scan(&link); err != nil || link != nextID {
		t.Fatal(link, err)
	}
	f.advance(21 * time.Second)
	f.server.emitHealth(healthEvent{scope: "system", kind: "system_health", ref: "platform", eventType: "system.cluster.error",
		severity: "error", subjectKind: "machine", subjectID: "machine_fixture"})
	f.server.flushHealthEvents(ctx)
	if err := db.QueryRow(ctx, "SELECT count(*) FROM aib_event_deliveries WHERE route_id=$1", sysRoute).Scan(&count); err != nil || count != 2 {
		t.Fatal("cooldown did not expire", count, err)
	}
	scriptRequest(t, owner, "POST", residentAPI+"/"+root+"/delete", map[string]any{"archiveSession": false}, 200)
	if err := f.server.flushSessionOutbox(ctx); err != nil {
		t.Fatal(err)
	}
	var paused bool
	if err := db.QueryRow(ctx, "SELECT paused_auth FROM aib_route_targets WHERE route_id=$1", sysRoute).Scan(&paused); err != nil || !paused {
		t.Fatal("resident target was not paused", paused, err)
	}
	route("system", "", "machine", "all", "resident_agent", healer, nil, 0)
	personalAgent := residentFixture(t, owner, map[string]any{"scope": "personal", "name": "Machine monitor"})["agent"].(map[string]any)["id"].(string)
	route("personal", "", "machine", machine, "resident_agent", personalAgent, nil, 0)
	m := f.server.store.state.Machines[machine].Machine
	m.LastSeen = f.now().Add(-time.Minute)
	m.Online = true
	after := m
	after.LastSeen = f.now()
	f.server.machineRecovered(m, after)
	f.server.machineRecovered(m, after)
	f.server.flushHealthEvents(ctx)
	for _, scope := range []string{"system", "personal"} {
		if err := db.QueryRow(ctx, "SELECT count(*) FROM aib_events WHERE scope=$1 AND subject_id=$2 AND event_type IN ('machine.offline','machine.online')", scope, machine).Scan(&count); err != nil || count != 2 {
			t.Fatal("machine outage edge or scope isolation", scope, count, err)
		}
	}
}

func TestResidentHealthUnobservedMakesNoDatabaseCall(t *testing.T) {
	f := setup(t)
	// A non-nil store with no PostgreSQL pool also detects an accidental call.
	f.server.messages = &messageStore{}
	defer func() { f.server.messages = nil }()
	f.server.systemHealth("system.storage.error", "storage_implementation", "storage_fixture", "")
	f.server.projectHealth("project_fixture", "channel.disconnected", "warning", "channel", "ch_fixture", "")
	f.server.deviceHealth("user_fixture", "res_fixture", "device.exec.failed", healthEvent{})
}

func TestResidentRolledEpochFailureGuard(t *testing.T) {
	a := &ResidentAgentRecord{ID: "agt_fixture", Enabled: true, ActiveSessionID: "session_current"}
	e := PlatformEvent{EventType: "session.failed", SubjectID: "session_previous", Payload: json.RawMessage(`{"residentAgentId":"agt_fixture"}`)}
	if got := residentDeliverySkip(a, e); !strings.Contains(got, "self-referential") {
		t.Fatal(got)
	}
}

func TestResidentSameScopeRead(t *testing.T) {
	f, owner, other := personalClients(t)
	req := httptest.NewRequest(http.MethodGet, "http://example.test", nil)
	withActor(req, principal{UserID: other.userID})
	session := Session{OwnerID: owner.userID, ResidentScope: "system"}
	if _, err := f.server.sessionRequestShare(&f.server.store.state, req, session); err == nil {
		t.Fatal("non-admin could read a system resident")
	}
}
