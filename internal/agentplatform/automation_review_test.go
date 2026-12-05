package agentplatform

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestNASReviewAutomationPATScopes(t *testing.T) {
	f, owner, project, machine, node := nasMessages(t, true)
	source := fixtureSource(t, owner, project, "Scope boundary")
	sourcePath := "/api/v1/event-sources/" + source
	table := scriptRequest(t, owner, "POST", "/api/v1/tables", map[string]any{"projectId": project, "name": "Scope boundary"}, 201)["table"].(map[string]any)["id"].(string)
	session := fixtureSession(t, owner, project, machine)
	script := newScriptFixture(t, owner, map[string]any{"projectId": project, "machineId": machine, "timeoutSeconds": 86400})
	scriptPath := "/api/v1/scripts/" + script
	scriptRequest(t, owner, "POST", scriptPath, map[string]int{"timeoutSeconds": 86401}, 400)
	token := func(name string, scopes ...string) string {
		_, secret := owner.memoryToken(map[string]any{"name": name, "mode": "write", "scopes": scopes, "projectIds": []string{project}})
		return secret
	}
	messages := token("Messages only", "messages")
	scripts := token("Scripts only", "scripts")
	automation := token("Scripts and messages", "scripts", "messages")
	fullMessage := token("Table subscription", "messages", "tables")
	call := func(method, path, secret string, body any, want int) map[string]any {
		t.Helper()
		status, result := f.request(method, path, secret, "", body)
		expect(t, status, want, result)
		return result
	}
	for kind, id := range map[string]string{"script": script, "session": session, "table": table} {
		call("POST", sourcePath+"/subscriptions", messages, map[string]string{"targetKind": kind, "targetId": id}, 403)
	}
	call("POST", sourcePath+"/create-standard-table", messages, nil, 403)
	tableSub := call("POST", sourcePath+"/subscriptions", fullMessage, map[string]string{"targetKind": "table", "targetId": table}, 201)["subscription"].(map[string]any)["id"].(string)
	call("POST", "/api/v1/event-subscriptions/"+tableSub, messages, map[string]bool{"enabled": false}, 403)

	run := call("POST", scriptPath+"/run", scripts, nil, 201)["run"].(map[string]any)["id"].(string)
	advanceScriptFixture(t, f)
	nodePath := "/api/v1/machines/" + machine + "/script-runs/"
	payload := call("GET", nodePath+run+"/payload", node, nil, 200)
	if payload["timeoutSeconds"] != float64(86400) {
		t.Fatal("maximum timeout was not delivered to the Node")
	}
	runtime := payload["sessionToken"].(string)
	call("GET", scriptPath, runtime, nil, 200)
	for _, path := range []string{
		"/api/v1/event-sources?projectId=" + project,
		"/api/v1/tables/" + table,
		"/api/v1/assets?projectId=" + project,
		"/api/v1/memory/scopes",
	} {
		call("GET", path, runtime, nil, 403)
	}
	child := call("POST", scriptPath+"/run", runtime, nil, 201)["run"].(map[string]any)
	if child["hopCount"] != float64(1) {
		t.Fatal(child)
	}
	call("POST", nodePath+run+"/events", node, map[string]any{"type": "finished", "status": "succeeded", "exitCode": 0, "instanceId": "instance-1", "seq": 1}, 200)

	subscribed := call("POST", sourcePath+"/subscriptions", automation, map[string]string{"targetKind": "script", "targetId": script}, 201)["subscription"].(map[string]any)["id"].(string)
	call("POST", "/api/v1/event-subscriptions/"+subscribed, messages, map[string]string{"name": "not allowed"}, 403)
	scriptRequest(t, owner, "POST", "/api/v1/event-subscriptions/"+subscribed, map[string]string{"name": "keep the scope cap"}, 200)
	call("POST", sourcePath+"/emit", automation, map[string]string{"summary": "Scoped event"}, 201)
	for fixtureDeliver(t, f) {
	}
	ctx := context.Background()
	db := f.server.scripts.pg
	var scopes []string
	if err := db.QueryRow(ctx, "SELECT allowed_scopes FROM aib_event_subscriptions WHERE id=$1", subscribed).Scan(&scopes); err != nil ||
		!allowsModule(scopes, "scripts") || !allowsModule(scopes, "messages") || allowsModule(scopes, "files") {
		t.Fatal("subscription scope cap was lost", nasTableFailure(err))
	}
	if err := db.QueryRow(ctx, "SELECT allowed_scopes FROM aib_script_runs WHERE script_id=$1 AND triggered_by_kind='event'", script).Scan(&scopes); err != nil ||
		!allowsModule(scopes, "scripts") || !allowsModule(scopes, "messages") || allowsModule(scopes, "tables") {
		t.Fatal("event-triggered run scope cap was lost", nasTableFailure(err))
	}
	if err := db.QueryRow(ctx, "SELECT allowed_scopes FROM aib_script_runs WHERE id=$1", child["id"]).Scan(&scopes); err != nil ||
		!allowsModule(scopes, "scripts") || allowsModule(scopes, "memory") {
		t.Fatal("child script run escaped the parent scope", nasTableFailure(err))
	}
	cron := newScriptFixture(t, owner, map[string]any{"projectId": project, "cronEnabled": true, "cronExpr": "*/5 * * * *"})
	call("POST", "/api/v1/scripts/"+cron, scripts, map[string]string{"code": "print('updated by scripts PAT')"}, 200)
	f.clock = f.clock.Add(6 * time.Minute)
	advanceScriptFixture(t, f)
	if err := db.QueryRow(ctx, "SELECT allowed_scopes FROM aib_script_runs WHERE script_id=$1 AND triggered_by_kind='cron'", cron).Scan(&scopes); err != nil ||
		!allowsModule(scopes, "scripts") || allowsModule(scopes, "memory") {
		t.Fatal("PAT edited existing cron code without limiting the next run", nasTableFailure(err))
	}
}

func TestNASReviewMemberRemovalAfterStateCommit(t *testing.T) {
	f, owner, project, _, _ := nasMessages(t, false)
	editor := newAccount(f, "removal-review@example.test", "register", owner.invite(project, "editor", ""))
	script := newScriptFixture(t, editor, map[string]any{"projectId": project, "cronEnabled": true, "cronExpr": "*/5 * * * *"})
	run := scriptRunFixture(t, editor, script)
	source := fixtureSource(t, owner, project, "Removal boundary")
	sub := fixtureSubscription(t, editor, source, "script", script, nil)
	scriptRequest(t, owner, "POST", "/api/v1/event-sources/"+source+"/emit", map[string]string{"summary": "Pending"}, 201)
	remove := "/api/v1/projects/" + project + "/members/" + editor.userID + "/remove"
	original := f.server.store.path
	f.server.store.path = filepath.Join(t.TempDir(), "missing-parent", "state.json")
	status, result := owner.request("POST", remove, map[string]any{})
	f.server.store.path = original
	expect(t, status, 500, result)
	cron := scriptRequest(t, owner, "GET", "/api/v1/scripts/"+script, nil, 200)["script"].(map[string]any)
	delivery := scriptRequest(t, owner, "GET", "/api/v1/event-deliveries?subscriptionId="+sub, nil, 200)["deliveries"].([]any)[0].(map[string]any)
	if projectRole(&f.server.store.state, editor.userID, project) != "editor" || cron["cronEnabled"] != true ||
		scriptStateFixture(t, owner, run) != "queued" || delivery["status"] != "pending" {
		t.Fatal("automation changed before its member removal committed")
	}
	scriptRequest(t, owner, "POST", remove, map[string]any{}, 200)
	cron = scriptRequest(t, owner, "GET", "/api/v1/scripts/"+script, nil, 200)["script"].(map[string]any)
	delivery = scriptRequest(t, owner, "GET", "/api/v1/event-deliveries?subscriptionId="+sub, nil, 200)["deliveries"].([]any)[0].(map[string]any)
	if projectRole(&f.server.store.state, editor.userID, project) != "" || cron["cronEnabled"] != false ||
		scriptStateFixture(t, owner, run) != "canceled" || delivery["status"] != "paused_auth" {
		t.Fatal("committed removal left active automation")
	}
}

func TestNASReviewScriptQueueSkipsOfflineHeads(t *testing.T) {
	f, owner, project, online, _ := nasMessages(t, false)
	offline, _, _ := f.machine("linux", 1)
	m := f.server.store.state.Machines[offline]
	m.Machine.OwnerID = owner.userID
	m.Machine.ScriptExecution = true
	m.Machine.LastSeen = f.clock.Add(-time.Hour)
	scriptRequest(t, owner, "POST", "/api/v1/projects/"+project+"/locations", map[string]string{"machineId": offline, "cwd": "/work"}, 201)
	ctx := context.Background()
	db := f.server.scripts.pg
	script := newScriptFixture(t, owner, map[string]any{"projectId": project, "machineId": offline})
	definition, err := loadScript(ctx, db, script, false)
	if err != nil {
		t.Fatal(nasTableFailure(err))
	}
	_, err = db.Exec(ctx, `INSERT INTO aib_script_runs
  (id,script_id,script_version,project_id,triggered_by_kind,triggered_by_user,machine_id,status,created_at,owner_id,authorized_by,definition,requested_machine)
  SELECT 'srun_offline_'||n,'scr_offline_'||n,1,$1,'manual',$2,$3,'queued',$4,$2,$2,$5,$3 FROM generate_series(1,256) n`,
		project, owner.userID, offline, f.clock, definition)
	if err != nil {
		t.Fatal(nasTableFailure(err))
	}
	runnable := scriptRunFixture(t, owner, newScriptFixture(t, owner, map[string]any{"projectId": project, "machineId": online}))
	advanceScriptFixture(t, f)
	if scriptStateFixture(t, owner, runnable) != "starting" {
		t.Fatal("offline script heads starved a runnable script")
	}
}

func TestNASReviewClusterWorkerScriptExitBarrier(t *testing.T) {
	remote, cluster := clusterFixture(t)
	f, owner := remote.f, remote.owner
	scriptFixture(t, f)
	script := newScriptFixture(t, owner, map[string]any{"machineId": cluster, "concurrencyPolicy": "cancel_previous"})
	workerID := "script-worker-old"
	node := clusterFakeWorker(t, remote, cluster, workerID)
	s := f.server
	s.store.state.Machines[workerID].Machine.ScriptExecution = true
	old := scriptRunFixture(t, owner, script)
	advanceScriptFixture(t, f)
	status, out := f.request("GET", "/api/v1/machines/"+workerID+"/script-runs/"+old+"/payload", node, "", nil)
	expect(t, status, 200, out)
	replacement := scriptRunFixture(t, owner, script)
	s.store.state.Machines[workerID].Machine.Revoked = true
	nextWorker := "script-worker-new"
	clusterFakeWorker(t, remote, cluster, nextWorker)
	s.store.state.Machines[nextWorker].Machine.ScriptExecution = true
	advanceScriptFixture(t, f)
	if scriptStateFixture(t, owner, old) != "canceling" || scriptStateFixture(t, owner, replacement) != "queued" {
		t.Fatal("last dispatch ran before the Pod exited")
	}
	ctx := context.Background()
	st := &s.store.state
	if err := s.pruneStoppedClusterWorkers(ctx, st, cluster); err != nil {
		t.Fatal(nasTableFailure(err))
	}
	if st.Machines[workerID] == nil {
		t.Fatal("worker retained no Pod exit confirmation")
	}
	st.Machines[workerID].PodDeleted = true
	if err := s.pruneStoppedClusterWorkers(ctx, st, cluster); err != nil {
		t.Fatal(nasTableFailure(err))
	}
	if st.Machines[workerID] != nil || scriptStateFixture(t, owner, old) != "canceled" || s.scriptActiveSlots(workerID) != 0 {
		t.Fatal("worker pruning failed to settle the old run")
	}
	advanceScriptFixture(t, f)
	if scriptStateFixture(t, owner, replacement) != "starting" {
		t.Fatal("replacement remained blocked after Pod exit")
	}
}

func TestNASReviewSessionRunInheritsHopAndRoot(t *testing.T) {
	f, owner, project, machine, node := nasMessages(t, false)
	source := fixtureSource(t, owner, project, "Session script hop")
	session := fixtureSession(t, owner, project, machine)
	token := runtimeTokenFor(t, f, machine, node, session)
	f.event(machine, node, session, "review-native", "native_session", map[string]any{"nativeSessionId": "review-session"})
	f.event(machine, node, session, "review-idle", "status", map[string]any{"status": "idle"})
	fixtureSubscription(t, owner, source, "session", session, nil)
	s := f.server
	ctx := context.Background()
	src, err := loadEventSource(ctx, s.messages.pg, source)
	if err != nil {
		t.Fatal(nasTableFailure(err))
	}
	var event PlatformEvent
	err = pgx.BeginFunc(ctx, s.messages.pg, func(tx pgx.Tx) error {
		var err error
		event, _, err = emitEventTx(ctx, tx, src, eventEmitInput{Summary: "A chained event", allowedScopes: []string{"scripts", "messages"}}, maxAutoHops-2, "evt_review_root", f.clock)
		return err
	})
	if err != nil || !fixtureDeliver(t, f) {
		t.Fatal("could not deliver the chained event", nasTableFailure(err))
	}
	code, out := f.request("GET", "/api/v1/memory/scopes", token, "", nil)
	expect(t, code, 403, out)
	code, out = f.request("POST", "/api/v1/runtime/sessions/start", token, f.key(), map[string]any{})
	expect(t, code, 403, out)
	script := newScriptFixture(t, owner, map[string]any{"projectId": project, "machineId": machine})
	path := "/api/v1/scripts/" + script + "/run"
	code, out = f.request("POST", path, token, "", nil)
	expect(t, code, 201, out)
	run := out["run"].(map[string]any)
	if run["hopCount"] != float64(event.HopCount+1) || run["rootEventId"] != event.RootEventID {
		t.Fatal(run)
	}
	advanceScriptFixture(t, f)
	base := "/api/v1/machines/" + machine + "/script-runs/" + run["id"].(string)
	code, out = f.request("GET", base+"/payload", node, "", nil)
	expect(t, code, 200, out)
	runToken := out["sessionToken"].(string)
	code, out = f.request("GET", "/api/v1/assets?projectId="+project, runToken, "", nil)
	expect(t, code, 403, out)
	code, out = f.request("POST", "/api/v1/event-sources/"+source+"/emit", runToken, "", map[string]string{"summary": "Reached the breaker"})
	expect(t, code, 201, out)
	emitted := out["event"].(map[string]any)
	if emitted["hopCount"] != float64(maxAutoHops) || emitted["rootEventId"] != event.RootEventID || emitted["circuitBroken"] != true || fixtureDeliver(t, f) {
		t.Fatal("script failed to honor session event circuit", emitted)
	}
	s.store.state.Sessions[session].AutoHopCount = maxAutoHops - 1
	code, out = f.request("POST", path, token, "", nil)
	expect(t, code, 409, out)
}
