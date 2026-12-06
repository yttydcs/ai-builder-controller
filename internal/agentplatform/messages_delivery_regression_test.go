package agentplatform

import (
	"context"
	"testing"
	"time"
)

func TestMessageTableDeliveryReleasesRuntimeLockWhileWaiting(t *testing.T) {
	f, owner, project, _, _ := nasMessages(t, true)
	source := fixtureSource(t, owner, project, "Table event")
	path := "/api/v1/event-sources/" + source
	created := scriptRequest(t, owner, "POST", path+"/create-standard-table", nil, 201)
	table := created["table"].(map[string]any)["id"].(string)
	if !f.server.messages.hasActiveConsumer("event_source", source, project, owner.userID, "test") {
		t.Fatal("the newly committed standard subscription was not indexed")
	}
	scriptRequest(t, owner, "POST", path+"/emit", map[string]any{"summary": "Queued table row"}, 201)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	release, err := f.server.tables.enterTableWrite(ctx, table)
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		_, err := f.server.deliverNextEvent(ctx)
		result <- err
	}()
	deadline := time.Now().Add(5 * time.Second)
	waiting := false
	for time.Now().Before(deadline) {
		f.server.tables.mu.Lock()
		waiting = f.server.tables.writeGates[table].requests == 2
		f.server.tables.mu.Unlock()
		if waiting {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	acquired := f.server.store.mu.TryLock()
	if acquired {
		f.server.store.mu.Unlock()
	}
	release()
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	if !waiting || !acquired {
		t.Fatalf("waiting table delivery held the runtime lock: waiting=%v lockAvailable=%v", waiting, acquired)
	}
}

func TestMessageBulkScriptSchedulingYieldsToRealtime(t *testing.T) {
	f, owner, project, machine, node := nasMessages(t, false)
	f.server.store.state.Machines[machine].Machine.ControllerURL = "http://controller"
	script := newScriptFixture(t, owner, map[string]any{"projectId": project})
	source := fixtureSource(t, owner, project, "Realtime script")
	fixtureSubscription(t, owner, source, "script", script, nil)
	emit := func() {
		scriptRequest(t, owner, "POST", "/api/v1/event-sources/"+source+"/emit", map[string]any{"summary": "Realtime script"}, 201)
	}
	eventRun := func(skip string) string {
		t.Helper()
		var id string
		if err := f.server.messages.pg.QueryRow(context.Background(), `SELECT id FROM aib_script_runs
 WHERE script_id=$1 AND triggered_by_kind='event' AND id<>$2`, script, skip).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	id := scriptRequest(t, owner, "POST", batchTestPath, map[string]any{
		"projectId": project, "name": "Batch", "sourceKind": "manual_items", "targetKind": "script", "targetId": script,
		"manualItems": []map[string]any{{"itemKey": "batch"}},
	}, 201)["run"].(map[string]any)["id"].(string)
	emit()
	advanceBatchFixture(t, f, false)
	if !fixtureDeliver(t, f) {
		t.Fatal("realtime event did not enqueue")
	}
	advanceBatchFixture(t, f, false)
	first := eventRun("")
	batchCompleteFixtureScript(t, f, machine, node, first, "succeeded", "realtime")
	advanceBatchFixture(t, f, true)
	batchID := batchScriptID(t, f, id, "batch")
	emit()
	if !fixtureDeliver(t, f) {
		t.Fatal("second realtime event did not enqueue")
	}
	advanceScriptFixture(t, f)
	if scriptStateFixture(t, owner, eventRun(first)) != "starting" || scriptStateFixture(t, owner, batchID) != "queued" {
		t.Fatal("an older bulk script overtook a ready realtime script")
	}
}

func TestMessageBackpressureStaysInCurrentLane(t *testing.T) {
	f, owner, project, machine, _ := nasMessages(t, false)
	session := fixtureSession(t, owner, project, machine)
	f.server.store.state.Sessions[session].Inbox = make([]InboxEnvelope, 64)
	source := fixtureSource(t, owner, project, "Delivery backpressure")
	for _, class := range []string{"notification", "bulk"} {
		scriptRequest(t, owner, "POST", "/api/v1/messages/routes", map[string]any{
			"projectId": project, "name": class, "deliveryClass": class,
			"sources": []map[string]string{{"sourceKind": "event_source", "sourceRef": source}},
			"targets": []map[string]string{{"targetKind": "session", "targetId": session}},
		}, 201)
	}
	emit := func() {
		scriptRequest(t, owner, "POST", "/api/v1/event-sources/"+source+"/emit", map[string]any{"summary": "Queued"}, 201)
	}
	emit()
	emit()
	ctx := context.Background()
	if worked, err := f.server.deliverNextEventInLane(ctx, "bulk"); err != nil || !worked {
		t.Fatalf("bulk delivery: worked=%v err=%v", worked, err)
	}
	var bulk, realtime int
	err := f.server.messages.pg.QueryRow(ctx, `SELECT
 count(*) FILTER (WHERE lane='bulk' AND next_retry_at=$1),
 count(*) FILTER (WHERE lane='realtime' AND next_retry_at=$2)
 FROM aib_event_deliveries WHERE status='pending' AND attempts=0`, f.now().Add(time.Second), f.now()).Scan(&bulk, &realtime)
	if err != nil || bulk != 2 || realtime != 2 {
		t.Fatalf("unexpected lane dates after backpressure: bulk=%d realtime=%d err=%v", bulk, realtime, err)
	}
	if worked, err := f.server.deliverNextEventInLane(ctx, "realtime"); err != nil || !worked {
		t.Fatalf("realtime delivery could not claim its own pending work: %v %v", worked, err)
	}
}

func TestScriptParallelBulkReservesRealtimeSlot(t *testing.T) {
	f, owner, project, machine, _ := nasMessages(t, false)
	f.server.store.state.Machines[machine].Machine.ControllerURL = "http://controller"
	script := newScriptFixture(t, owner, map[string]any{
		"projectId": project, "concurrencyPolicy": "parallel", "maxParallel": 3,
	})
	batch := scriptRequest(t, owner, "POST", batchTestPath, map[string]any{
		"projectId": project, "name": "Capacity test", "sourceKind": "manual_items", "targetKind": "script", "targetId": script,
		"maxConcurrency": 2, "manualItems": []map[string]string{{"itemKey": "first"}, {"itemKey": "second"}},
	}, 201)["run"].(map[string]any)["id"].(string)
	advanceBatchFixture(t, f, true)
	advanceBatchFixture(t, f, true)
	source := fixtureSource(t, owner, project, "Bulk script source")
	scriptRequest(t, owner, "POST", "/api/v1/messages/routes", map[string]any{
		"projectId": project, "name": "Bulk script", "deliveryClass": "bulk",
		"sources": []map[string]string{{"sourceKind": "event_source", "sourceRef": source}},
		"targets": []map[string]string{{"targetKind": "script", "targetId": script}},
	}, 201)
	event := scriptRequest(t, owner, "POST", "/api/v1/event-sources/"+source+"/emit", map[string]string{"summary": "Queue script"}, 201)["event"].(map[string]any)
	ctx := context.Background()
	if worked, err := f.server.deliverNextEventInLane(ctx, "bulk"); err != nil || !worked {
		t.Fatalf("failed to enqueue bulk script from the delivery lane: %v %v", worked, err)
	}
	var routed string
	if err := f.server.messages.pg.QueryRow(ctx, "SELECT id FROM aib_script_runs WHERE trigger_event_id=$1", event["id"]).Scan(&routed); err != nil {
		t.Fatal(err)
	}
	ids := []string{batchScriptID(t, f, batch, "first"), batchScriptID(t, f, batch, "second"), routed}
	for range ids {
		advanceScriptFixture(t, f)
	}
	queued := ""
	started := 0
	for _, id := range ids {
		switch state := scriptStateFixture(t, owner, id); state {
		case "queued":
			queued = id
		case "starting":
			started++
		default:
			t.Fatalf("unexpected bulk run status %q", state)
		}
	}
	if started != 2 || queued == "" {
		t.Fatalf("bulk did not leave one slot: starting=%d, queued=%q", started, queued)
	}
	realtime := scriptRunFixture(t, owner, script)
	advanceScriptFixture(t, f)
	if scriptStateFixture(t, owner, realtime) != "starting" || scriptStateFixture(t, owner, queued) != "queued" {
		t.Fatal("realtime script could not start in the reserved slot")
	}
}

func TestMessageBatchSkipsOnlyScriptsWithRealtimeWork(t *testing.T) {
	f, owner, project, _, _ := nasMessages(t, false)
	otherProject := owner.project("Independent batch project")
	blockedScript := newScriptFixture(t, owner, map[string]any{"projectId": project})
	readyScript := newScriptFixture(t, owner, map[string]any{"projectId": otherProject})
	unrelatedScript := newScriptFixture(t, owner, map[string]any{"projectId": otherProject})
	batch := func(project, script, name string) string {
		t.Helper()
		return scriptRequest(t, owner, "POST", batchTestPath, map[string]any{
			"projectId": project, "name": name, "sourceKind": "manual_items", "targetKind": "script", "targetId": script,
			"manualItems": []map[string]string{{"itemKey": "item"}},
		}, 201)["run"].(map[string]any)["id"].(string)
	}
	blocked := batch(project, blockedScript, "Oldest batch")
	f.advance(time.Second)
	ready := batch(otherProject, readyScript, "Independent batch")
	emit := func(project, script string) {
		t.Helper()
		source := fixtureSource(t, owner, project, "Realtime event")
		fixtureSubscription(t, owner, source, "script", script, nil)
		scriptRequest(t, owner, "POST", "/api/v1/event-sources/"+source+"/emit", map[string]string{"summary": "Realtime work"}, 201)
	}
	emit(project, blockedScript)
	emit(otherProject, unrelatedScript)

	advanceBatchFixture(t, f, true)
	_ = batchScriptID(t, f, ready, "item")
	advanceBatchFixture(t, f, false)
	state := scriptRequest(t, owner, "GET", batchTestPath+"/"+blocked, nil, 200)["run"].(map[string]any)
	if state["pendingItems"] != float64(1) || state["runningItems"] != float64(0) {
		t.Fatal(state)
	}
}

func TestScriptExecutorReservesRealtimeSlotAcrossScripts(t *testing.T) {
	f, owner, project, machine, _ := nasMessages(t, false)
	f.server.store.state.Machines[machine].Machine.Capacity = 2
	newScript := func() string {
		t.Helper()
		return newScriptFixture(t, owner, map[string]any{"projectId": project, "machineId": machine})
	}
	batchScript, bulkScript, realtimeScript := newScript(), newScript(), newScript()
	run := scriptRequest(t, owner, "POST", batchTestPath, map[string]any{
		"projectId": project, "name": "Executor capacity", "sourceKind": "manual_items", "targetKind": "script", "targetId": batchScript,
		"manualItems": []map[string]string{{"itemKey": "batch"}},
	}, 201)["run"].(map[string]any)["id"].(string)
	advanceBatchFixture(t, f, true)
	batch := batchScriptID(t, f, run, "batch")
	source := fixtureSource(t, owner, project, "Bulk event source")
	scriptRequest(t, owner, "POST", "/api/v1/messages/routes", map[string]any{
		"projectId": project, "name": "Bulk work", "deliveryClass": "bulk",
		"sources": []map[string]string{{"sourceKind": "event_source", "sourceRef": source}},
		"targets": []map[string]string{{"targetKind": "script", "targetId": bulkScript}},
	}, 201)
	event := scriptRequest(t, owner, "POST", "/api/v1/event-sources/"+source+"/emit", map[string]string{"summary": "Bulk work"}, 201)["event"].(map[string]any)
	ctx := context.Background()
	if worked, err := f.server.deliverNextEventInLane(ctx, "bulk"); !worked || err != nil {
		t.Fatalf("bulk route did not enqueue the script: %v %v", worked, err)
	}
	var bulk string
	if err := f.server.messages.pg.QueryRow(ctx, "SELECT id FROM aib_script_runs WHERE trigger_event_id=$1", event["id"]).Scan(&bulk); err != nil {
		t.Fatal(err)
	}

	advanceScriptFixture(t, f)
	advanceScriptFixture(t, f)
	if scriptStateFixture(t, owner, batch) != "starting" || scriptStateFixture(t, owner, bulk) != "queued" {
		t.Fatal("bulk work filled the executor across independent scripts")
	}
	realtime := scriptRunFixture(t, owner, realtimeScript)
	advanceScriptFixture(t, f)
	if scriptStateFixture(t, owner, realtime) != "starting" || scriptStateFixture(t, owner, bulk) != "queued" {
		t.Fatal("realtime script could not use the executor's reserved slot")
	}
}

func TestScriptExecutorReservesLastSlotWithSessionAndRealtimeOccupancy(t *testing.T) {
	f, owner, project, machine, _ := nasMessages(t, false)
	f.server.store.state.Machines[machine].Machine.Capacity = 3
	fixtureSession(t, owner, project, machine)
	newScript := func() string {
		t.Helper()
		return newScriptFixture(t, owner, map[string]any{"projectId": project, "machineId": machine})
	}
	first := scriptRunFixture(t, owner, newScript())
	advanceScriptFixture(t, f)
	if scriptStateFixture(t, owner, first) != "starting" {
		t.Fatal("first realtime script did not start")
	}
	target := newScript()
	run := scriptRequest(t, owner, "POST", batchTestPath, map[string]any{
		"projectId": project, "name": "Shared executor", "sourceKind": "manual_items", "targetKind": "script", "targetId": target,
		"manualItems": []map[string]string{{"itemKey": "batch"}},
	}, 201)["run"].(map[string]any)["id"].(string)
	advanceBatchFixture(t, f, true)
	batch := batchScriptID(t, f, run, "batch")
	advanceScriptFixture(t, f)
	if scriptStateFixture(t, owner, batch) != "queued" {
		t.Fatal("batch used the slot reserved alongside a session and realtime script")
	}
	second := scriptRunFixture(t, owner, newScript())
	advanceScriptFixture(t, f)
	if scriptStateFixture(t, owner, second) != "starting" || scriptStateFixture(t, owner, batch) != "queued" {
		t.Fatal("realtime work could not use the last executor slot")
	}
}

func TestScriptBulkCancelPreviousPreservesRealtimeRuns(t *testing.T) {
	f, owner, project, machine, _ := nasMessages(t, false)
	script := newScriptFixture(t, owner, map[string]any{
		"projectId": project, "machineId": machine, "concurrencyPolicy": "cancel_previous",
	})
	realtime := scriptRunFixture(t, owner, script)
	advanceScriptFixture(t, f)
	source := fixtureSource(t, owner, project, "Bulk replace source")
	scriptRequest(t, owner, "POST", "/api/v1/messages/routes", map[string]any{
		"projectId": project, "name": "Bulk replace", "deliveryClass": "bulk",
		"sources": []map[string]string{{"sourceKind": "event_source", "sourceRef": source}},
		"targets": []map[string]string{{"targetKind": "script", "targetId": script}},
	}, 201)
	emit := func(summary string) string {
		t.Helper()
		event := scriptRequest(t, owner, "POST", "/api/v1/event-sources/"+source+"/emit", map[string]string{"summary": summary}, 201)["event"].(map[string]any)
		ctx := context.Background()
		if worked, err := f.server.deliverNextEventInLane(ctx, "bulk"); !worked || err != nil {
			t.Fatalf("bulk route did not enqueue a script: %v %v", worked, err)
		}
		var id string
		if err := f.server.messages.pg.QueryRow(ctx, "SELECT id FROM aib_script_runs WHERE trigger_event_id=$1", event["id"]).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	firstBulk := emit("First bulk run")
	if scriptStateFixture(t, owner, realtime) != "starting" || scriptStateFixture(t, owner, firstBulk) != "queued" {
		t.Fatal("the first bulk run canceled realtime work")
	}
	secondBulk := emit("Second bulk run")
	if scriptStateFixture(t, owner, realtime) != "starting" || scriptStateFixture(t, owner, firstBulk) != "canceled" ||
		scriptStateFixture(t, owner, secondBulk) != "queued" {
		t.Fatal("bulk cancel_previous did not limit cancellation to previous bulk work")
	}
}
