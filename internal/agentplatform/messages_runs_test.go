package agentplatform

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

const batchTestPath = "/api/v1/messages/runs"

func advanceBatchFixture(t *testing.T, f *fixture, want bool) {
	t.Helper()
	worked, err := f.server.advanceMessageBatch(context.Background())
	if err != nil || worked != want {
		t.Fatalf("advance batch: worked=%v want=%v, %v", worked, want, err)
	}
}

func batchScriptID(t *testing.T, f *fixture, run, key string) string {
	t.Helper()
	var id string
	if err := f.server.messages.pg.QueryRow(context.Background(),
		"SELECT script_run_id FROM aib_work_items WHERE run_id=$1 AND item_key=$2", run, key).Scan(&id); err != nil || id == "" {
		t.Fatalf("item %s has no associated script run: %v", key, err)
	}
	return id
}

func batchCompleteFixtureScript(t *testing.T, f *fixture, machine, node, id, status, stdout string) {
	t.Helper()
	advanceScriptFixture(t, f)
	path := "/api/v1/machines/" + machine + "/script-runs/" + id
	code, value := f.request("GET", path+"/payload", node, "", nil)
	expect(t, code, 200, value)
	instance := f.server.store.state.Machines[machine].Machine.InstanceID
	send := func(sequence int, kind string, body map[string]any) {
		t.Helper()
		body["type"], body["seq"], body["instanceId"] = kind, sequence, instance
		code, data := f.request("POST", path+"/events", node, "", body)
		expect(t, code, 200, data)
	}
	send(1, "started", map[string]any{})
	send(2, "log", map[string]any{"stream": "stdout", "chunk": stdout})
	exit := 0
	if status == "failed" {
		exit = 1
	}
	send(3, "finished", map[string]any{"status": status, "exitCode": exit})
}

func TestMessageBatchManualPauseRetryCancelAndRealtime(t *testing.T) {
	f, owner, project, machine, node := nasMessages(t, false)
	f.server.store.state.Machines[machine].Machine.ControllerURL = "http://controller"
	script := newScriptFixture(t, owner, map[string]any{"projectId": project})
	var notifications atomic.Int32
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		notifications.Add(1)
		w.WriteHeader(200)
	}))
	defer hook.Close()
	channel := fixtureChannel(t, owner, project, map[string]any{"webhookUrl": hook.URL}, false, true)["id"].(string)
	sess := fixtureSession(t, owner, project, machine)
	createSessionMessageRoute(t, owner, project, sess, []map[string]any{{"targetKind": "channel", "targetId": channel}}, 0)
	src := fixtureSource(t, owner, project, "Summary")
	route := scriptRequest(t, owner, "POST", "/api/v1/messages/routes", map[string]any{
		"projectId": project, "name": "Summary", "deliveryClass": "bulk",
		"sources": []map[string]any{{"sourceKind": "event_source", "sourceRef": src, "emitterMode": "stream"}},
		"targets": []map[string]any{{"targetKind": "channel", "targetId": channel}},
	}, 201)["route"].(map[string]any)["id"]
	id := scriptRequest(t, owner, "POST", batchTestPath, map[string]any{
		"projectId": project, "name": "Manual cases", "sourceKind": "manual_items", "targetKind": "script", "targetId": script,
		"maxConcurrency": 2, "summaryRouteId": route,
		"manualItems": []map[string]any{{"itemKey": "a", "input": map[string]any{"case": 1}}, {"itemKey": "b"}, {"itemKey": "c"}},
	}, 201)["run"].(map[string]any)["id"].(string)
	path := batchTestPath + "/" + id
	advanceBatchFixture(t, f, true)
	advanceBatchFixture(t, f, true)
	advanceBatchFixture(t, f, false)
	current := scriptRequest(t, owner, "GET", path, nil, 200)["run"].(map[string]any)
	if current["runningItems"] != float64(2) || current["pendingItems"] != float64(1) {
		t.Fatal(current)
	}
	emitMessageQuestion(t, owner, sess)
	if !fixtureDeliver(t, f) || notifications.Load() != 1 {
		t.Fatal("realtime delivery did not proceed with a full batch")
	}

	scriptRequest(t, owner, "POST", path+"/pause", nil, 200)
	failed := batchScriptID(t, f, id, "a")
	batchCompleteFixtureScript(t, f, machine, node, failed, "failed", "first attempt")
	advanceBatchFixture(t, f, true)
	advanceBatchFixture(t, f, false)
	if got := scriptRequest(t, owner, "POST", path+"/retry-failed", nil, 200); got["retried"] != float64(1) {
		t.Fatal(got)
	}
	advanceBatchFixture(t, f, false)
	scriptRequest(t, owner, "POST", path+"/resume", nil, 200)
	advanceBatchFixture(t, f, true)
	batchCompleteFixtureScript(t, f, machine, node, batchScriptID(t, f, id, "b"), "succeeded", "b")
	advanceBatchFixture(t, f, true)
	advanceBatchFixture(t, f, true)
	retry := batchScriptID(t, f, id, "a")
	if retry == failed {
		t.Fatal("retry reused the original script run")
	}
	batchCompleteFixtureScript(t, f, machine, node, batchScriptID(t, f, id, "c"), "succeeded", "c")
	advanceBatchFixture(t, f, true)
	batchCompleteFixtureScript(t, f, machine, node, retry, "succeeded", "completed")
	advanceBatchFixture(t, f, true)
	advanceBatchFixture(t, f, true)
	got := scriptRequest(t, owner, "GET", path, nil, 200)
	current = got["run"].(map[string]any)
	items := got["items"].([]any)
	if current["status"] != "completed" || current["succeededItems"] != float64(3) ||
		items[0].(map[string]any)["attempts"] != float64(2) || items[0].(map[string]any)["outputSummary"] != "completed" {
		t.Fatal(got)
	}
	worked, err := f.server.deliverNextEventInLane(context.Background(), "bulk")
	if err != nil || !worked || notifications.Load() != 2 {
		t.Fatalf("expected one summary delivery in the bulk lane: %v, %v", worked, err)
	}
	scriptRequest(t, owner, "GET", batchTestPath+"?scope=project&projectId="+project, nil, 200)
	cancel := scriptRequest(t, owner, "POST", batchTestPath, map[string]any{
		"projectId": project, "name": "Cancel cases", "sourceKind": "manual_items", "targetKind": "script", "targetId": script,
		"manualItems": []map[string]any{{"itemKey": "stop"}, {"itemKey": "wait"}},
	}, 201)["run"].(map[string]any)["id"].(string)
	advanceBatchFixture(t, f, true)
	queued := batchScriptID(t, f, cancel, "stop")
	run := scriptRequest(t, owner, "POST", batchTestPath+"/"+cancel+"/cancel", nil, 200)["run"].(map[string]any)
	if run["status"] != "canceled" || run["canceledItems"] != float64(2) || scriptStateFixture(t, owner, queued) != "canceled" {
		t.Fatal(run)
	}
	advanceBatchFixture(t, f, false)
}

func TestMessageTableBatchWritebackAndChangeGate(t *testing.T) {
	f, owner, project, machine, node := nasMessages(t, true)
	f.server.store.state.Machines[machine].Machine.ControllerURL = "http://controller"
	d := f.server.tables
	d.messageRowsChanged = f.server.emitTableMessageChange
	var cancel context.CancelFunc
	d.patchCtx, cancel = context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); d.patchWorkers.Wait() })
	ctx := context.Background()
	script := newScriptFixture(t, owner, map[string]any{"projectId": project})
	table := tableTestRequest(t, owner, "POST", "/api/v1/tables", map[string]any{
		"projectId": project, "name": "Inputs",
		"columns": []tableColumnInput{testTableColumn("Status", "text"), testTableColumn("Output", "text")},
	}, 201)["table"].(map[string]any)["id"].(string)
	tablePath := "/api/v1/tables/" + table
	summary, err := loadTableWithColumns(ctx, d.pg, table, false)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]string{}
	for _, column := range summary.Columns {
		byName[column.Name] = column.ID
	}
	rows := tableTestRequest(t, owner, "POST", tablePath+"/rows/append", map[string]any{
		"rows": []map[string]any{{"Title": "First"}, {"Title": "Second"}},
	}, 200)["rowIds"].([]any)
	eventCount := func() int {
		t.Helper()
		var total int
		if err := d.pg.QueryRow(ctx, "SELECT count(*) FROM aib_events WHERE event_type='table.rows.changed'").Scan(&total); err != nil {
			t.Fatal(err)
		}
		return total
	}
	if eventCount() != 0 {
		t.Fatal("unobserved table emitted an event")
	}
	runID := scriptRequest(t, owner, "POST", batchTestPath, map[string]any{
		"projectId": project, "name": "Run rows", "sourceKind": "table_view", "sourceRef": table, "targetKind": "script", "targetId": script,
		"sourceConfig":    map[string]any{"rowIds": rows, "limit": 2},
		"writebackConfig": map[string]any{"enabled": true, "statusColumnId": byName["Status"], "outputColumnId": byName["Output"]},
	}, 201)["run"].(map[string]any)["id"].(string)
	scriptRequest(t, owner, "POST", "/api/v1/messages/routes", map[string]any{
		"projectId": project, "name": "Table watcher",
		"sources": []map[string]any{{"sourceKind": "table", "sourceRef": table, "emitterMode": "change"}},
		"targets": []map[string]any{{"targetKind": "in_app", "targetId": "project_editors"}},
	}, 201)
	first, second := rows[0].(string), rows[1].(string)
	tableTestRequest(t, owner, "POST", tablePath+"/rows/patch", map[string]any{
		"patches": []map[string]any{{"rowId": first, "cells": map[string]any{"Title": "Edited"}}},
	}, 200)
	if eventCount() != 1 {
		t.Fatal("an observed table patch did not produce an event")
	}
	for range 2 {
		advanceBatchFixture(t, f, true)
		var key string
		if err := d.pg.QueryRow(ctx, "SELECT item_key FROM aib_work_items WHERE run_id=$1 AND status='running'", runID).Scan(&key); err != nil {
			t.Fatal(err)
		}
		id := batchScriptID(t, f, runID, key)
		var input []byte
		if err := d.pg.QueryRow(ctx, "SELECT input_payload FROM aib_script_runs WHERE id=$1", id).Scan(&input); err != nil {
			t.Fatal(err)
		}
		var snapshot struct {
			RowID   string
			Version int64
			Cells   map[string]any
		}
		if err := json.Unmarshal(input, &snapshot); err != nil || snapshot.RowID != key || snapshot.Version != 1 ||
			key == first && snapshot.Cells[byName["Title"]] != "First" {
			t.Fatalf("script received a mutable or invalid snapshot: %s, %v", input, err)
		}
		batchCompleteFixtureScript(t, f, machine, node, id, "succeeded", "row output")
		advanceBatchFixture(t, f, true)
	}
	advanceBatchFixture(t, f, true)
	got := scriptRequest(t, owner, "GET", batchTestPath+"/"+runID, nil, 200)
	if run := got["run"].(map[string]any); run["status"] != "completed_with_errors" || run["failedItems"] != float64(0) || run["conflictItems"] != float64(1) {
		t.Fatal(got)
	}
	for _, value := range got["items"].([]any) {
		item := value.(map[string]any)
		want := "succeeded"
		if item["itemKey"] == first {
			want = "conflict"
		}
		if item["status"] != want || item["writebackStatus"] != want {
			t.Fatal(item)
		}
	}
	retry := scriptRequest(t, owner, "POST", batchTestPath+"/"+runID+"/retry-failed", nil, 200)
	if retry["retried"] != float64(0) {
		t.Fatal("retry-failed retried a version conflict")
	}
	var written, edited *string
	query := "SELECT cells->>$3 FROM aib_data_rows WHERE table_id=$1 AND row_id=$2"
	if err := d.pg.QueryRow(ctx, query, table, second, byName["Output"]).Scan(&written); err != nil || written == nil || *written != "row output" {
		t.Fatalf("writeback missing: %v, %v", written, err)
	}
	if err := d.pg.QueryRow(ctx, query, table, first, byName["Output"]).Scan(&edited); err != nil || edited != nil {
		t.Fatalf("conflicting row was overwritten: %v, %v", edited, err)
	}
	if eventCount() != 2 {
		t.Fatal(fmt.Errorf("expected patch and successful writeback events, got %d", eventCount()))
	}
	advanceBatchFixture(t, f, false)
}
