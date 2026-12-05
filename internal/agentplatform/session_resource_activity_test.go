package agentplatform

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func sessionActivities(t *testing.T, owner *accountClient, session string) []map[string]any {
	t.Helper()
	page := scriptRequest(t, owner, "GET", "/api/v1/sessions/"+session+"/events", nil, 200)
	var activities []map[string]any
	for _, value := range page["events"].([]any) {
		event := value.(map[string]any)
		if event["type"] == "resource_activity" {
			activities = append(activities, event["data"].(map[string]any))
		}
	}
	return activities
}

func TestResourceActivityFilesMemoryAndPublicHistory(t *testing.T) {
	f := setup(t)
	machine, node, report := f.machine("linux", 4)
	enableM1(f, machine, node, report)
	owner := newAccount(f, "activity-owner@example.test", "bootstrap", "")
	project := owner.project("Resources")
	scriptRequest(t, owner, "POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": machine, "cwd": "/work"}, 201)
	session := fixtureSession(t, owner, project, machine)
	token := runtimeTokenFor(t, f, machine, node, session)
	call := func(method, path string, body any, want int) map[string]any {
		t.Helper()
		status, result := f.request(method, path, token, f.key(), body)
		expect(t, status, want, result)
		return result
	}
	f.server.store.mu.Lock()
	changed := f.server.runtimeChangeChannel()
	f.server.store.mu.Unlock()
	scriptRequest(t, owner, "POST", "/api/v1/assets", fileUpload(project, "browser.txt"), 201)
	asset := call("POST", "/api/v1/assets", fileUpload(project, "upload.txt"), 201)["asset"].(map[string]any)["id"].(string)
	select {
	case <-changed:
	default:
		t.Fatal("committed resource activity did not notify readers")
	}
	call("GET", "/api/v1/assets/"+asset, nil, 200)
	call("POST", "/api/v1/assets/"+asset+"/delete", map[string]any{"expectedVersion": 1}, 200)

	volume := "vol_project_" + project
	drive := "/api/v1/storage/volumes/" + volume
	req := httptest.NewRequest("PUT", drive+"/upload?path=/note.txt", strings.NewReader("note"))
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	f.server.ServeHTTP(w, req)
	expect(t, w.Code, 200, w.Body.String())
	call("PUT", drive+"/text", map[string]any{"path": "/note.txt", "content": "revised"}, 200)
	call("GET", drive+"/text?path=/note.txt", nil, 200)
	call("POST", drive+"/delete", map[string]any{"path": "/note.txt"}, 200)

	item := memoryItemBody("project", project, "Note", "Brief", "private memory body", nil)
	const memory = "/api/v1/memory/items"
	id := call("POST", memory, item, 201)["item"].(map[string]any)["id"].(string)
	call("GET", memory+"/"+id, nil, 200)
	mcp := func(name string, args map[string]any, failed bool) map[string]any {
		t.Helper()
		result := call("POST", "/api/v1/mcp/memory", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": name, "arguments": args}}, 200)["result"].(map[string]any)
		if result["isError"] != failed {
			t.Fatal(result)
		}
		return result
	}
	item["id"], item["summary"], item["expectedVersion"] = id, "Revised brief", 1
	mcp("memory_save", item, false)
	// Runtime credentials deliberately lack memory delete permission. The
	// instrumentation must not add permission or publish a failed mutation.
	mcp("memory_delete", map[string]any{"id": id, "expectedVersion": 2}, true)

	// If only the session store fails, the asset commit must still succeed.
	badStatePath := filepath.Join(t.TempDir(), "missing", "state.json")
	f.server.store.mu.Lock()
	statePath := f.server.store.path
	f.server.store.path = badStatePath
	f.server.store.mu.Unlock()
	unlogged := call("POST", "/api/v1/assets", fileUpload(project, "unlogged.txt"), 201)["asset"].(map[string]any)["id"].(string)
	f.server.store.mu.Lock()
	f.server.store.path = statePath
	f.server.store.mu.Unlock()

	f.restart()
	call("GET", "/api/v1/assets/"+unlogged, nil, 200)
	got := sessionActivities(t, owner, session)
	want := []string{"file:uploaded", "file:deleted", "drive_file:uploaded", "drive_file:uploaded", "drive_file:deleted", "memory:created", "memory:updated"}
	if len(got) != len(want) {
		t.Fatal(got)
	}
	for i, activity := range got {
		if fmt.Sprint(activity["resourceKind"], ":", activity["action"]) != want[i] || activity["scope"] != "project" || activity["projectId"] != project {
			t.Fatal(i, activity)
		}
	}
	meta := func(i int) map[string]any { return got[i]["meta"].(map[string]any) }
	if got[0]["resourceId"] != asset || meta(0)["size"] != float64(len("project file")) || meta(0)["previewable"] != false ||
		got[2]["resourceId"] != volume+":/note.txt" || meta(3)["size"] != float64(len("revised")) || meta(3)["path"] != "/note.txt" ||
		meta(6)["version"] != float64(2) || meta(6)["prevVersion"] != float64(1) || meta(6)["summary"] != "Revised brief" {
		t.Fatal(got)
	}
	func() {
		s := f.server
		s.store.mu.Lock()
		defer s.store.mu.Unlock()
		st := &s.store.state
		page := s.publicSharePage(st, &sessionShareRecord{Share: SessionShare{SessionID: session, ContentMode: "live", Permission: "read"}}, 0, nil)
		events := page["events"].([]Event)
		if events[len(events)-1].Type != "resource_activity" || s.sessionReadView(st.Sessions[session]).LastResultSequence != 0 {
			t.Fatal("activity was dropped from a live public view or counted as an assistant result")
		}
		raw, _ := json.Marshal(events)
		if strings.Contains(string(raw), "private memory body") || strings.Contains(string(raw), token) {
			t.Fatal("non-public content was copied into resource activity")
		}
	}()
}

func TestNASResourceActivityTablesAndMessaging(t *testing.T) {
	f, owner, project, machine, node := nasMessages(t, true)
	tablesStore := f.server.tables
	patchCtx, cancel := context.WithCancel(context.Background())
	tablesStore.patchCtx = patchCtx
	t.Cleanup(func() {
		cancel()
		tablesStore.patchWorkers.Wait()
	})
	session := fixtureSession(t, owner, project, machine)
	token := runtimeTokenFor(t, f, machine, node, session)
	call := func(method, path string, body any, want int) map[string]any {
		t.Helper()
		status, result := f.request(method, path, token, f.key(), body)
		expect(t, status, want, result)
		return result
	}
	const tables = "/api/v1/tables"
	cols := make([]map[string]string, 6)
	for i := range cols {
		cols[i] = map[string]string{"name": fmt.Sprint("Text ", i), "type": "text"}
	}
	table := call("POST", tables, map[string]any{"projectId": project, "name": "Activity table", "columns": cols}, 201)["table"].(map[string]any)
	base := tables + "/" + table["id"].(string)
	call("GET", tables+"?projectId="+project, nil, 200)
	call("GET", base, nil, 200)
	call("POST", base, map[string]any{"name": "Renamed table"}, 200)
	col := call("POST", base+"/columns", map[string]any{"name": "Extra", "type": "text"}, 201)["column"].(map[string]any)["id"].(string)
	call("POST", base+"/columns/"+col, map[string]any{"name": "Extra edited"}, 200)
	call("POST", base+"/columns/"+col+"/delete", nil, 200)
	row := call("POST", base+"/rows/append", map[string]any{"rows": []any{map[string]any{"Title": "One"}}}, 200)["rowIds"].([]any)[0].(string)
	call("GET", base+"/rows/"+row, nil, 200)
	call("POST", base+"/query", map[string]any{"limit": 1}, 200)
	call("POST", base+"/rows/patch", map[string]any{"rows": []any{map[string]any{"rowId": row, "cells": map[string]any{"Title": "Patched"}}}}, 200)
	call("POST", base+"/rows/upsert", map[string]any{"rows": []any{map[string]any{"Title": "Upserted"}}}, 200)
	call("POST", base+"/rows/delete", map[string]any{"rowIds": []string{row}}, 200)
	call("POST", base+"/delete", nil, 200)

	source := fixtureSource(t, owner, project, "Event source")
	payload := map[string]any{"summary": strings.Repeat("事", 121), "dedupKey": "one", "payload": map[string]any{"private": "excluded"}}
	ev := call("POST", "/api/v1/event-sources/"+source+"/emit", payload, 201)["event"].(map[string]any)["id"].(string)
	call("POST", "/api/v1/event-sources/"+source+"/emit", payload, 200)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	defer receiver.Close()
	channel := fixtureChannel(t, owner, project, map[string]any{"webhookUrl": receiver.URL + "/record"}, false, true)["id"].(string)
	call("POST", "/api/v1/channels/"+channel+"/send", map[string]any{"text": strings.Repeat("信", 121)}, 200)

	got := sessionActivities(t, owner, session)
	want := []string{"table:created", "table:updated", "table:updated", "table:updated", "table:updated", "table:written", "table:written", "table:written", "table:written", "table:deleted", "event:sent", "channel_message:sent"}
	if len(got) != len(want) {
		t.Fatal(got)
	}
	for i, activity := range got {
		if fmt.Sprint(activity["resourceKind"], ":", activity["action"]) != want[i] {
			t.Fatal(i, activity)
		}
	}
	meta := func(i int) map[string]any { return got[i]["meta"].(map[string]any) }
	if len(meta(0)["columns"].([]any)) != 6 || meta(0)["columnCount"] != float64(7) || meta(2)["deltaCols"] != float64(1) ||
		meta(3)["deltaCols"] != float64(0) || meta(4)["deltaCols"] != float64(-1) || meta(5)["rowCount"] != float64(1) ||
		meta(6)["deltaRows"] != float64(1) || meta(7)["rowCount"] != float64(2) || meta(8)["deltaRows"] != float64(-1) ||
		meta(9)["columnCount"] != float64(7) || meta(9)["rowCount"] != float64(1) || got[10]["resourceId"] != ev ||
		meta(10)["summary"] != strings.Repeat("事", 120) || meta(10)["sourceId"] != source ||
		got[11]["resourceId"] != channel || meta(11)["summary"] != strings.Repeat("信", 120) {
		t.Fatal(got)
	}
}
