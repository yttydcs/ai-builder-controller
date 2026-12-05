package agentplatform

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestTablesUnconfigured(t *testing.T) {
	f := setup(t)
	code, body := f.request("GET", "/api/v1/tables", "", "", nil)
	if code != 503 || errorCode(body) != "DATA_STORE_UNCONFIGURED" {
		t.Fatal(code, body)
	}
}

func nasTables(t *testing.T) (*fixture, *tableStore, *accountClient, tableActor) {
	t.Helper()
	config := os.Getenv("AIB_TABLE_TEST_CONFIG")
	if config == "" {
		local := os.Getenv("LOCALAPPDATA")
		if local == "" {
			t.Skip("LOCALAPPDATA is unavailable for the NAS data-plane fixture")
		}
		config = filepath.Join(local, "AIBuilder", "local", "data-plane-env.json")
	}
	raw, err := os.ReadFile(config)
	if errors.Is(err, os.ErrNotExist) && os.Getenv("AIB_TABLE_TEST_CONFIG") == "" {
		t.Skip("Private NAS data-plane fixture is unavailable")
	}
	if err != nil {
		t.Fatal("could not read the private NAS data-plane fixture")
	}
	var values struct {
		DSN      string `json:"postgresDsn"`
		URL      string `json:"esUrl"`
		User     string `json:"esUser"`
		Password string `json:"esPassword"`
	}
	if json.Unmarshal(raw, &values) != nil {
		t.Fatal("invalid private NAS data-plane fixture")
	}
	f := setup(t)
	f.clock = time.Now().UTC()
	d, err := openTableStore(Config{PostgresDSN: values.DSN, ElasticsearchURL: values.URL, ElasticsearchUser: values.User, ElasticsearchPassword: values.Password, Now: f.server.now})
	if err != nil {
		t.Fatal(err)
	}
	if d == nil {
		t.Fatal("NAS PG and ES configuration is incomplete")
	}
	f.server.tables = d
	namespace, err := newID("tbl_test_")
	if err != nil {
		t.Fatal(err)
	}
	d.outboxPrefix = namespace + "_"
	d.startWorker()
	owner := newAccount(f, "ontology-test@example.test", "bootstrap", "")
	return f, d, owner, tableActor{userID: owner.userID, roles: map[string]string{}}
}

func integrationTable(t *testing.T, d *tableStore, a tableActor, input tableCreateInput) TableSummary {
	t.Helper()
	id, err := newID(d.outboxPrefix)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_, _, err := d.mutate(ctx, id, a, "delete", func(tx pgx.Tx, table *TableSummary) (int, any, error) {
			return 200, nil, removeDataTable(ctx, tx, *table)
		})
		var api *apiError
		if err != nil && (!errors.As(err, &api) || api.status != 404) {
			t.Error("could not delete isolated test table", id, tableDBError(err))
			return
		}
		for {
			_, err = d.flushTableOutbox(ctx)
			if err != nil {
				t.Error("could not flush isolated table cleanup", id, tableDBError(err))
				return
			}
			var pending bool
			if d.pg.QueryRow(ctx, "SELECT EXISTS (SELECT FROM aib_data_outbox WHERE table_id=$1)", id).Scan(&pending) != nil {
				t.Error("could not verify isolated test outbox cleanup")
				return
			}
			if !pending {
				return
			}
			select {
			case <-ctx.Done():
				t.Error("isolated table cleanup timed out", id)
				return
			case <-time.After(100 * time.Millisecond):
			}
		}
	})
	result, err := d.createTable(context.Background(), a, id, input)
	if err != nil {
		t.Fatal(tableDBError(err))
	}
	return result.(map[string]any)["table"].(TableSummary)
}

func tableText(s string) *string { return &s }
func testTableColumn(name, kind string) tableColumnInput {
	return tableColumnInput{Name: tableText(name), Type: tableText(kind)}
}

func tableTestRequest(t *testing.T, c *accountClient, method, path string, input any, want int) map[string]any {
	t.Helper()
	status, result := c.request(method, path, input)
	expect(t, status, want, result)
	return result
}

func nasTableFailure(err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		return fmt.Errorf("PostgreSQL SQLSTATE %s", pg.Code)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	var api *apiError
	if errors.As(err, &api) {
		return api
	}
	return fmt.Errorf("table backend error type %T", err)
}

func TestNASTablesColumnsQueriesAndClaims(t *testing.T) {
	_, d, owner, a := nasTables(t)
	columns := []tableColumnInput{
		testTableColumn("Notes", "long_text"), testTableColumn("Amount", "number"),
		testTableColumn("Paid", "boolean"), testTableColumn("Day", "date"),
		testTableColumn("Instant", "datetime"), testTableColumn("Web", "url"),
		testTableColumn("Contact", "email"), testTableColumn("Metadata", "json"), testTableColumn("Files", "attachment"), testTableColumn("Photos", "image"),
		{Name: tableText("Status"), Type: tableText("single_select"), Config: &tableColumnConfig{AllowAutoCreate: true}},
		{Name: tableText("Tags"), Type: tableText("multi_select"), Config: &tableColumnConfig{AllowAutoCreate: true}},
	}
	table := integrationTable(t, d, a, tableCreateInput{Name: "Rich ontology fixture", Columns: columns})
	base := "/api/v1/tables/" + table.ID
	appendResult := tableTestRequest(t, owner, "POST", base+"/rows/append", map[string]any{"rows": []map[string]any{
		{"Title": "Alpha", "Notes": "线上支付成功", "Amount": 5.5, "Paid": true, "Day": "2026-11-29", "Instant": "2026-11-29T15:00:00+08:00",
			"Web": "https://example.test", "Contact": "test@example.test", "Metadata": map[string]any{"a": true}, "Files": []string{"asset_test"}, "Photos": []string{"asset_test", "https://example.test/chart.png"}, "Tags": []string{"红", "蓝"}, "Status": "完成"},
		{"Title": "Beta", "Notes": "支付退款成功", "Amount": 10, "Paid": false, "Day": "2026-11-30", "Tags": []string{"红"}},
		{"Title": "Gamma", "Notes": "未成功付款", "Amount": 22.75, "Day": "2026-12-01", "Tags": []string{"绿"}},
	}}, 200)
	rev := appendResult["revision"]
	rowID := appendResult["rowIds"].([]any)[0].(string)
	conditions := []struct {
		col, op string
		value   any
		want    int
	}{
		{"Notes", "contains", "支付", 2}, {"Notes", "contains", "支付退款", 1}, {"Notes", "contains", "未", 1},
		{"Amount", "between", []float64{4, 10}, 2}, {"Day", "gte", "2026-11-30", 2},
		{"Tags", "has_any", []string{"蓝", "绿"}, 2}, {"Tags", "has_all", []string{"红", "蓝"}, 1},
		{"Instant", "eq", "2026-11-29T07:00:00Z", 1}, {"Paid", "eq", false, 1}, {"Metadata", "is_not_empty", nil, 1}, {"Photos", "is_not_empty", nil, 1},
		{"Status", "eq", "完成", 1},
	}
	for _, q := range conditions {
		result := tableTestRequest(t, owner, "POST", base+"/query", map[string]any{"minRevision": rev,
			"filter": map[string]any{"column": q.col, "op": q.op, "value": q.value}}, 200)
		if len(result["rows"].([]any)) != q.want || result["total"] != float64(q.want) || result["totalExact"] != true {
			t.Fatal(q, result)
		}
	}
	first := tableTestRequest(t, owner, "POST", base+"/query", map[string]any{"minRevision": rev, "limit": 2, "sort": []any{map[string]string{"column": "Amount", "direction": "desc"}}}, 200)
	if first["hasMore"] != true || len(first["rows"].([]any)) != 2 {
		t.Fatal(first)
	}
	last := tableTestRequest(t, owner, "POST", base+"/query", map[string]any{"cursor": first["nextCursor"], "limit": 2, "sort": []any{map[string]string{"column": "Amount", "direction": "desc"}}}, 200)
	if last["hasMore"] != false || last["rows"].([]any)[0].(map[string]any)["id"] != rowID {
		t.Fatal(last)
	}
	jumped := tableTestRequest(t, owner, "POST", base+"/query", map[string]any{"offset": 2, "limit": 2, "sort": []any{map[string]string{"column": "Amount", "direction": "desc"}}}, 200)
	if jumped["hasMore"] != false || jumped["rows"].([]any)[0].(map[string]any)["id"] != rowID {
		t.Fatal(jumped)
	}

	newText := tableTestRequest(t, owner, "POST", base+"/columns", map[string]any{"name": "Legacy code", "type": "text"}, 201)["column"].(map[string]any)
	tableTestRequest(t, owner, "POST", base+"/rows/patch", map[string]any{"rows": []any{map[string]any{"rowId": rowID, "cells": map[string]any{"Legacy code": "abc"}}}}, 200)
	updatePath := base + "/columns/" + newText["id"].(string)
	body := tableTestRequest(t, owner, "POST", updatePath, map[string]any{"type": "number"}, 422)
	if errorCode(body) != "COLUMN_TYPE_CONFLICT" {
		t.Fatal(body)
	}
	tableTestRequest(t, owner, "POST", updatePath, map[string]any{"name": "Code", "ord": 2}, 200)
	tableTestRequest(t, owner, "POST", base+"/rows/patch", map[string]any{"rows": []any{map[string]any{"rowId": rowID, "cells": map[string]any{"Code": "5.25"}}}}, 200)
	converted := tableTestRequest(t, owner, "POST", updatePath, map[string]any{"type": "number"}, 200)
	newNumber := converted["column"].(map[string]any)
	after := tableTestRequest(t, owner, "GET", base+"/rows/"+rowID, nil, 200)
	if after["row"].(map[string]any)["cells"].(map[string]any)[newNumber["id"].(string)] != 5.25 {
		t.Fatal(after)
	}
	tableTestRequest(t, owner, "POST", updatePath+"/delete", map[string]any{}, 200)
	secondText := tableTestRequest(t, owner, "POST", base+"/columns", map[string]any{"name": "Another code", "type": "text"}, 201)["column"].(map[string]any)
	if newText["esSlot"] == secondText["esSlot"] {
		t.Fatal("dropped ES slot was reused")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	in := tableRowsInput{Rows: []map[string]any{{"Title": "Concurrent row", "Amount": float64(10)}}}
	var wg sync.WaitGroup
	rowIDs := make(chan string, 16)
	errs := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Go(func() {
			_, body, err := d.writeRows(ctx, a, table.ID, "upsert", in)
			if err != nil {
				errs <- nasTableFailure(err)
				return
			}
			rowIDs <- body.(map[string]any)["rowIds"].([]string)[0]
		})
	}
	wg.Wait()
	close(rowIDs)
	if len(errs) > 0 {
		for len(errs) > 0 {
			t.Error(<-errs)
		}
		t.Fatal("concurrent upsert failed")
	}
	t.Log("16 concurrent upserts completed")
	var common string
	for id := range rowIDs {
		if common != "" && common != id {
			t.Fatal("concurrent upsert duplicated a row")
		}
		common = id
	}
	for key, value := range map[string]any{"Notes": "sibling patch", "Paid": true} {
		wg.Go(func() {
			_, _, err := d.writeRows(ctx, a, table.ID, "patch", tableRowsInput{Rows: []map[string]any{{"rowId": common, "cells": map[string]any{key: value}}}})
			if err != nil {
				errs <- nasTableFailure(err)
			}
		})
	}
	wg.Wait()
	if len(errs) > 0 {
		t.Fatal(<-errs)
	}
	read := tableTestRequest(t, owner, "GET", base+"/rows/"+common, nil, 200)["row"].(map[string]any)["cells"].(map[string]any)
	for _, col := range table.Columns {
		if col.Name == "Notes" && read[col.ID] != "sibling patch" || col.Name == "Paid" && read[col.ID] != true {
			t.Fatal("patch clobbered a sibling cell", read)
		}
	}

	batch := make([]map[string]any, 5000)
	for i := range batch {
		batch[i] = map[string]any{"Title": fmt.Sprintf("batch row %d", i)}
	}
	_, bulk, err := d.writeRows(ctx, a, table.ID, "append", tableRowsInput{Rows: batch})
	if err != nil || bulk.(map[string]any)["inserted"] != 5000 {
		t.Fatal("5,000 row append", tableDBError(err))
	}
	claimed := make(chan TableRow, 16*50)
	for i := 0; i < 16; i++ {
		wg.Go(func() {
			_, body, err := d.writeRows(ctx, a, table.ID, "claim", tableRowsInput{Limit: 50, LeaseSeconds: 60})
			if err != nil {
				errs <- nasTableFailure(err)
				return
			}
			for _, row := range body.(map[string]any)["claimed"].([]TableRow) {
				claimed <- row
			}
		})
	}
	wg.Wait()
	close(claimed)
	if len(errs) > 0 {
		t.Fatal(<-errs)
	}
	unique := map[string]bool{}
	for row := range claimed {
		if unique[row.ID] || row.LeaseUntil == nil {
			t.Fatal("duplicate or unleased claim", row.ID)
		}
		unique[row.ID] = true
	}
	if len(unique) != 800 {
		t.Fatal("wrong number of concurrent claims", len(unique))
	}
	lease := tableTestRequest(t, owner, "POST", base+"/rows/claim", map[string]any{"limit": 1}, 200)
	leased := lease["claimed"].([]any)[0].(map[string]any)["id"].(string)
	release := tableTestRequest(t, owner, "POST", base+"/rows/release", map[string]any{"claimToken": lease["claimToken"], "rowIds": []string{leased}}, 200)
	if release["released"] != float64(1) {
		t.Fatal(release)
	}
	deleted := tableTestRequest(t, owner, "POST", base+"/rows/delete", map[string]any{"rowIds": []string{rowID}}, 200)
	gone := tableTestRequest(t, owner, "POST", base+"/query", map[string]any{"minRevision": deleted["revision"], "filter": map[string]any{"column": "Title", "op": "eq", "value": "Alpha"}}, 200)
	if gone["total"] != float64(0) {
		t.Fatal(gone)
	}
}
func TestNASTablesRelationsAndSharing(t *testing.T) {
	f, d, owner, a := nasTables(t)
	project := owner.project("Table project fixture")
	a.roles[project] = "owner"
	viewer := newAccount(f, "table-viewer@example.test", "register", owner.invite(project, "viewer", ""))
	target := integrationTable(t, d, a, tableCreateInput{Name: "Private table B"})
	links := testTableColumn("Related", "relation")
	links.Config = &tableColumnConfig{TargetTableID: target.ID}
	lookup := testTableColumn("Related title", "lookup")
	lookup.Config = &tableColumnConfig{RelationColID: "Related", TargetColumnID: target.PrimaryColID}
	selectColumn := testTableColumn("State", "single_select")
	selectColumn.Config = &tableColumnConfig{AllowAutoCreate: true}
	multiColumn := testTableColumn("Tags", "multi_select")
	multiColumn.Config = &tableColumnConfig{AllowAutoCreate: true}
	table := integrationTable(t, d, a, tableCreateInput{Scope: "project", ProjectID: project, Name: "Shared table A", Columns: []tableColumnInput{links, lookup, selectColumn, multiColumn}})
	base, targetPath := "/api/v1/tables/"+table.ID, "/api/v1/tables/"+target.ID
	targetRows := tableTestRequest(t, owner, "POST", targetPath+"/rows/append", map[string]any{"rows": []any{map[string]any{"Title": "私人支付词"}, map[string]any{"Title": "Second private target"}}}, 200)
	targetRow := targetRows["rowIds"].([]any)[0].(string)
	targetRow2 := targetRows["rowIds"].([]any)[1].(string)
	first := tableTestRequest(t, owner, "POST", base+"/rows/append", map[string]any{"rows": []any{map[string]any{"Title": "linked source", "Related": []string{targetRow, targetRow2}, "State": "Ready", "Tags": []string{"One"}}, map[string]any{"Title": "empty source"}}}, 200)
	source := first["rowIds"].([]any)[0].(string)
	relatedID, lookupID := table.Columns[1].ID, table.Columns[2].ID
	for _, filter := range []map[string]any{
		{"column": "Related", "op": "links_to", "value": targetRow},
		{"column": "Related", "op": "linked_title_contains", "value": "支付"},
	} {
		result := tableTestRequest(t, owner, "POST", base+"/query", map[string]any{"filter": filter, "minRevision": first["revision"]}, 200)
		rows := result["rows"].([]any)
		if len(rows) != 1 {
			t.Fatal(result)
		}
		cells := rows[0].(map[string]any)["cells"].(map[string]any)
		link := cells[relatedID].([]any)[0].(map[string]any)
		if link["id"] != targetRow || link["title"] != "私人支付词" || cells[lookupID].([]any)[0] != "私人支付词" {
			t.Fatal(cells)
		}
	}
	back := tableTestRequest(t, owner, "GET", targetPath+"/rows/"+targetRow, nil, 200)["backlinks"].([]any)
	if len(back) != 1 || back[0].(map[string]any)["rowId"] != source {
		t.Fatal(back)
	}
	// Verify selectColumns omits hidden columns (including relation & lookup) while still filtering on hidden relation column!
	projected := tableTestRequest(t, owner, "POST", base+"/query", map[string]any{
		"filter":        map[string]any{"column": "Related", "op": "links_to", "value": targetRow},
		"selectColumns": []string{"Title"},
		"minRevision":   first["revision"],
	}, 200)
	projRows := projected["rows"].([]any)
	if len(projRows) != 1 {
		t.Fatal(projected)
	}
	projCells := projRows[0].(map[string]any)["cells"].(map[string]any)
	if projCells[table.PrimaryColID] != "linked source" || len(projCells) != 1 {
		t.Fatalf("expected only primary column in projected cells, got %#v", projCells)
	}
	// Verify defaultRowHeight, columnWidths, and columnOrder table layout persistence
	stateID := table.Columns[3].ID
	layoutUpdated := tableTestRequest(t, owner, "POST", base, map[string]any{
		"defaultRowHeight": 64,
		"columnWidths":     map[string]int{relatedID: 280},
		"columnOrder":      []string{table.PrimaryColID, stateID, relatedID, lookupID},
	}, 200)["table"].(map[string]any)
	if layoutUpdated["defaultRowHeight"] != float64(64) {
		t.Fatalf("expected defaultRowHeight=64, got %#v", layoutUpdated["defaultRowHeight"])
	}
	updatedCols := layoutUpdated["columns"].([]any)
	if updatedCols[1].(map[string]any)["id"] != stateID || updatedCols[2].(map[string]any)["config"].(map[string]any)["width"] != float64(280) {
		t.Fatalf("unexpected columnOrder/columnWidths result: %#v", updatedCols)
	}
	for _, column := range []string{"Related", "Related title"} {
		for _, op := range []string{"is_empty", "is_not_empty", "links_to", "linked_title_contains"} {
			forbidden := tableTestRequest(t, viewer, "POST", base+"/query", map[string]any{"filter": map[string]any{"column": column, "op": op, "value": targetRow}}, 403)
			if errorCode(forbidden) != "TARGET_TABLE_FORBIDDEN" {
				t.Fatal(forbidden)
			}
		}
		forbidden := tableTestRequest(t, viewer, "POST", base+"/query", map[string]any{"sort": []any{map[string]string{"column": column}}}, 403)
		if errorCode(forbidden) != "TARGET_TABLE_FORBIDDEN" {
			t.Fatal(forbidden)
		}
	}
	checkRedacted := func(result map[string]any) {
		t.Helper()
		raw, _ := json.Marshal(result)
		if !bytes.Contains(raw, []byte("受限关联")) || bytes.Contains(raw, []byte(targetRow)) ||
			bytes.Contains(raw, []byte(target.ID)) || bytes.Contains(raw, []byte(targetRow2)) || bytes.Contains(raw, []byte("私人支付词")) {
			t.Fatal("private relation was not redacted")
		}
		for _, raw := range result["rows"].([]any) {
			cells := raw.(map[string]any)["cells"].(map[string]any)
			refs, ok := cells[relatedID].([]any)
			if !ok || len(refs) != 1 {
				t.Fatal("restricted link count leaked", cells)
			}
			ref := refs[0].(map[string]any)
			if ref["id"] != "" || ref["tableId"] != nil || ref["restricted"] != true || ref["title"] != "受限关联" || cells[lookupID] != nil {
				t.Fatal("nonuniform restricted relation or lookup", cells)
			}
		}
	}
	plain := tableTestRequest(t, viewer, "POST", base+"/query", map[string]any{"minRevision": first["revision"]}, 200)
	checkRedacted(plain)
	_, filesOnly := owner.memoryToken(map[string]any{"name": "Files only", "mode": "read", "scopes": []string{"files"}})
	status, result := f.request("GET", base, filesOnly, "", nil)
	expect(t, status, 403, result)
	_, tablesOnly := owner.memoryToken(map[string]any{"name": "Read this project", "mode": "read", "scopes": []string{"tables"}, "projectIds": []string{project}, "includeGlobal": false})
	status, result = f.request("GET", base, tablesOnly, "", nil)
	expect(t, status, 200, result)
	status, result = f.request("GET", targetPath, tablesOnly, "", nil)
	expect(t, status, 404, result)
	status, result = f.request("POST", base+"/rows/append", tablesOnly, "", map[string]any{"rows": []any{map[string]any{"Title": "denied"}}})
	expect(t, status, 403, result)

	projects := tableTestRequest(t, viewer, "GET", "/api/v1/tables?scope=project&projectId="+project, nil, 200)
	if len(projects["tables"].([]any)) != 1 {
		t.Fatal(projects)
	}
	machine, node, report := f.machine("linux", 4)
	enableM1(f, machine, node, report)
	tableTestRequest(t, owner, "POST", "/api/v1/projects/"+project+"/locations", map[string]any{"machineId": machine, "cwd": "/work"}, 201)
	session := tableTestRequest(t, owner, "POST", "/api/v1/sessions", map[string]any{
		"machineId": machine, "harnessId": "codex", "projectId": project, "cwd": "/work", "title": "Table references",
	}, 201)["id"].(string)
	sessionToken := runtimeTokenFor(t, f, machine, node, session)
	status, result = f.request("GET", base, sessionToken, "", nil)
	expect(t, status, 200, result)
	status, result = f.request("GET", targetPath, sessionToken, "", nil)
	expect(t, status, 404, result)
	f.event(machine, node, session, "table-native", "native_session", map[string]any{"nativeSessionId": "native-table-fixture"})
	f.event(machine, node, session, "table-idle", "status", map[string]any{"status": "idle"})
	sent := tableTestRequest(t, owner, "POST", "/api/v1/sessions/"+session+"/messages", map[string]any{
		"text": "Inspect the shared table.", "references": []ResourceReference{{Kind: "table", ID: table.ID}},
	}, 202)
	found := false
	for _, command := range f.server.store.state.Commands {
		if command.Command.ID == sent["commandId"] {
			text, _ := command.Command.Payload["text"].(string)
			found = strings.Contains(text, "aib table query "+table.ID) && strings.Contains(text, "Related (relation)")
		}
	}
	if !found {
		t.Fatal("table reference did not include its schema and command")
	}

	batch := make([]map[string]any, 999)
	for i := range batch {
		batch[i] = map[string]any{"Title": fmt.Sprintf("snapshot row %d", i)}
	}
	tableTestRequest(t, owner, "POST", base+"/rows/append", map[string]any{"rows": batch}, 200)
	snap := tableTestRequest(t, owner, "POST", base+"/snapshots", map[string]any{"name": "Frozen PG snapshot"}, 201)["snapshot"].(map[string]any)
	if snap["rowCount"] != float64(1001) || snap["chunkCount"] != float64(2) {
		t.Fatal(snap)
	}
	tableTestRequest(t, owner, "POST", base+"/rows/patch", map[string]any{"rows": []any{map[string]any{"rowId": source, "cells": map[string]any{"Title": "live edit outside snapshot"}}}}, 200)

	projShare := tableTestRequest(t, owner, "POST", base+"/shares", map[string]any{
		"mode": "project", "audience": "members", "memberIds": []string{viewer.userID}, "contentMode": "live", "permission": "read", "permanent": true, "maxViews": 1,
	}, 201)["share"].(map[string]any)
	tableTestRequest(t, viewer, "POST", base+"/query", map[string]any{}, 428)
	open := tableTestRequest(t, viewer, "POST", base+"/open-share", map[string]any{"shareId": projShare["id"]}, 200)
	viewToken := open["viewToken"].(string)
	projectQuery := func(token string, want int) map[string]any {
		r := httptest.NewRequest("POST", "http://controller"+base+"/query", strings.NewReader(`{"limit":1}`))
		r.AddCookie(viewer.cookie)
		r.Header.Set("X-CSRF-Token", viewer.csrf)
		r.Header.Set("Origin", "http://localhost:5173")
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Share-View-Token", token)
		w := httptest.NewRecorder()
		f.server.ServeHTTP(w, r)
		result := memoryDecode(t, w.Body.Bytes())
		expect(t, w.Code, want, result)
		return result
	}
	projectQuery(viewToken, 200)
	projectQuery(viewToken+"bad", 428)
	status, result = viewer.request("POST", base+"/open-share", map[string]any{"shareId": projShare["id"]})
	if status == 200 {
		t.Fatal("project view limit was bypassed", result)
	}

	public := tableTestRequest(t, owner, "POST", base+"/shares", map[string]any{
		"mode": "public", "contentMode": "snapshot", "snapshotId": snap["id"], "permission": "read", "permanent": true, "maxViews": 1,
	}, 201)["share"].(map[string]any)
	call := func(path, action string, body map[string]any, want int) map[string]any {
		t.Helper()
		status, result := f.request("POST", path+"/"+action, "", "", body)
		if status != want {
			t.Fatalf("public table %s returned %d, want %d (%s)", action, status, want, errorCode(result))
		}
		return result
	}
	path := "/api/v1/public-table-shares/" + public["shareToken"].(string)
	openArgs := map[string]any{"visitorId": "visitor_a"}
	publicOpen := call(path, "open", openArgs, 200)
	ticket := publicOpen["viewToken"].(string)
	call(path, "query", openArgs, 428)
	call(path, "query", map[string]any{"visitorId": "visitor_b", "viewToken": ticket}, 428)
	status, result = f.request("POST", path+"/open", "", "", openArgs)
	if status == 200 {
		t.Fatal("public view limit was bypassed")
	}
	page := call(path, "query", map[string]any{"visitorId": "visitor_a", "viewToken": ticket, "limit": 1000}, 200)
	checkRedacted(page)
	for _, body := range []map[string]any{
		{"filter": map[string]any{"column": "Related", "op": "is_empty"}},
		{"sort": []any{map[string]string{"column": "Related title"}}},
	} {
		body["visitorId"], body["viewToken"] = "visitor_a", ticket
		if result := call(path, "query", body, 403); errorCode(result) != "TARGET_TABLE_FORBIDDEN" {
			t.Fatal(result)
		}
	}
	raw, _ := json.Marshal(page)
	if !bytes.Contains(raw, []byte("linked source")) || bytes.Contains(raw, []byte("live edit outside snapshot")) || page["hasMore"] != true {
		t.Fatal("snapshot changed after live patch")
	}
	tail := call(path, "query", map[string]any{"visitorId": "visitor_a", "viewToken": ticket, "cursor": page["nextCursor"]}, 200)
	if len(tail["rows"].([]any)) != 1 || tail["hasMore"] != false {
		t.Fatal(tail)
	}
	call(path, "rows/append", map[string]any{"visitorId": "visitor_a", "viewToken": ticket, "rows": []any{map[string]any{"Title": "denied"}}}, 403)
	tableTestRequest(t, owner, "POST", base+"/shares/"+public["id"].(string)+"/revoke", map[string]any{}, 200)
	status, result = f.request("POST", path+"/query", "", "", map[string]any{"visitorId": "visitor_a", "viewToken": ticket})
	if status == 200 {
		t.Fatal("revoked public share still accepted its view token")
	}

	live := tableTestRequest(t, owner, "POST", base+"/shares", map[string]any{
		"mode": "public", "contentMode": "live", "permission": "write", "permanent": true, "unlimitedViews": true,
	}, 201)["share"].(map[string]any)
	livePath := "/api/v1/public-table-shares/" + live["shareToken"].(string)
	liveView := call(livePath, "open", openArgs, 200)["viewToken"]
	beforeSchema := tableTestRequest(t, owner, "GET", base, nil, 200)["table"].(map[string]any)["schemaVersion"]
	for column, value := range map[string]any{"State": "Unapproved", "Tags": []string{"One", "Unapproved"}} {
		call(livePath, "rows/append", map[string]any{"visitorId": "visitor_a", "viewToken": liveView, "rows": []any{map[string]any{"Title": "reject new option", column: value}}}, 400)
	}
	added := call(livePath, "rows/append", map[string]any{"visitorId": "visitor_a", "viewToken": liveView, "rows": []any{map[string]any{"Title": "public edit", "State": "Ready", "Tags": []string{"One"}}}}, 200)
	if after := tableTestRequest(t, owner, "GET", base, nil, 200)["table"].(map[string]any)["schemaVersion"]; after != beforeSchema {
		t.Fatal("share writer changed the schema")
	}
	checkRedacted(call(livePath, "query", map[string]any{"visitorId": "visitor_a", "viewToken": liveView, "limit": 2}, 200))
	newID := added["rowIds"].([]any)[0]
	call(livePath, "rows/patch", map[string]any{"visitorId": "visitor_a", "viewToken": liveView, "rows": []any{map[string]any{"rowId": newID, "cells": map[string]any{"Title": "public patch"}}}}, 200)
	presence := call(livePath, "presence", map[string]any{"visitorId": "visitor_a", "viewToken": liveView, "focusRowId": newID}, 200)
	if len(presence["viewers"].([]any)) != 1 {
		t.Fatal(presence)
	}
	secondView := call(livePath, "open", map[string]any{"visitorId": "visitor_b"}, 200)["viewToken"]
	presence = call(livePath, "presence", map[string]any{"visitorId": "visitor_b", "viewToken": secondView}, 200)
	if len(presence["viewers"].([]any)) != 2 {
		t.Fatal(presence)
	}
	f.clock = f.clock.Add(26 * time.Second)
	presence = call(livePath, "presence", map[string]any{"visitorId": "visitor_a", "viewToken": liveView, "focusRowId": newID}, 200)
	if len(presence["viewers"].([]any)) != 1 {
		t.Fatal(presence)
	}

	expiring := tableTestRequest(t, owner, "POST", base+"/shares", map[string]any{
		"mode": "public", "contentMode": "live", "permission": "write", "expiresInSeconds": 1, "maxViews": 1,
	}, 201)["share"].(map[string]any)
	expiringPath := "/api/v1/public-table-shares/" + expiring["shareToken"].(string)
	expiringView := call(expiringPath, "open", openArgs, 200)["viewToken"]
	f.clock = f.clock.Add(time.Second)
	call(expiringPath, "query", map[string]any{"visitorId": "visitor_a", "viewToken": expiringView}, 410)
}

type tableTestTransport func(*http.Request) (*http.Response, error)

func (transport tableTestTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return transport(r)
}

func TestNASTablesOutboxCoalescingAndLateSequence(t *testing.T) {
	_, d, _, a := nasTables(t)
	d.cancel()
	d.worker.Wait()
	table := integrationTable(t, d, a, tableCreateInput{Name: "Outbox sequence fixture"})
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	_, body, err := d.writeRows(ctx, a, table.ID, "append", tableRowsInput{Rows: []map[string]any{{"Title": "v1"}}})
	if err != nil {
		t.Fatal(tableDBError(err))
	}
	row := body.(map[string]any)["rowIds"].([]string)[0]
	_, _, err = d.writeRows(ctx, a, table.ID, "patch", tableRowsInput{Rows: []map[string]any{{"rowId": row, "cells": map[string]any{"Title": "v2"}}}})
	if err != nil {
		t.Fatal(tableDBError(err))
	}

	late, err := d.pg.Begin(ctx)
	if err != nil {
		t.Fatal(tableDBError(err))
	}
	defer late.Rollback(ctx)
	var lateSeq int64
	err = late.QueryRow(ctx, "INSERT INTO aib_data_outbox(table_id,row_id,revision,op) VALUES($1,$2,4,'upsert') RETURNING seq", table.ID, row).Scan(&lateSeq)
	if err != nil {
		t.Fatal(tableDBError(err))
	}
	// A later sequence commits first. Commit the earlier sequence only once the
	// worker has selected and sent the later receipt to the Elasticsearch bulk.
	if _, err = d.pg.Exec(ctx, "INSERT INTO aib_data_outbox(table_id,row_id,revision,op) VALUES($1,$2,5,'upsert')", table.ID, row); err != nil {
		t.Fatal(tableDBError(err))
	}
	original := d.es.Transport
	defer func() { d.es.Transport = original }()
	var documents, version int
	d.es.Transport = tableTestTransport(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "/_bulk") {
			if connections := d.pg.Stat().AcquiredConns(); connections != 1 {
				t.Errorf("outbox held a PostgreSQL connection during bulk HTTP, acquired=%d", connections)
			}
			payload, err := io.ReadAll(r.Body)
			if err != nil {
				return nil, err
			}
			lines := bytes.Split(bytes.TrimSpace(payload), []byte("\n"))
			for i := 0; i+1 < len(lines); i += 2 {
				var action struct {
					Index struct {
						ID      string `json:"_id"`
						Version int    `json:"version"`
					} `json:"index"`
				}
				if json.Unmarshal(lines[i], &action) == nil && action.Index.ID == table.ID+":"+row {
					documents++
					version = action.Index.Version
				}
			}
			if err := late.Commit(ctx); err != nil {
				return nil, err
			}
			r.Body = io.NopCloser(bytes.NewReader(payload))
		}
		return original.RoundTrip(r)
	})
	if _, err := d.flushTableOutbox(ctx); err != nil {
		t.Fatal("bulk write failed", tableDBError(err))
	}
	d.es.Transport = original
	if documents != 1 || version != 2 {
		t.Fatal("dirty-row coalescing", documents, version)
	}
	var seq int64
	if err = d.pg.QueryRow(ctx, "SELECT seq FROM aib_data_outbox WHERE table_id=$1", table.ID).Scan(&seq); err != nil || seq != lateSeq {
		t.Fatal("unconfirmed sequence was lost")
	}
	if _, err = d.flushTableOutbox(ctx); err != nil {
		t.Fatal("external version conflict should be idempotent", tableDBError(err))
	}
	var pending bool
	if err = d.pg.QueryRow(ctx, "SELECT EXISTS(SELECT FROM aib_data_outbox WHERE table_id=$1)", table.ID).Scan(&pending); err != nil || pending {
		t.Fatal("idempotent replay was not acknowledged")
	}
	_, _, err = d.writeRows(ctx, a, table.ID, "delete", tableRowsInput{RowIDs: []string{row}})
	if err != nil {
		t.Fatal(tableDBError(err))
	}
	if _, err = d.flushTableOutbox(ctx); err != nil {
		t.Fatal(tableDBError(err))
	}
	var hit struct {
		Version int64 `json:"_version"`
		Source  struct {
			Deleted bool  `json:"deleted"`
			RowSeq  int64 `json:"row_seq"`
		} `json:"_source"`
	}
	path := "/" + tableIndex + "/_doc/" + table.ID + ":" + row + "?routing=" + table.ID
	if err = d.esJSON(ctx, "GET", path, nil, &hit); err != nil || !hit.Source.Deleted || hit.Version != 3 || hit.Source.RowSeq != 0 {
		t.Fatal("expected an externally versioned tombstone", hit, err)
	}
}

func TestNASReviewTableOutboxByteBudgetAndPermanentError(t *testing.T) {
	_, d, _, actor := nasTables(t)
	d.cancel()
	d.worker.Wait()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	isolateTableOutbox(t, ctx, d)
	table := integrationTable(t, d, actor, tableCreateInput{Name: "Bulk byte budget", Columns: []tableColumnInput{testTableColumn("Body", "long_text")}})
	text := strings.Repeat("a", 7<<20)
	_, result, err := d.writeRows(ctx, actor, table.ID, "append", tableRowsInput{Rows: []map[string]any{
		{"Title": "large good", "Body": text},
		{"Title": "large mapping error", "Body": text},
		{"Title": "transient error"},
		{"Title": "illegal argument"},
		{"Title": "too large", "Body": strings.Repeat("b", tableBulkMaxBytes)},
	}})
	if err != nil {
		t.Fatal(nasTableFailure(err))
	}
	ids := result.(map[string]any)["rowIds"].([]string)
	failTransient := true
	calls := 0
	original := d.es.Transport
	defer func() { d.es.Transport = original }()
	d.es.Transport = tableTestTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		if len(raw) > tableBulkMaxBytes {
			t.Errorf("outbox exceeded the bulk byte budget: %d", len(raw))
		}
		lines := bytes.Split(bytes.TrimSpace(raw), []byte("\n"))
		var items []any
		for i := 0; i < len(lines); i += 2 {
			var action struct {
				Index struct {
					ID string `json:"_id"`
				}
			}
			if err := json.Unmarshal(lines[i], &action); err != nil {
				return nil, err
			}
			status, kind := 201, ""
			switch action.Index.ID {
			case table.ID + ":" + ids[1]:
				status, kind = 400, "mapper_parsing_exception"
			case table.ID + ":" + ids[2]:
				if failTransient {
					status, kind = 503, "unavailable_shards_exception"
				}
			case table.ID + ":" + ids[3]:
				status, kind = 400, "illegal_argument_exception"
			case table.ID + ":" + ids[4]:
				t.Error("oversize document was sent to Elasticsearch")
			}
			items = append(items, map[string]any{"index": map[string]any{"status": status, "error": map[string]string{"type": kind}}})
		}
		body, err := json.Marshal(map[string]any{"items": items})
		if err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body))}, nil
	})
	// With append_range receipts, a transient failure on any row in the range must
	// keep the range receipt pending until the retry succeeds, while splitting
	// oversized payloads within the bulk byte budget.
	confirmed, err := d.flushTableOutbox(ctx)
	if err == nil || !strings.Contains(err.Error(), "rejected 1 outbox items") || confirmed != 0 || calls < 2 {
		t.Fatal(confirmed, calls, nasTableFailure(err))
	}
	rows, err := d.pg.Query(ctx, "SELECT row_id FROM aib_data_outbox WHERE table_id=$1", table.ID)
	if err != nil {
		t.Fatal(nasTableFailure(err))
	}
	pending, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(pending) != 1 || !strings.HasPrefix(pending[0], "range:") {
		t.Fatal("expected append_range receipt to remain pending after transient error", pending, nasTableFailure(err))
	}
	// Once the transient 503 clears, permanent 400s and the oversize doc are discarded
	// and the range receipt completes cleanly.
	failTransient = false
	confirmed, err = d.flushTableOutbox(ctx)
	if err != nil || confirmed != 5 {
		t.Fatal("expected append_range retry to confirm all 5 rows", confirmed, nasTableFailure(err))
	}
	rows, err = d.pg.Query(ctx, "SELECT row_id FROM aib_data_outbox WHERE table_id=$1", table.ID)
	if err != nil {
		t.Fatal(nasTableFailure(err))
	}
	pending, err = pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(pending) != 0 {
		t.Fatal("expected drained outbox after retry", pending, nasTableFailure(err))
	}

	// Legacy per-row receipts acknowledge permanent/oversize items immediately and
	// retain only the transiently rejected row_id.
	d.legacyAppendReceipts = true
	defer func() { d.legacyAppendReceipts = false }()
	_, result, err = d.writeRows(ctx, actor, table.ID, "append", tableRowsInput{Rows: []map[string]any{
		{"Title": "large good 2", "Body": text},
		{"Title": "large mapping error 2", "Body": text},
		{"Title": "transient error 2"},
		{"Title": "illegal argument 2"},
		{"Title": "too large 2", "Body": strings.Repeat("b", tableBulkMaxBytes)},
	}})
	if err != nil {
		t.Fatal(nasTableFailure(err))
	}
	ids = result.(map[string]any)["rowIds"].([]string)
	failTransient = true
	calls = 0
	confirmed, err = d.flushTableOutbox(ctx)
	if err == nil || !strings.Contains(err.Error(), "rejected 1 outbox items") || confirmed != 4 || calls < 2 {
		t.Fatal(confirmed, calls, nasTableFailure(err))
	}
	rows, err = d.pg.Query(ctx, "SELECT row_id FROM aib_data_outbox WHERE table_id=$1", table.ID)
	if err != nil {
		t.Fatal(nasTableFailure(err))
	}
	pending, err = pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(pending) != 1 || pending[0] != ids[2] {
		t.Fatal("incorrect acknowledgements", pending, nasTableFailure(err))
	}
}

func TestNASReviewTableShareSnapshotsMembershipBeforeWriteGate(t *testing.T) {
	f, d, owner, actor := nasTables(t)
	project := owner.project("Share lock order")
	actor.roles[project] = "owner"
	member := newAccount(f, "share-lock-viewer@example.test", "register", owner.invite(project, "viewer", ""))
	table := integrationTable(t, d, actor, tableCreateInput{Scope: "project", ProjectID: project, Name: "Share lock order"})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s := f.server
	s.store.mu.Lock()
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		close(started)
		_, _, err := s.createTableShare(ctx, actor, table, tableShareInput{Mode: "project", Audience: "members", MemberIDs: []string{member.userID},
			ContentMode: "live", Permission: "read", Permanent: true, UnlimitedViews: true})
		done <- err
	}()
	<-started
	// A share blocked on membership must leave the table gate available for a delivery.
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	timer := time.NewTimer(150 * time.Millisecond)
	defer timer.Stop()
	acquiredEarly := false
sample:
	for {
		select {
		case <-timer.C:
			break sample
		case <-ticker.C:
			d.mu.Lock()
			acquiredEarly = d.writeGates[table.ID] != nil
			d.mu.Unlock()
			if acquiredEarly {
				break sample
			}
		}
	}
	s.store.mu.Unlock()
	if err := <-done; err != nil {
		t.Fatal(nasTableFailure(err))
	}
	if acquiredEarly {
		t.Fatal("share acquired the table write gate before reading project membership")
	}
}
