package agentplatform

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestTableFilteredNumericSearchSplitsPageAndCount(t *testing.T) {
	_, d, _, actor := nasTables(t)
	d.cancel()
	d.worker.Wait()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	isolateTableOutbox(t, ctx, d)
	table := integrationTable(t, d, actor, tableCreateInput{
		Name: "Numeric search", Columns: []tableColumnInput{testTableColumn("Score", "number")},
	})
	_, data, err := d.writeRows(ctx, actor, table.ID, "append", tableRowsInput{Rows: []map[string]any{
		{"Title": "third", "Score": json.Number("30")},
		{"Title": "outside", "Score": json.Number("5")},
		{"Title": "first", "Score": json.Number("10")},
		{"Title": "second", "Score": json.Number("20")},
		{"Title": "deleted", "Score": json.Number("15")},
	}})
	if err != nil {
		t.Fatal(nasTableFailure(err))
	}
	ids := data.(map[string]any)["rowIds"].([]string)
	_, data, err = d.writeRows(ctx, actor, table.ID, "delete", tableRowsInput{RowIDs: ids[4:]})
	if err != nil {
		t.Fatal(nasTableFailure(err))
	}
	revision := data.(map[string]any)["revision"].(int64)
	if _, err := d.flushTableOutbox(ctx); err != nil {
		t.Fatal(nasTableFailure(err))
	}

	// Hold both searches until they overlap, then forward them to real Elasticsearch.
	requests := make(chan []byte, 2)
	bothStarted := make(chan struct{})
	var started int
	var mu sync.Mutex
	original := d.es.Transport
	d.es.Transport = tableTestTransport(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "/_search") {
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				return nil, err
			}
			if r.URL.Query().Get("request_cache") != "true" || r.URL.Query().Get("routing") != table.ID {
				t.Error("search did not request the routed shard cache")
			}
			mu.Lock()
			started++
			if started == 2 {
				close(bothStarted)
			}
			mu.Unlock()
			select {
			case requests <- raw:
			default:
				return nil, fmt.Errorf("unexpected extra search")
			}
			select {
			case <-bothStarted:
			case <-r.Context().Done():
				return nil, r.Context().Err()
			}
			r.Body = io.NopCloser(bytes.NewReader(raw))
		}
		return original.RoundTrip(r)
	})
	defer func() { d.es.Transport = original }()
	page, err := d.queryTable(ctx, actor, table, tableQuery{
		Filter: &tableFilter{Column: "Score", Op: "gte", Value: json.Number("10")},
		Sort:   []tableSort{{Column: "Score"}}, Limit: 2, MinRevision: revision,
	})
	if err != nil {
		t.Fatal(nasTableFailure(err))
	}
	if len(page.Rows) != 2 || page.Rows[0].ID != ids[2] || page.Rows[1].ID != ids[3] ||
		page.Total != 3 || !page.TotalExact || !page.HasMore || page.NextCursor == "" {
		t.Fatalf("unexpected page: %+v", page)
	}
	var pageQuery, countQuery json.RawMessage
	for range 2 {
		var req struct {
			Query          json.RawMessage `json:"query"`
			Size           int             `json:"size"`
			TrackTotalHits bool            `json:"track_total_hits"`
			Source         json.RawMessage `json:"_source"`
			StoredFields   string          `json:"stored_fields"`
			DocvalueFields []string        `json:"docvalue_fields"`
			Sort           json.RawMessage `json:"sort"`
		}
		if err := json.Unmarshal(<-requests, &req); err != nil {
			t.Fatal(err)
		}
		if req.Size == 0 {
			countQuery = req.Query
			if !req.TrackTotalHits || req.Sort != nil || req.Source != nil {
				t.Fatalf("unexpected count options: %+v", req)
			}
		} else {
			pageQuery = req.Query
			if req.Size != 3 || req.TrackTotalHits || req.Sort == nil || string(req.Source) != "false" ||
				req.StoredFields != "_none_" || !slices.Equal(req.DocvalueFields, []string{"row_id"}) {
				t.Fatalf("unexpected page options: %+v", req)
			}
		}
	}
	if len(pageQuery) == 0 || !bytes.Equal(pageQuery, countQuery) ||
		!bytes.Contains(pageQuery, []byte(`"must_not":[{"term":{"deleted":true}}]`)) {
		t.Fatalf("page and count must use the same live-row filter: %s, %s", pageQuery, countQuery)
	}
}

type tableSearchWaitContext struct {
	context.Context
	waiting chan struct{}
}

func (ctx tableSearchWaitContext) Done() <-chan struct{} {
	close(ctx.waiting)
	return ctx.Context.Done()
}

func TestTableSearchSingleflightSurvivesCallerCancellation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	first, cancelFirst := context.WithCancel(ctx)
	defer cancelFirst()
	requests, respond := make(chan struct{}, 2), make(chan struct{})
	d := &tableStore{esURL: "http://elasticsearch", es: &http.Client{Transport: tableTestTransport(func(r *http.Request) (*http.Response, error) {
		requests <- struct{}{}
		select {
		case <-respond:
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"hits":{"total":{"value":3,"relation":"eq"}}}`))}, nil
	})}}
	table := TableSummary{ID: "tbl_test"}
	body := map[string]any{"size": 0, "track_total_hits": true}
	firstErr := make(chan error, 1)
	go func() {
		_, err := d.searchTableIndex(first, table, 2, body, true)
		firstErr <- err
	}()
	select {
	case <-requests:
	case <-ctx.Done():
		t.Fatal("first search never reached Elasticsearch")
	}

	waiting, secondErr := make(chan struct{}), make(chan error, 1)
	go func() {
		result, err := d.searchTableIndex(tableSearchWaitContext{ctx, waiting}, table, 2, body, true)
		if err == nil && result.Hits.Total.Value != 3 {
			err = fmt.Errorf("unexpected total %d", result.Hits.Total.Value)
		}
		secondErr <- err
	}()
	select {
	case <-waiting:
	case <-ctx.Done():
		t.Fatal("second search never joined")
	}
	cancelFirst()
	if err := <-firstErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled caller returned %v", err)
	}
	close(respond)
	if err := <-secondErr; err != nil {
		t.Fatalf("shared search failed: %v", err)
	}
	if len(requests) != 0 {
		t.Fatal("identical concurrent searches reached Elasticsearch twice")
	}
}

func TestTableOutboxSmallTableFirst(t *testing.T) {
	_, d, _, actor := nasTables(t)
	d.cancel()
	d.worker.Wait()
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	isolateTableOutbox(t, ctx, d)
	large := integrationTable(t, d, actor, tableCreateInput{Name: "Large backlog"})
	small := integrationTable(t, d, actor, tableCreateInput{Name: "Small backlog"})
	_, data, err := d.writeRows(ctx, actor, small.ID, "append", tableRowsInput{Rows: []map[string]any{{"Title": "initial"}}})
	if err != nil {
		t.Fatal(nasTableFailure(err))
	}
	smallRow := data.(map[string]any)["rowIds"].([]string)[0]
	if _, err := d.flushTableOutbox(ctx); err != nil {
		t.Fatal(nasTableFailure(err))
	}
	const backlog = 3000
	rows := make([]map[string]any, backlog)
	for i := range rows {
		rows[i] = map[string]any{"Title": fmt.Sprint(i)}
	}
	if _, _, err := d.writeRows(ctx, actor, large.ID, "append", tableRowsInput{Rows: rows}); err != nil {
		t.Fatal(nasTableFailure(err))
	}
	if _, _, err := d.writeRows(ctx, actor, small.ID, "patch", tableRowsInput{
		Patches: []map[string]any{tableTestRowPatch(smallRow, 1, map[string]any{"Title": "changed"})},
	}); err != nil {
		t.Fatal(nasTableFailure(err))
	}
	var submitted []string
	original := d.es.Transport
	d.es.Transport = tableTestTransport(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "/_bulk") {
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				return nil, err
			}
			lines := bytes.Split(bytes.TrimSpace(raw), []byte("\n"))
			for i := 0; i < len(lines); i += 2 {
				var meta struct {
					Index struct{ Routing string } `json:"index"`
				}
				if err := json.Unmarshal(lines[i], &meta); err != nil {
					return nil, err
				}
				submitted = append(submitted, meta.Index.Routing)
			}
			r.Body = io.NopCloser(bytes.NewReader(raw))
		}
		return original.RoundTrip(r)
	})
	defer func() { d.es.Transport = original }()
	n, err := d.flushTableOutbox(ctx)
	if err != nil || n != 2001 || len(submitted) != n || submitted[0] != small.ID || slices.Contains(submitted[1:], small.ID) {
		t.Fatalf("first batch confirmed %d, submitted %d; small table should precede 2000 large rows: %v", n, len(submitted), nasTableFailure(err))
	}
	var largePending, smallPending int
	var largeReceipts int
	err = d.pg.QueryRow(ctx, `SELECT COALESCE(sum(seq_to-seq_from+1) FILTER (WHERE table_id=$1 AND op='append_range'),0),
		count(*) FILTER (WHERE table_id=$2), count(*) FILTER (WHERE table_id=$1)
		FROM aib_data_outbox WHERE table_id IN ($1,$2)`, large.ID, small.ID).Scan(&largePending, &smallPending, &largeReceipts)
	if err != nil || largePending != backlog-2000 || smallPending != 0 || largeReceipts != 1 {
		t.Fatalf("remaining outbox rows: large=%d in %d receipt(s) small=%d, %v", largePending, largeReceipts, smallPending, nasTableFailure(err))
	}
}

func isolateTableOutbox(t *testing.T, ctx context.Context, d *tableStore) {
	t.Helper()
	// NAS workers can drain the shared outbox. Keep the real table, index and
	// query plan on one test connection with its own outbox.
	original := d.pg
	cfg := original.Config()
	cfg.MinConns, cfg.MinIdleConns, cfg.MaxConns = 0, 0, 1
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(nasTableFailure(err))
	}
	t.Cleanup(func() {
		d.pg = original
		pool.Close()
	})
	if _, err := pool.Exec(ctx, "CREATE TEMP TABLE aib_data_outbox (LIKE aib_data_outbox INCLUDING ALL)"); err != nil {
		t.Fatal(nasTableFailure(err))
	}
	d.pg = pool
}

func TestTableRelationTargetCacheRevisionAndPermission(t *testing.T) {
	_, d, _, owner := nasTables(t)
	d.cancel()
	d.worker.Wait()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	isolateTableOutbox(t, ctx, d)
	target := integrationTable(t, d, owner, tableCreateInput{Name: "Private target"})
	_, data, err := d.writeRows(ctx, owner, target.ID, "append", tableRowsInput{Rows: []map[string]any{{"Title": "before"}}})
	if err != nil {
		t.Fatal(nasTableFailure(err))
	}
	targetID := data.(map[string]any)["rowIds"].([]string)[0]
	target.Revision = data.(map[string]any)["revision"].(int64)
	relation := testTableColumn("Links", "relation")
	relation.Config = &tableColumnConfig{TargetTableID: target.ID}
	lookup := testTableColumn("Target title", "lookup")
	lookup.Config = &tableColumnConfig{RelationColID: "Links", TargetColumnID: target.PrimaryColID}
	project, err := newID("proj_")
	if err != nil {
		t.Fatal(err)
	}
	owner.roles[project] = "owner"
	source := integrationTable(t, d, owner, tableCreateInput{
		Name: "Shared source", Scope: "project", ProjectID: project, Columns: []tableColumnInput{relation, lookup},
	})
	_, data, err = d.writeRows(ctx, owner, source.ID, "append", tableRowsInput{Rows: []map[string]any{
		{"Title": "source", "Links": []string{targetID}},
	}})
	if err != nil {
		t.Fatal(nasTableFailure(err))
	}
	sourceID := data.(map[string]any)["rowIds"].([]string)[0]
	relationID, lookupID := source.Columns[1].ID, source.Columns[2].ID
	assertCells := func(cells map[string]any, want string, restricted bool) {
		t.Helper()
		refs, _ := cells[relationID].([]tableLink)
		values, _ := cells[lookupID].([]any)
		if len(refs) != 1 || refs[0].Title != want || refs[0].Restricted != restricted {
			t.Fatalf("unexpected relations: %+v", refs)
		}
		if restricted {
			if refs[0].RowID != "" || refs[0].TableID != "" || len(values) != 0 {
				t.Fatalf("restricted target leaked into cells: %v", cells)
			}
		} else if refs[0].RowID != targetID || !slices.Equal(values, []any{want}) {
			t.Fatalf("unexpected lookup: %v", cells)
		}
	}
	checkPage := func(actor tableActor, want string, restricted bool) {
		t.Helper()
		page, err := d.queryTable(ctx, actor, source, tableQuery{})
		if err != nil || len(page.Rows) != 1 {
			t.Fatalf("query source: %d rows, %v", len(page.Rows), nasTableFailure(err))
		}
		assertCells(page.Rows[0].Cells, want, restricted)
	}
	checkPage(owner, "before", false)

	links, err := loadTableLinks(ctx, d.pg, source.ID, []string{sourceID})
	if err != nil {
		t.Fatal(nasTableFailure(err))
	}
	cached := []TableRow{{ID: sourceID, Cells: make(map[string]any)}}
	acquired := d.pg.Stat().AcquireCount()
	err = d.hydrateTableRowsWithTargetsBounded(ctx, d.pg, source, cached, map[string]TableSummary{target.ID: target}, links, nil, nil)
	if err != nil || d.pg.Stat().AcquireCount() != acquired {
		t.Fatalf("warm row lookup returned to PostgreSQL: %v", nasTableFailure(err))
	}
	assertCells(cached[0].Cells, "before", false)

	_, data, err = d.writeRows(ctx, owner, target.ID, "patch", tableRowsInput{
		Patches: []map[string]any{tableTestRowPatch(targetID, 1, map[string]any{"Title": "after"})},
	})
	if err != nil || data.(map[string]any)["revision"].(int64) <= target.Revision {
		t.Fatalf("update target: %v", nasTableFailure(err))
	}
	// Simulate this Controller retaining metadata from before a remote commit.
	d.putCachedTable(target, true)
	checkPage(owner, "after", false)
	checkPage(tableActor{userID: "viewer", roles: map[string]string{project: "viewer"}}, "受限关联", true)
}

func TestTableCollabCoalescesStateFrames(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	const room = "tbl_test"
	d := &tableStore{collab: newTableCollabHub(), now: time.Now}
	s := &Server{tables: d, now: time.Now}
	// Use the real WebSocket loop with an isolated room and no database.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		peer := newTableCollabPeer(ctx, conn)
		defer peer.cancel()
		peer.roomID, peer.tableID, peer.actorID = room, room, "viewer"
		if err := d.registerCollabPeer(peer); err != nil {
			t.Error(err)
			return
		}
		defer d.unregisterCollabPeer(peer)
		s.serveTableCollabLoop(r.Context(), peer, false)
	}))
	defer srv.Close()
	conn, _, err := websocket.Dial(ctx, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()
	for _, last := range []int{12, 24} {
		for i := last - 11; i <= last; i++ {
			raw := fmt.Appendf(nil, `{"type":"state","focus":{"viewportFirstRow":%d}}`, i)
			if err := conn.Write(ctx, websocket.MessageText, raw); err != nil {
				t.Fatal(err)
			}
		}
		_, raw, err := conn.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var frame struct {
			Type    string
			Viewers []tablePresence
		}
		if err := json.Unmarshal(raw, &frame); err != nil || frame.Type != "presence" || len(frame.Viewers) != 1 ||
			frame.Viewers[0].ViewportFirstRow == nil || *frame.Viewers[0].ViewportFirstRow != int64(last) {
			t.Fatalf("expected one presence frame with the last state %d, got %s (%v)", last, raw, err)
		}
	}
}

func TestTableCollabDisconnectsSlowMutationConsumer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	const room = "tbl_test"
	d := &tableStore{collab: newTableCollabHub(), now: time.Now}
	ready := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		peerCtx, stop := context.WithCancel(ctx)
		defer stop()
		peer := &tableCollabPeer{conn: conn, ctx: peerCtx, cancel: stop, roomID: room, tableID: room, out: make(chan []byte, 1)}
		peer.sendRaw([]byte("queued"))
		if err := d.registerCollabPeer(peer); err != nil {
			t.Error(err)
			return
		}
		defer d.unregisterCollabPeer(peer)
		close(ready)
		_, _, _ = conn.Read(ctx)
	}))
	defer srv.Close()
	conn, _, err := websocket.Dial(ctx, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()
	select {
	case <-ready:
	case <-ctx.Done():
		t.Fatal("slow peer never registered")
	}
	d.broadcastTableMutation(room, tableActor{userID: "editor"}, tableMutationNotice{Revision: 2})
	if _, _, err := conn.Read(ctx); websocket.CloseStatus(err) != websocket.StatusTryAgainLater {
		t.Fatalf("slow consumer did not receive close status 1013: %v", err)
	}
}

func TestTableRowSeqPostgresPaging(t *testing.T) {
	f, d, owner, actor := nasTables(t)
	d.cancel()
	d.worker.Wait()
	table := integrationTable(t, d, actor, tableCreateInput{Name: "PG pagination", Columns: []tableColumnInput{testTableColumn("Notes", "text")}})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	const total = 10020
	const firstRow = "row_1"
	const revision = int64(2)
	_, _, err := d.mutate(ctx, table.ID, actor, "rows", func(tx pgx.Tx, current *TableSummary) (int, any, error) {
		_, err := tx.Exec(ctx, `INSERT INTO aib_data_rows(table_id,row_id,row_seq,cells,created_at,updated_at,updated_by)
			SELECT $1, 'row_'||s, s, jsonb_build_object($2::text, repeat('some notes ', 75), $3::text, s::text), $4, $4, $5
			FROM generate_series(1,$6::int) AS s`, table.ID, table.Columns[1].ID, table.PrimaryColID, current.UpdatedAt, actor.userID, total)
		if err != nil {
			return 0, nil, err
		}
		current.RowEstimate, current.nextSeq = total, total+1
		_, err = tx.Exec(ctx, "INSERT INTO aib_data_outbox(table_id,row_id,revision,op) VALUES($1,$2,$3,'upsert')", table.ID, firstRow, current.Revision)
		return 200, nil, err
	})
	if err != nil {
		t.Fatal(nasTableFailure(err))
	}
	d.putCachedTable(table, true)
	search := d.es
	defer func() { d.es = search }()
	d.es = &http.Client{Transport: tableTestTransport(func(r *http.Request) (*http.Response, error) {
		t.Errorf("PG pagination unexpectedly called Elasticsearch at %s", r.URL.Path)
		return nil, fmt.Errorf("unexpected Elasticsearch request")
	})}

	check := func(q tableQuery, wantSeq []int64, wantCursor string) tablePage {
		t.Helper()
		q.MinRevision = revision
		page, err := d.queryTable(ctx, actor, table, q)
		if err != nil {
			t.Fatal(nasTableFailure(err))
		}
		seq := make([]int64, 0, len(page.Rows))
		for _, row := range page.Rows {
			seq = append(seq, row.RowSeq)
		}
		if !slices.Equal(seq, wantSeq) || page.Rows == nil || page.Total != total || !page.TotalExact || page.Revision != revision ||
			page.NextCursor != wantCursor || page.HasMore != (wantCursor != "") {
			t.Fatalf("rows %v, total %d, exact %t, revision %d, cursor %q, more %t", seq, page.Total, page.TotalExact, page.Revision, page.NextCursor, page.HasMore)
		}
		return page
	}
	cursor := func(seq string) string { return encodeTableCursor([]json.RawMessage{json.RawMessage(seq)}) }
	selected := []string{"Notes"}
	first := check(tableQuery{Limit: 2, SelectColumns: &selected}, []int64{1, 2}, cursor("2"))
	if cells := first.Rows[0].Cells; len(cells) != 1 || cells[table.Columns[1].ID] != strings.Repeat("some notes ", 75) {
		t.Fatal("PG page returned the wrong projection")
	}
	check(tableQuery{Limit: 2, Cursor: first.NextCursor}, []int64{3, 4}, cursor("4"))
	check(tableQuery{Limit: 2, Offset: 10000}, []int64{10001, 10002}, cursor("10002"))
	check(tableQuery{Limit: 2, Offset: 10005}, []int64{10006, 10007}, cursor("10007"))
	sortDesc := []tableSort{{Column: "row_seq", Direction: "desc"}}
	desc := check(tableQuery{Limit: 2, Sort: sortDesc}, []int64{10020, 10019}, cursor("10019"))
	check(tableQuery{Limit: 2, Sort: sortDesc, Cursor: desc.NextCursor}, []int64{10018, 10017}, cursor("10017"))
	check(tableQuery{Limit: 2, Sort: sortDesc, Offset: 10005}, []int64{15, 14}, cursor("14"))
	check(tableQuery{Offset: total}, nil, "")
	for _, tc := range []struct {
		query tableQuery
		want  string
	}{
		{tableQuery{MinRevision: revision + 1}, "minRevision exceeds the current table revision."},
		{tableQuery{Cursor: cursor("0")}, "The table cursor must end in a row sequence."},
	} {
		if _, err := d.queryTable(ctx, actor, table, tc.query); err == nil || err.Error() != tc.want {
			t.Fatalf("query error %v, want %q", nasTableFailure(err), tc.want)
		}
	}
	cached, err := d.cachedTable(ctx, table.ID, true)
	if err != nil || cached.Revision != revision || cached.RowEstimate != total {
		t.Fatalf("cache has revision %d, estimate %d, error %v", cached.Revision, cached.RowEstimate, nasTableFailure(err))
	}

	t.Run("HTTP gzip", func(t *testing.T) {
		for _, encoding := range []string{"br, gzip;q=0.8", "gzip;q=0"} {
			r := httptest.NewRequest("POST", "/api/v1/tables/"+table.ID+"/query", strings.NewReader(`{"limit":3,"minRevision":2}`))
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Accept-Encoding", encoding)
			r.Header.Set("Origin", "http://localhost:5173")
			r.Header.Set("X-AIBuilder-Request", "1")
			r.Header.Set("X-CSRF-Token", owner.csrf)
			r.AddCookie(owner.cookie)
			w := httptest.NewRecorder()
			f.server.ServeHTTP(w, r)
			wantGzip := encoding != "gzip;q=0"
			if w.Code != 200 || (w.Header().Get("Content-Encoding") == "gzip") != wantGzip || !slices.Contains(w.Header().Values("Vary"), "Accept-Encoding") {
				t.Fatalf("%q returned HTTP %d, headers %v", encoding, w.Code, w.Header())
			}
			var body io.Reader = w.Body
			if wantGzip {
				z, err := gzip.NewReader(body)
				if err != nil {
					t.Fatal(err)
				}
				defer z.Close()
				body = z
			}
			raw, err := io.ReadAll(body)
			var page tablePage
			if err != nil || json.Unmarshal(raw, &page) != nil || len(page.Rows) != 3 || page.Total != total || page.NextCursor != cursor("3") {
				t.Fatalf("unexpected query JSON (bytes %d, rows %d, total %d, cursor %q): %v", len(raw), len(page.Rows), page.Total, page.NextCursor, err)
			}
		}
	})

	if _, _, err := d.writeRows(ctx, actor, table.ID, "delete", tableRowsInput{RowIDs: []string{firstRow}}); err != nil {
		t.Fatal(nasTableFailure(err))
	}
	page, err := d.queryTable(ctx, actor, table, tableQuery{Offset: 1, Limit: 1})
	if err != nil || len(page.Rows) != 1 || page.Rows[0].RowSeq != 3 || page.Total != total-1 {
		t.Fatalf("shallow PG offset with gaps: %+v, %v", page, nasTableFailure(err))
	}
	var deepSearches int
	d.es = &http.Client{Transport: tableTestTransport(func(r *http.Request) (*http.Response, error) {
		deepSearches++
		if !strings.HasSuffix(r.URL.Path, "/_search") {
			t.Errorf("unexpected gap fallback request: %s", r.URL.Path)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"hits":{"total":{"value":10019,"relation":"eq"}}}`))}, nil
	})}
	page, err = d.queryTable(ctx, actor, table, tableQuery{Offset: 2 * total})
	if err != nil || deepSearches != 1 || len(page.Rows) != 0 || page.Total != total-1 || !page.TotalExact {
		t.Fatalf("gapped deep offset did not use Elasticsearch: %+v, %v", page, nasTableFailure(err))
	}
}

type tableQueryCount struct {
	tableDB
	queries int
}

func (db *tableQueryCount) Query(ctx context.Context, query string, args ...any) (pgx.Rows, error) {
	db.queries++
	return db.tableDB.Query(ctx, query, args...)
}

func TestTableScalarPatchAndRelationPreview(t *testing.T) {
	_, d, owner, actor := nasTables(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	target := integrationTable(t, d, actor, tableCreateInput{Name: "Preview target"})
	const fanout = 2048
	targets := make([]map[string]any, fanout)
	for i := range targets {
		targets[i] = map[string]any{"Title": fmt.Sprint(i)}
	}
	_, data, err := d.writeRows(ctx, actor, target.ID, "append", tableRowsInput{Rows: targets})
	if err != nil {
		t.Fatal(nasTableFailure(err))
	}
	ids := data.(map[string]any)["rowIds"].([]string)
	relation := testTableColumn("Links", "relation")
	relation.Config = &tableColumnConfig{TargetTableID: target.ID}
	table := integrationTable(t, d, actor, tableCreateInput{Name: "Preview source", Columns: []tableColumnInput{testTableColumn("Notes", "text"), relation}})
	_, data, err = d.writeRows(ctx, actor, table.ID, "append", tableRowsInput{Rows: []map[string]any{
		{"Title": "big", "Links": ids}, {"Title": "small", "Links": ids[:12]}, {"Title": "empty"},
	}})
	if err != nil {
		t.Fatal(nasTableFailure(err))
	}
	rowIDs := data.(map[string]any)["rowIds"].([]string)
	big, small, empty := rowIDs[0], rowIDs[1], rowIDs[2]
	col := table.Columns[2].ID

	// Include xmin so deleting and recreating identical index records fails the test.
	signatures := func() (string, string) {
		t.Helper()
		var edges, key string
		err := d.pg.QueryRow(ctx, `SELECT count(*)::text || ':' || md5(string_agg(concat_ws(':',dst_table,dst_row,ord,xmin::text),',' ORDER BY ord))
			FROM aib_data_relations WHERE src_table=$1 AND src_row=$2`, table.ID, big).Scan(&edges)
		if err != nil || !strings.HasPrefix(edges, fmt.Sprint(fanout)+":") {
			t.Fatalf("missing relation edges: %v", nasTableFailure(err))
		}
		err = d.pg.QueryRow(ctx, `SELECT key_value || ':' || xmin::text FROM aib_data_unique_keys WHERE table_id=$1 AND row_id=$2 AND col_id=$3`, table.ID, big, table.PrimaryColID).Scan(&key)
		if err != nil {
			t.Fatal(nasTableFailure(err))
		}
		return edges, key
	}
	edges, key := signatures()
	path := "/api/v1/tables/" + table.ID + "/rows/patch"
	tableTestRequest(t, owner, "POST", path, tableRowsInput{Patches: []map[string]any{tableTestRowPatch(big, 1, map[string]any{"Notes": "grouped"})}}, 200)
	_, _, err = d.writeRows(ctx, actor, table.ID, "patch", tableRowsInput{
		Patches: []map[string]any{tableTestRowPatch(big, 2, map[string]any{"Notes": "direct"})},
		receipt: func(pgx.Tx, []string) error { return nil },
	})
	if err != nil {
		t.Fatal(nasTableFailure(err))
	}
	if afterEdges, afterKey := signatures(); afterEdges != edges || afterKey != key {
		t.Fatal("scalar patch rewrote existing relation edges or the unique key")
	}
	rows, err := fetchTableRows(ctx, d.pg, table.ID, []string{big})
	if err != nil || len(rows) != 1 || rows[0].Version != 3 || rows[0].Cells[table.Columns[1].ID] != "direct" {
		t.Fatalf("scalar patches were not applied: %v", nasTableFailure(err))
	}

	for _, tc := range []struct {
		name        string
		rows        []string
		offset      int
		wantQueries int
		wantCounts  map[string]int
	}{
		{"small and empty", []string{small, empty}, 0, 1, map[string]int{small: 12}},
		{"overflow", rowIDs, 0, 2, map[string]int{big: fanout, small: 12}},
		{"middle", rowIDs, 11, 2, map[string]int{big: fanout, small: 12}},
		{"past end", rowIDs, fanout, 2, map[string]int{big: fanout, small: 12}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := &tableQueryCount{tableDB: d.pg}
			links, counts, err := loadTableLinksBounded(ctx, db, table.ID, tc.rows, []string{col}, 12, tc.offset)
			if err != nil || db.queries != tc.wantQueries {
				t.Fatalf("preview executed %d queries, want %d: %v", db.queries, tc.wantQueries, nasTableFailure(err))
			}
			for _, row := range tc.rows {
				wantCount := tc.wantCounts[row]
				gotLinks := links[row][col]
				if counts[row][col] != wantCount || len(gotLinks) != max(0, min(12, wantCount-tc.offset)) {
					t.Fatalf("row %s has %d links of %d, want total %d", row, len(gotLinks), counts[row][col], wantCount)
				}
				for i, link := range gotLinks {
					if link.TableID != target.ID || link.RowID != ids[tc.offset+i] {
						t.Fatalf("preview returned the wrong edge at position %d", i)
					}
				}
			}
		})
	}
}

func TestTableDeepOffsetSampler(t *testing.T) {
	for _, tc := range []struct {
		name, response string
		wantErr        bool
	}{
		{"complete", `{"aggregations":{"s":{"top":{"hits":{"hits":[{"sort":["pivot",25]}]}}}}}`, false},
		{"timed out", `{"timed_out":true}`, true},
		{"failed shards", `{"_shards":{"failed":1}}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			d := &tableStore{esURL: "http://elasticsearch", es: &http.Client{Transport: tableTestTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				switch calls {
				case 1:
					return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"hits":{"total":{"value":20000,"relation":"eq"}}}`))}, nil
				case 2:
					var body struct {
						Aggs map[string]struct {
							Sampler struct {
								ShardSize int `json:"shard_size"`
							}
							Aggs map[string]struct {
								TopHits struct{ Size int } `json:"top_hits"`
							}
						}
					}
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Aggs["s"].Sampler.ShardSize != 5000 || body.Aggs["s"].Aggs["top"].TopHits.Size != 500 {
						t.Fatalf("invalid sampler request: %+v, %v", body, err)
					}
					return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(tc.response))}, nil
				default:
					t.Fatal("unexpected Elasticsearch request")
					return nil, nil
				}
			})}}
			sorts := []any{map[string]any{"txt_0.raw": "asc"}, map[string]any{"row_seq": "asc"}}
			total, exact, cursor, empty, err := d.resolveDeepOffset(context.Background(), TableSummary{ID: "tbl_sample"}, 0, nil, sorts, 15000)
			if calls != 2 || (err != nil) != tc.wantErr {
				t.Fatalf("sampler returned %v after %d requests", err, calls)
			}
			if !tc.wantErr && (total != 20000 || !exact || empty || len(cursor) != 2 || string(cursor[0].(json.RawMessage)) != `"pivot"` || cursor[1] != int64(0)) {
				t.Fatalf("unexpected sampler cursor %v, total %d, exact %t, empty %t", cursor, total, exact, empty)
			}
		})
	}
}

func TestTableSchemaCacheCopies(t *testing.T) {
	d := &tableStore{}
	original := TableSummary{ID: "tbl_cached", slots: map[string]int{"txt": 1}, Columns: []TableColumn{{
		ID: "col_cached", Config: tableColumnConfig{TargetTableID: "tbl_target", Options: []tableOption{{Label: "original"}}},
	}}}
	d.putCachedTable(original, true)
	original.Columns[0].Config.Options[0].Label = "changed after put"
	row, err := d.cachedTable(context.Background(), original.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	row.Columns[0].Config.TargetTableID = ""
	row.Columns[0].Config.Options[0].Label = "changed after read"
	row.slots["txt"] = 2
	row, err = d.cachedTable(context.Background(), original.ID, true)
	if err != nil || row.Columns[0].Config.TargetTableID != "tbl_target" ||
		row.Columns[0].Config.Options[0].Label != "original" || row.slots["txt"] != 1 {
		t.Fatalf("cache entry changed through a caller's copy: %+v, %v", row, err)
	}
}

func TestNASTableSchemaCacheMutationAndDelete(t *testing.T) {
	_, d, _, actor := nasTables(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	table := integrationTable(t, d, actor, tableCreateInput{Name: "Schema cache"})

	d.mu.Lock()
	created := d.schemaCache[table.ID]
	d.mu.Unlock()
	if created == nil || !created.hasCols || created.table.Revision != table.Revision {
		t.Fatal("create did not populate the schema cache")
	}
	d.invalidateCachedTable(table.ID)
	if meta, err := d.cachedTable(ctx, table.ID, false); err != nil || len(meta.Columns) != 0 {
		t.Fatalf("metadata-only cache load: %v", nasTableFailure(err))
	}
	if schema, err := d.cachedTable(ctx, table.ID, true); err != nil || len(schema.Columns) != 1 {
		t.Fatalf("full schema did not replace metadata-only entry: %v", nasTableFailure(err))
	}
	_, _, err := d.modifyColumn(ctx, actor, table.ID, "", testTableColumn("Notes", "text"), false)
	if err != nil {
		t.Fatal(nasTableFailure(err))
	}
	schema, err := d.cachedTable(ctx, table.ID, true)
	if err != nil || schema.Revision != table.Revision+1 || schema.SchemaVersion != table.SchemaVersion+1 ||
		len(schema.Columns) != 2 || schema.Columns[1].Name != "Notes" {
		t.Fatalf("column commit not visible in cache: %+v, %v", schema, nasTableFailure(err))
	}
	snapshot, err := d.createTableSnapshot(ctx, actor, table.ID, "Cached table snapshot", d.now().UTC())
	if err != nil {
		t.Fatal(nasTableFailure(err))
	}
	if cached, err := d.cachedTable(ctx, table.ID, true); err != nil || cached.Revision != snapshot.revision || cached.Revision != schema.Revision+1 {
		t.Fatalf("snapshot revision not visible in cache: %d, %v", cached.Revision, nasTableFailure(err))
	}

	_, _, err = d.mutate(ctx, table.ID, actor, "delete", func(tx pgx.Tx, current *TableSummary) (int, any, error) {
		return 200, nil, removeDataTable(ctx, tx, *current)
	})
	if err != nil {
		t.Fatal(nasTableFailure(err))
	}
	if _, err := d.cachedTable(ctx, table.ID, true); err == nil || tableDBError(err).(*apiError).status != 404 {
		t.Fatalf("deleted table remains visible: %v", nasTableFailure(err))
	}
	d.mu.Lock()
	_, cached := d.schemaCache[table.ID]
	d.mu.Unlock()
	if cached {
		t.Fatal("cache stored a missing table")
	}
}

type tableTestPatch struct {
	actor tableActor
	input tableRowsInput
}

func runConcurrentTablePatches(t *testing.T, d *tableStore, id string, patches ...tableTestPatch) []patchGroupResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	release, err := d.enterTableWrite(ctx, id)
	if err != nil {
		t.Fatal(nasTableFailure(err))
	}
	release = sync.OnceFunc(release)
	defer release()
	results := make([]chan patchGroupResult, len(patches))
	for i, p := range patches {
		done := make(chan patchGroupResult, 1)
		results[i] = done
		go func() {
			_, payload, err := d.writeRows(ctx, p.actor, id, "patch", p.input)
			out := patchGroupResult{err: err}
			if err == nil {
				result := payload.(map[string]any)
				out.revision, out.updated = result["revision"].(int64), result["updated"].(int)
			}
			done <- out
		}()
		for {
			d.mu.Lock()
			queued := len(d.patchQueues[id])
			d.mu.Unlock()
			if queued == i+1 {
				break
			}
			select {
			case <-ctx.Done():
				t.Fatal("timed out waiting for patch to queue")
			case <-time.After(time.Millisecond):
			}
		}
	}
	release()
	out := make([]patchGroupResult, len(results))
	for i, result := range results {
		select {
		case out[i] = <-result:
		case <-ctx.Done():
			t.Fatal("timed out waiting for patch result")
		}
	}
	return out
}

func tableTestRowPatch(id string, version int, cells map[string]any) map[string]any {
	return map[string]any{"rowId": id, "expectedVersion": json.Number(fmt.Sprint(version)), "cells": cells}
}

func TestNASTablePatchGroupCommit(t *testing.T) {
	_, d, _, owner := nasTables(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	project, err := newID("proj_")
	if err != nil {
		t.Fatal(err)
	}
	owner.roles[project] = "owner"
	editor := tableActor{userID: "table-test-editor", roles: map[string]string{project: "editor"}}
	reader := tableActor{userID: "table-test-reader", roles: map[string]string{project: "viewer"}}
	option := testTableColumn("Stage", "single_select")
	option.Config = &tableColumnConfig{AllowAutoCreate: true}
	table := integrationTable(t, d, owner, tableCreateInput{Name: "Patch group", ProjectID: project, Columns: []tableColumnInput{option}})
	_, value, err := d.writeRows(ctx, owner, table.ID, "append", tableRowsInput{Rows: []map[string]any{
		{"Title": "one"}, {"Title": "two"}, {"Title": "three"}, {"Title": "four"}, {"Title": "five"},
	}})
	if err != nil {
		t.Fatal(nasTableFailure(err))
	}
	made := value.(map[string]any)
	ids, base := made["rowIds"].([]string), made["revision"].(int64)
	patch := func(actor tableActor, rows ...map[string]any) tableTestPatch {
		return tableTestPatch{actor, tableRowsInput{Patches: rows}}
	}
	result := runConcurrentTablePatches(t, d, table.ID,
		patch(owner, tableTestRowPatch(ids[0], 1, map[string]any{"Title": "new one", "Stage": "accepted"})),
		patch(editor, tableTestRowPatch(ids[1], 1, map[string]any{"Title": "new two", "Stage": "accepted"})),
		patch(owner,
			tableTestRowPatch(ids[2], 1, map[string]any{"Title": "must not apply", "Stage": "rejected"}),
			tableTestRowPatch(ids[3], 2, map[string]any{"Title": "stale"})),
		patch(reader, tableTestRowPatch(ids[4], 1, map[string]any{"Title": "forbidden"})),
		patch(owner, tableTestRowPatch(ids[0], 1, map[string]any{"Title": "overlapping stale"})),
	)
	for _, got := range result[:2] {
		if got.err != nil || got.revision != base+1 || got.updated != 1 {
			t.Fatalf("distinct writers did not share one revision: %+v", got)
		}
	}
	for i, want := range []string{"ROW_CHANGED", "FORBIDDEN", "ROW_CHANGED"} {
		err := result[i+2].err
		if err == nil || tableDBError(err).(*apiError).code != want {
			t.Fatalf("waiter %d: got %v, want %s", i+2, nasTableFailure(err), want)
		}
	}
	schema, err := d.cachedTable(ctx, table.ID, true)
	if err != nil || schema.Revision != base+1 || schema.SchemaVersion != table.SchemaVersion+1 ||
		len(schema.Columns[1].Config.Options) != 1 || schema.Columns[1].Config.Options[0].Label != "accepted" {
		t.Fatalf("unexpected schema after grouped patch: %+v, %v", schema, nasTableFailure(err))
	}
	rows, err := fetchTableRows(ctx, d.pg, table.ID, ids)
	if err != nil || len(rows) != len(ids) {
		t.Fatalf("fetch patched rows: %v", nasTableFailure(err))
	}
	byID := map[string]TableRow{}
	for _, row := range rows {
		byID[row.ID] = row
	}
	if byID[ids[0]].UpdatedBy != owner.userID || byID[ids[1]].UpdatedBy != editor.userID ||
		byID[ids[0]].Version != 2 || byID[ids[1]].Version != 2 ||
		byID[ids[2]].Version != 1 || byID[ids[3]].Version != 1 || byID[ids[4]].Version != 1 {
		t.Fatalf("group lost writer attribution or partially applied a rejected request: %+v", rows)
	}

	result = runConcurrentTablePatches(t, d, table.ID,
		patch(owner, tableTestRowPatch(ids[2], 1, map[string]any{"Title": "new one"})),
		patch(editor, tableTestRowPatch(ids[3], 1, map[string]any{"Title": "new four"})),
	)
	if err := result[0].err; err == nil || tableDBError(err).(*apiError).code != "TABLE_UNIQUE_CONFLICT" {
		t.Fatalf("unique constraint replay: %v", nasTableFailure(err))
	}
	if good := result[1]; good.err != nil || good.revision != base+2 || good.updated != 1 {
		t.Fatalf("valid writer failed after constraint replay: %+v", good)
	}

	target := integrationTable(t, d, owner, tableCreateInput{Name: "Patch group target", ProjectID: project})
	_, value, err = d.writeRows(ctx, owner, target.ID, "append", tableRowsInput{Rows: []map[string]any{{"Title": "target"}}})
	if err != nil {
		t.Fatal(nasTableFailure(err))
	}
	targetRow := value.(map[string]any)["rowIds"].([]string)[0]
	relation := testTableColumn("Link", "relation")
	relation.Config = &tableColumnConfig{TargetTableID: target.ID}
	_, _, err = d.modifyColumn(ctx, owner, table.ID, "", relation, false)
	if err != nil {
		t.Fatal(nasTableFailure(err))
	}
	result = runConcurrentTablePatches(t, d, table.ID,
		patch(owner, tableTestRowPatch(ids[2], 1, map[string]any{"Link": []any{targetRow}})),
		patch(editor, tableTestRowPatch(ids[4], 1, map[string]any{"Link": []any{"row_missing"}})),
	)
	if good := result[0]; good.err != nil || good.revision != base+4 || good.updated != 1 {
		t.Fatalf("valid writer failed after relation validation: %+v", good)
	}
	if err := result[1].err; err == nil || tableDBError(err).(*apiError).status != 400 {
		t.Fatalf("missing relation target did not fail its writer: %v", nasTableFailure(err))
	}
}
