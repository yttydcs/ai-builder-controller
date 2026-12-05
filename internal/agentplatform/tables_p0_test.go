package agentplatform

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestEsContains(t *testing.T) {
	const field = "txt_1"
	for _, tc := range []struct {
		word, prefix, wildcard string
		variants               []any
	}{
		{"A", "a", "?a", nil},
		{"I", "i", "?i", []any{"İ"}},
		{"İ", "i", "?i", []any{map[string]any{"value": "i", "case_insensitive": true}}},
		{"K", "k", "?k", []any{"K"}},
		{"K", "k", "?k", []any{map[string]any{"value": "k", "case_insensitive": true}}},
		{"É", "é", "?é", []any{"é"}},
		{"é", "é", "?é", []any{"É"}},
		{"中", "中", "?中", nil},
		{"🦊", "🦊", "?🦊", nil},
		{"\\", "\\", `?\\`, nil},
		{"*", "*", `?\*`, nil},
		{"?", "?", `?\?`, nil},
		{" ", " ", "? ", nil},
	} {
		t.Run(tc.word, func(t *testing.T) {
			should := []any{
				map[string]any{"prefix": map[string]any{field: tc.prefix}},
				map[string]any{"wildcard": map[string]any{field: tc.wildcard}},
				esTerm(field+".raw", map[string]any{"value": tc.word, "case_insensitive": true}),
			}
			for _, variant := range tc.variants {
				should = append(should, esTerm(field+".raw", variant))
			}
			want := map[string]any{"bool": map[string]any{"should": should, "minimum_should_match": 1}}
			if got := esContains(field, tc.word); !reflect.DeepEqual(got, want) {
				t.Fatalf("contains(%q) = %#v; want %#v", tc.word, got, want)
			}
		})
	}
	// Multi-rune input (including literal glob characters) still goes to the
	// bigram phrase analyzer; it must not be interpreted as a wildcard.
	word := `\*?中`
	want := map[string]any{"match_phrase": map[string]any{field: map[string]any{"query": word, "slop": 0}}}
	if got := esContains(field, word); !reflect.DeepEqual(got, want) {
		t.Fatalf("multi-rune contains changed: %#v", got)
	}
}

func TestTableCellColumnIndex(t *testing.T) {
	table := TableSummary{Columns: []TableColumn{
		{ID: "c1", Name: "c2", Type: "text"},
		{ID: "c2", Name: "Title", Type: "text"},
		{ID: "c3", Name: "c1", Type: "text"},
	}}
	changes := tableCellChanges{}
	for key, want := range map[string]int{"c1": 0, "c2": 0, "Title": 1, "c3": 2} {
		if got, err := changes.columnIndex(&table, key); err != nil || got != want {
			t.Errorf("column %q = %d, %v; want %d", key, got, err, want)
		}
	}
	if _, err := changes.columnIndex(&table, "title"); err == nil {
		t.Fatal("column aliases must remain case-sensitive")
	}
	// Nil also counts as a specified cell; map randomization cannot let
	// the name/ID pair silently overwrite each other.
	if _, err := changes.normalize(&table, map[string]any{"c1": nil, "c2": "value"}, false); err == nil || !strings.Contains(err.Error(), "both its name and ID") {
		t.Fatalf("duplicate canonical cell was accepted: %v", err)
	}
	got, err := changes.normalize(&table, map[string]any{"Title": "value"}, false)
	if err != nil || !reflect.DeepEqual(got, map[string]any{"c2": "value"}) {
		t.Fatalf("name was not canonicalized: %v, %v", got, err)
	}
}

type tableRecordingReindexTx struct {
	pgx.Tx
	deleted map[string][][]string
	copied  map[string][][]any
}

func (tx *tableRecordingReindexTx) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	table := strings.Fields(sql)[2]
	tx.deleted[table] = [][]string{args[1].([]string), args[2].([]string)}
	return pgconn.NewCommandTag("DELETE 1"), nil
}

func (tx *tableRecordingReindexTx) CopyFrom(_ context.Context, table pgx.Identifier, _ []string, src pgx.CopyFromSource) (int64, error) {
	for src.Next() {
		row, err := src.Values()
		if err != nil {
			return 0, err
		}
		tx.copied[table[0]] = append(tx.copied[table[0]], slices.Clone(row))
	}
	return int64(len(tx.copied[table[0]])), src.Err()
}

func TestTableTouchedRowColumns(t *testing.T) {
	touched := tableTouchedRowColumns([]tableRowInput{
		{ID: "relation", cells: map[string]any{"links": nil}},
		{ID: "relation", cells: map[string]any{"title": "new title"}},
		{ID: "unique", cells: map[string]any{"key": "new key"}},
		{ID: "scalar", cells: map[string]any{"title": "changed"}},
		{cells: map[string]any{"links": nil}},
	})
	want := map[string]map[string]bool{
		"relation": {"links": true, "title": true},
		"unique":   {"key": true},
		"scalar":   {"title": true},
	}
	if !reflect.DeepEqual(touched, want) {
		t.Fatalf("unexpected per-row columns: %v", touched)
	}
	table := TableSummary{ID: "tbl_source", Revision: 12, Columns: []TableColumn{
		{ID: "links", Type: "relation", Config: tableColumnConfig{TargetTableID: "tbl_target"}},
		{ID: "key", Type: "text", Unique: true},
		{ID: "title", Type: "text"},
	}}
	rows := []TableRow{
		{ID: "relation", Cells: map[string]any{"key": "unmodified"}},
		{ID: "unique", Cells: map[string]any{"key": "new key", "links": []string{"row_target"}}},
		{ID: "scalar", Cells: map[string]any{"key": "untouched key", "links": []string{"row_target"}}},
	}
	tx := &tableRecordingReindexTx{deleted: make(map[string][][]string), copied: make(map[string][][]any)}
	if err := reindexTableRows(context.Background(), tx, table, nil, rows, touched, false); err != nil {
		t.Fatal(err)
	}
	wantDeletes := map[string][][]string{
		"aib_data_unique_keys": {{"unique"}, {"key"}},
		"aib_data_relations":   {{"relation"}, {"links"}},
	}
	if !reflect.DeepEqual(tx.deleted, wantDeletes) || len(tx.copied["aib_data_relations"]) != 0 ||
		len(tx.copied["aib_data_unique_keys"]) != 1 || tx.copied["aib_data_unique_keys"][0][3] != "unique" ||
		len(tx.copied["aib_data_outbox"]) != len(rows) {
		t.Fatalf("unrelated indexes were rewritten or a receipt was lost: deletes=%v copies=%v", tx.deleted, tx.copied)
	}
}

func TestTableBatchRowIDs(t *testing.T) {
	ids, err := newBatchRowIDs(tableAppendBatchLimit)
	if err != nil || len(ids) != tableAppendBatchLimit || !tableIDs(ids, "row_") {
		t.Fatalf("invalid row ID batch: count=%d, err=%v", len(ids), err)
	}
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if len(id) != 36 || seen[id] {
			t.Fatal("duplicate or malformed generated row ID")
		}
		seen[id] = true
	}
}

func TestTableSortedQueryUsesVisibleRowCount(t *testing.T) {
	const id = "tbl_visible"
	const revision = int64(7)
	for _, tc := range []struct {
		name       string
		visible    int64
		unreliable bool
		filter     *tableFilter
		cursor     string
		minRev     int64
		offset     int64
		wantCount  bool
		wantTotal  int64
		wantExact  bool
	}{
		{name: "visible", visible: revision, offset: 50, wantTotal: 50, wantExact: true},
		{name: "minRevision", visible: revision, minRev: revision, offset: 50, wantTotal: 50, wantExact: true},
		{name: "not indexed", visible: 6, wantCount: true, wantTotal: 8, wantExact: true},
		{name: "metadata behind indexed revision", visible: 8, wantCount: true, wantTotal: 8, wantExact: true},
		{name: "permanent indexing loss", visible: revision, unreliable: true, wantCount: true, wantTotal: 8, wantExact: true},
		{name: "filter", visible: revision, filter: &tableFilter{ColumnID: "score", Op: "is_not_empty"}, wantCount: true, wantTotal: 8, wantExact: true},
		{name: "cursor", visible: revision, cursor: encodeTableCursor([]json.RawMessage{json.RawMessage("3"), json.RawMessage("1")})},
		{name: "hit window contradicts metadata", visible: revision, wantTotal: 50},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var pageCalls, countCalls atomic.Int32
			d := &tableStore{visible: map[string]int64{id: tc.visible}, esCountUnreliable: map[string]bool{id: tc.unreliable}, esURL: "http://es.test"}
			d.es = &http.Client{Transport: tableTestTransport(func(r *http.Request) (*http.Response, error) {
				var body struct {
					Size           int  `json:"size"`
					TrackTotalHits bool `json:"track_total_hits"`
				}
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					return nil, err
				}
				if body.Size == 0 {
					countCalls.Add(1)
					if !body.TrackTotalHits {
						t.Error("count must request exact hits")
					}
					return tableMockESResponse(200, `{"hits":{"total":{"value":8,"relation":"eq"},"hits":[]}}`), nil
				}
				pageCalls.Add(1)
				if body.TrackTotalHits {
					t.Error("numeric page should enable the Top-N optimization")
				}
				return tableMockESResponse(200, `{"hits":{"hits":[]}}`), nil
			})}
			table := TableSummary{ID: id, Revision: revision, RowEstimate: 50, Columns: []TableColumn{{ID: "score", Type: "number", ESSlot: "num_1"}}}
			page, err := d.queryTable(context.Background(), tableActor{}, table, tableQuery{
				Sort: []tableSort{{ColumnID: "score"}}, Offset: tc.offset, Cursor: tc.cursor, MinRevision: tc.minRev, Filter: tc.filter,
			})
			if err != nil || page.Total != tc.wantTotal || page.TotalExact != tc.wantExact || pageCalls.Load() != 1 || (countCalls.Load() == 1) != tc.wantCount || countCalls.Load() > 1 {
				t.Fatalf("total=%d exact=%v page/count calls=%d/%d err=%v", page.Total, page.TotalExact, pageCalls.Load(), countCalls.Load(), err)
			}
		})
	}
}

func TestTableCollabCloseWithIsIdempotent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	peers := make(chan *tableCollabPeer, 1)
	var cancellations atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.CloseNow()
		pctx, stop := context.WithCancel(ctx)
		defer stop()
		peers <- &tableCollabPeer{conn: conn, ctx: pctx, cancel: func() { cancellations.Add(1); stop() }}
		<-pctx.Done()
	}))
	defer srv.Close()
	conn, _, err := websocket.Dial(ctx, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()
	var peer *tableCollabPeer
	select {
	case peer = <-peers:
	case <-ctx.Done():
		t.Fatal("peer did not connect")
	}
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() { peer.closeWith(websocket.StatusTryAgainLater, "slow consumer") })
	}
	_, _, readErr := conn.Read(ctx)
	wg.Wait()
	if websocket.CloseStatus(readErr) != websocket.StatusTryAgainLater || cancellations.Load() != 1 {
		t.Fatalf("close status %v, cancel calls %d", readErr, cancellations.Load())
	}
}

type tableCountedMutationCell struct{ calls *atomic.Int32 }

func (c tableCountedMutationCell) MarshalJSON() ([]byte, error) {
	c.calls.Add(1)
	return []byte(`"value"`), nil
}

func TestTableCollabBroadcastMutation(t *testing.T) {
	const table = "tbl_collab"
	for _, tc := range []struct {
		actor        string
		publicPeers  int
		wantMarshals int32
	}{{"user_editor", 0, 1}, {"user_editor", 2, 2}, {"", 2, 1}} {
		t.Run(fmt.Sprintf("actor=%s/public=%d", tc.actor, tc.publicPeers), func(t *testing.T) {
			d := &tableStore{collab: newTableCollabHub(), now: time.Now}
			peers := map[*tableCollabPeer]struct{}{}
			for i := 0; i <= tc.publicPeers; i++ {
				peers[&tableCollabPeer{ctx: context.Background(), out: make(chan []byte, 1), isPublic: i != 0}] = struct{}{}
			}
			past := time.Now().Add(-time.Hour)
			expired := &tableCollabPeer{ctx: context.Background(), out: make(chan []byte, 1), isPublic: true, expiresAt: &past}
			peers[expired] = struct{}{}
			d.collab.rooms[table] = &tableCollabRoom{peers: peers}
			var calls atomic.Int32
			d.broadcastTableMutation(table, tableActor{userID: tc.actor}, tableMutationNotice{
				Kind: "rows", Revision: 7, ScalarPatches: []TableRowScalarPatch{{RowID: "row_one", Version: 2, Cells: map[string]any{"title": tableCountedMutationCell{&calls}}}},
			})
			for peer := range peers {
				select {
				case raw := <-peer.out:
					if peer == expired {
						t.Fatal("expired public peer received mutation")
					}
					var event tableMutationNotice
					wantActor := tc.actor
					if peer.isPublic && wantActor != "" {
						wantActor = tablePublicPeerID(table, wantActor)
					}
					if err := json.Unmarshal(raw, &event); err != nil || event.ActorID != wantActor || event.Revision != 7 || len(event.ScalarPatches) != 1 {
						t.Fatalf("unexpected mutation frame: %s (%v)", raw, err)
					}
				default:
					if peer != expired {
						t.Fatal("active peer received no mutation")
					}
				}
			}
			if calls.Load() != tc.wantMarshals {
				t.Fatalf("serialized payload %d times; want %d", calls.Load(), tc.wantMarshals)
			}
		})
	}
}
