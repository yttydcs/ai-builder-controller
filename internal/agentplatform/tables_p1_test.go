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
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestTableRowIDTimestampAndMonotonicity(t *testing.T) {
	const ms = int64(1770000000000)
	var g tableRowIDGenerator
	first, err := g.next(ms, tableAppendBatchLimit)
	if err != nil {
		t.Fatal(err)
	}
	next, err := g.next(ms-1, 2) // clock reversal cannot regress a writer
	if err != nil {
		t.Fatal(err)
	}
	all := append(first, next...)
	for i, id := range all {
		stamp, err := strconv.ParseInt(id[4:16], 16, 64)
		if !tableIDs([]string{id}, "row_") || len(id) != 36 || err != nil || stamp != ms || i > 0 && all[i-1] >= id {
			t.Fatalf("malformed or nonmonotonic ID: %s", id)
		}
	}
	single, err := newRowID()
	if err != nil || len(single) != 36 || !tableIDs([]string{single}, "row_") {
		t.Fatalf("invalid single ID: %s, %v", single, err)
	}
}

func TestTableGzipBodyLimits(t *testing.T) {
	compress := func(body string) []byte {
		var raw bytes.Buffer
		gz := gzip.NewWriter(&raw)
		if _, err := io.WriteString(gz, body); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
		return raw.Bytes()
	}
	const body = `{"rows":[{"Title":"A"}]}`
	good, bomb := compress(body), compress(strings.Repeat("z", 4096))
	for _, tc := range []struct {
		name          string
		raw           []byte
		limit, length int64
		status        int
	}{
		{"gzip", good, 128, int64(len(good)), 0},
		{"decompressed bomb", bomb, 128, -1, 413},
		{"chunked compressed bytes", good, int64(len(good) - 1), -1, 413},
		{"known compressed bytes", good, 64 << 20, (64 << 20) + 1, 413},
		{"corrupt gzip", good[:len(good)-2], 128, -1, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", "/", bytes.NewReader(tc.raw))
			req.Header.Set("Content-Encoding", "gzip")
			req.ContentLength = tc.length
			raw, err := readEncodedTableBody(httptest.NewRecorder(), req, tc.limit)
			if tc.status == 0 {
				if err != nil || string(raw) != body {
					t.Fatalf("decoded %q, error %v", raw, err)
				}
			} else {
				var api *apiError
				if !errors.As(err, &api) || api.status != tc.status || tc.status == 413 && api.code != "BODY_TOO_LARGE" {
					t.Fatalf("unexpected error %v", err)
				}
			}
		})
	}
}

type tableP1Scan func(...any) error

func (f tableP1Scan) Scan(dest ...any) error { return f(dest...) }

func tableP1SummaryScan(summary TableSummary, dest ...any) error {
	src := []any{summary.ID, summary.Scope, summary.ProjectID, summary.OwnerID, summary.Name, summary.Description, summary.PrimaryColID,
		summary.DefaultRowHeight, summary.SchemaVersion, summary.Revision, summary.nextSeq, summary.RowEstimate, summary.slots, summary.CreatedAt, summary.UpdatedAt}
	for i, val := range src {
		reflect.ValueOf(dest[i]).Elem().Set(reflect.ValueOf(val))
	}
	return nil
}

type tableAppendReplayTx struct {
	pgx.Tx
	t        *testing.T
	read     int
	bodyHash string
}

func (tx *tableAppendReplayTx) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	tx.read++
	if tx.read == 1 {
		if !strings.HasSuffix(sql, " FOR UPDATE") {
			tx.t.Fatal("receipt lookup must be serialized by the table lock")
		}
		return tableP1Scan(func(dest ...any) error {
			return tableP1SummaryScan(TableSummary{ID: "tbl_a", Scope: "personal", OwnerID: "user_a", Revision: 9}, dest...)
		})
	}
	if !strings.Contains(sql, "FROM aib_data_write_receipts") || !reflect.DeepEqual(args, []any{"tbl_a", "user_a", "request-1"}) {
		tx.t.Fatal("receipt scope or order is wrong")
	}
	return tableP1Scan(func(dest ...any) error {
		*dest[0].(*string), *dest[1].(*int64), *dest[2].(*int), *dest[3].(*[]string) = tx.bodyHash, 7, 2, []string{"row_one", "row_two"}
		return nil
	})
}

func TestTableAppendIdempotencyReplayAndConflict(t *testing.T) {
	ctx := context.Background()
	r := httptest.NewRequest("POST", "/", nil)
	r.Header.Set("Idempotency-Key", "request-1")
	key, err := readTableAppendKey(r, []byte(`{"rows":[{},{}]}`))
	if err != nil || key == nil {
		t.Fatalf("valid key was rejected: %v", err)
	}
	for _, tc := range []struct {
		hash, actor string
		status      int
		code        string
		reads       int
	}{
		{key.hash, "user_a", 200, "", 2},
		{digest([]byte("different")), "user_a", 200, "IDEMPOTENCY_CONFLICT", 2},
		{key.hash, "user_b", 0, "NOT_FOUND", 1},
	} {
		tx := &tableAppendReplayTx{t: t, bodyHash: tc.hash}
		d := &tableStore{}
		status, result, err := d.mutateTableTx(ctx, tx, "tbl_a", tableActor{userID: tc.actor}, "rows", func(tx pgx.Tx) (any, error) {
			return loadTableAppendReceipt(ctx, tx, "tbl_a", tc.actor, *key)
		}, func(pgx.Tx, *TableSummary) (int, any, error) {
			t.Fatal("replay performed a new write")
			return 0, nil, nil
		})
		if tc.code == "" {
			if err != nil || status != tc.status || !reflect.DeepEqual(result, tableAppendResult{Inserted: 2, RowIDs: []string{"row_one", "row_two"}, Revision: 7, replayed: true}) {
				t.Fatalf("incorrect replay: %v %v", result, err)
			}
		} else {
			var api *apiError
			if !errors.As(err, &api) || api.code != tc.code || tc.code == "IDEMPOTENCY_CONFLICT" && api.status != 409 {
				t.Fatalf("wrong replay error: %+v", err)
			}
		}
		if tx.read != tc.reads {
			t.Fatal("receipt was read before authorization")
		}
	}
	for _, bad := range []string{"", strings.Repeat("k", 129), "newline\n"} {
		r.Header.Set("Idempotency-Key", bad)
		if _, err := readTableAppendKey(r, nil); err == nil {
			t.Fatalf("invalid key accepted: %q", bad)
		}
	}
}

func TestTablePresenceKeepsOnlyLatestWithoutTakingMutationSlots(t *testing.T) {
	peer := &tableCollabPeer{ctx: context.Background(), out: make(chan []byte, tableCollabOutQueueCap), presenceReady: make(chan struct{}, 1)}
	for i := 1; i <= 4096; i++ {
		peer.sendPresence(uint64(i), []byte(fmt.Sprint(i)))
	}
	peer.sendPresence(1, []byte("older concurrent broadcast"))
	if len(peer.out) != 0 || len(peer.presenceReady) != 1 || peer.queued != 0 {
		t.Fatal("presence used reliable queue capacity")
	}
	for i := range tableCollabOutQueueCap {
		if !peer.sendRaw([]byte(fmt.Sprint(i))) {
			t.Fatal("mutated frame was crowded out")
		}
	}
	<-peer.presenceReady
	if string(peer.takePresence()) != "4096" || peer.takePresence() != nil {
		t.Fatal("presence did not coalesce to the latest frame")
	}
	for i := range tableCollabOutQueueCap {
		if string(<-peer.out) != fmt.Sprint(i) {
			t.Fatal("mutated frames lost ordering")
		}
	}
}

func TestAuthExpectedActorAndCookieIsolation(t *testing.T) {
	f := setup(t)
	a := newAccount(f, "p1@example.test", "bootstrap", "")
	_, pat := a.memoryToken(map[string]any{"name": "p1-read", "mode": "read", "allScopes": true, "scopes": []string{"memory"}})
	call := func(method, path, expected, csrf, bearer string, cookie bool) (*httptest.ResponseRecorder, map[string]any) {
		r := httptest.NewRequest(method, "http://controller"+path, strings.NewReader(`{"name":"Must not create"}`))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", "http://localhost:5173")
		r.Header.Set(expectedActorHeader, expected)
		r.Header.Set("X-CSRF-Token", csrf)
		if cookie {
			r.AddCookie(a.cookie)
		}
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		w := httptest.NewRecorder()
		f.server.ServeHTTP(w, r)
		var body map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return w, body
	}
	w, body := call("POST", "/api/v1/projects", "user_old", "old-csrf", "", true)
	if w.Code != 409 || errorCode(body) != "AUTH_ACTOR_MISMATCH" || w.Header().Get(actorIDHeader) != a.userID || len(f.server.store.state.Projects) != 0 {
		t.Fatalf("account switch reached business logic or wrong error: %d %v", w.Code, body)
	}
	w, body = call("GET", "/api/v1/auth/me", a.userID, "", "", true)
	if w.Code != 200 || w.Header().Get(actorIDHeader) != a.userID {
		t.Fatalf("missing authenticated actor header: %d %v", w.Code, body)
	}
	w, body = call("GET", "/api/v1/auth/me", "user_old", "", "", true)
	if w.Code != 409 || errorCode(body) != "AUTH_ACTOR_MISMATCH" {
		t.Fatalf("stale request could read: %d %v", w.Code, body)
	}
	for _, tc := range []struct {
		path, bearer string
		cookie       bool
	}{
		{"/api/v1/auth/me", "", false},
		{"/api/v1/machines", ownerToken, true},
		{"/api/v1/memory/index", pat, true},
		{"/api/v1/public-table-shares/tsharetok_test/query", "", true},
	} {
		method := "GET"
		if strings.Contains(tc.path, "public-table-shares") {
			method = "POST"
		}
		w, _ := call(method, tc.path, "user_old", "", tc.bearer, tc.cookie)
		if w.Header().Get(actorIDHeader) != "" || w.Code == 409 || tc.bearer != "" && w.Code != 200 {
			t.Errorf("non-cookie route leaked actor or applied actor precondition: %s %d", tc.path, w.Code)
		}
	}
}

func TestCORSExpectedActorAndContentEncoding(t *testing.T) {
	f := setup(t)
	for _, method := range []string{"OPTIONS", "GET"} {
		r := httptest.NewRequest(method, "http://controller/api/v1/auth/status", nil)
		r.Header.Set("Origin", "http://localhost:5173")
		r.Header.Set("Access-Control-Request-Method", "POST")
		r.Header.Set("Access-Control-Request-Headers", "Content-Encoding, x-aibuilder-expected-actor, Idempotency-Key")
		w := httptest.NewRecorder()
		f.server.ServeHTTP(w, r)
		if method == "OPTIONS" {
			headers := strings.Split(w.Header().Get("Access-Control-Allow-Headers"), ", ")
			if w.Code != 204 || !slices.Contains(headers, expectedActorHeader) || !slices.Contains(headers, "Content-Encoding") {
				t.Fatal("preflight rejected the new headers", w.Code, headers)
			}
		} else if w.Code != 200 || !strings.Contains(w.Header().Get("Access-Control-Expose-Headers"), actorIDHeader) {
			t.Fatal("actor header cannot be read by the allowed browser origin")
		}
	}
}

func TestTableDeepAnchorAndCountCachesByVisibleRevision(t *testing.T) {
	const id = "tbl_cached"
	d := &tableStore{visible: map[string]int64{id: 7}, esURL: "http://es.test"}
	var searches int
	d.es = &http.Client{Transport: tableTestTransport(func(r *http.Request) (*http.Response, error) {
		searches++
		deadline, ok := r.Context().Deadline()
		if !ok || time.Until(deadline) > 12*time.Second {
			t.Error("deep offset bypassed query timeout")
		}
		return tableMockESResponse(200, `{"hits":{"total":{"value":8,"relation":"eq"}}}`), nil
	})}
	ctx := context.Background()
	table := TableSummary{ID: id, Revision: 7, Columns: []TableColumn{{ID: "n", Type: "number", ESSlot: "num_0"}}}
	q := tableQuery{Filter: &tableFilter{ColumnID: "n", Op: "is_not_empty"}, Offset: 10001}
	query := func() {
		page, err := d.queryTable(ctx, tableActor{}, table, q)
		if err != nil || page.Total != 8 || !page.TotalExact {
			t.Fatalf("wrong deep page: %+v, %v", page, err)
		}
	}
	query()
	query()
	if searches != 1 {
		t.Fatalf("deep anchor cache missed: %d", searches)
	}
	q.Offset++
	query()
	q.Sort = []tableSort{{Column: "_seq", Direction: "desc"}}
	query()
	table.Revision++ // not yet confirmed visible
	query()
	query()
	if searches != 5 {
		t.Fatalf("offset/sort/revision failed to invalidate anchor cache: %d", searches)
	}
}

func TestTableCountCacheSkipsUnconfirmedAndChangedFilters(t *testing.T) {
	const id = "tbl_count"
	d := &tableStore{visible: map[string]int64{id: 7}, esURL: "http://es.test"}
	counts := make(chan struct{}, 10)
	d.es = &http.Client{Transport: tableTestTransport(func(r *http.Request) (*http.Response, error) {
		var body struct {
			Size           int
			TrackTotalHits bool `json:"track_total_hits"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			return nil, err
		}
		if body.Size == 0 {
			counts <- struct{}{}
		}
		return tableMockESResponse(200, `{"hits":{"total":{"value":0,"relation":"eq"},"hits":[]}}`), nil
	})}
	table := TableSummary{ID: id, Revision: 7, Columns: []TableColumn{{ID: "n", Type: "number", ESSlot: "num_0"}}}
	q := tableQuery{Filter: &tableFilter{ColumnID: "n", Op: "is_not_empty"}}
	query := func() {
		page, err := d.queryTable(context.Background(), tableActor{}, table, q)
		if err != nil || page.Total != 0 || !page.TotalExact {
			t.Fatalf("wrong count: %+v, %v", page, err)
		}
	}
	query()
	query()
	if len(counts) != 1 {
		t.Fatalf("visible revision did not reuse exact count: %d", len(counts))
	}
	q.Filter.Op = "is_empty"
	query()
	table.Revision++
	query()
	query()
	if len(counts) != 4 {
		t.Fatalf("count leaked across filters or unconfirmed revisions: %d", len(counts))
	}
}
