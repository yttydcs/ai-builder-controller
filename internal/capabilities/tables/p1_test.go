package tables

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"testing"
	"time"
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
		if !TableIDs([]string{id}, "row_") || len(id) != 36 || err != nil || stamp != ms || i > 0 && all[i-1] >= id {
			t.Fatalf("malformed or nonmonotonic ID: %s", id)
		}
	}
	single, err := newRowID()
	if err != nil || len(single) != 36 || !TableIDs([]string{single}, "row_") {
		t.Fatalf("invalid single ID: %s, %v", single, err)
	}
}

func TestTablePresenceKeepsOnlyLatestWithoutTakingMutationSlots(t *testing.T) {
	peer := &TableCollabPeer{Ctx: context.Background(), Out: make(chan []byte, tableCollabOutQueueCap), presenceReady: make(chan struct{}, 1)}
	for i := 1; i <= 4096; i++ {
		peer.sendPresence(uint64(i), []byte(fmt.Sprint(i)))
	}
	peer.sendPresence(1, []byte("older concurrent broadcast"))
	if len(peer.Out) != 0 || len(peer.presenceReady) != 1 || peer.queued != 0 {
		t.Fatal("presence used reliable queue capacity")
	}
	for i := range tableCollabOutQueueCap {
		if !peer.SendRaw([]byte(fmt.Sprint(i))) {
			t.Fatal("mutated frame was crowded out")
		}
	}
	<-peer.presenceReady
	if string(peer.takePresence()) != "4096" || peer.takePresence() != nil {
		t.Fatal("presence did not coalesce to the latest frame")
	}
	for i := range tableCollabOutQueueCap {
		if string(<-peer.Out) != fmt.Sprint(i) {
			t.Fatal("mutated frames lost ordering")
		}
	}
}

func TestTableDeepAnchorAndCountCachesByVisibleRevision(t *testing.T) {
	const id = "tbl_cached"
	d := &Store{Visible: map[string]int64{id: 7}, Search: Index{Name: DefaultIndex, URL: "http://es.test"}}
	var searches int
	d.Search.Client = &http.Client{Transport: TableTestTransport(func(r *http.Request) (*http.Response, error) {
		searches++
		deadline, ok := r.Context().Deadline()
		if !ok || time.Until(deadline) > 12*time.Second {
			t.Error("deep offset bypassed query timeout")
		}
		return TableMockESResponse(200, `{"hits":{"total":{"value":8,"relation":"eq"}}}`), nil
	})}
	ctx := context.Background()
	table := TableSummary{ID: id, Revision: 7, Columns: []TableColumn{{ID: "n", Type: "number", ESSlot: "num_0"}}}
	q := TableQuery{Filter: &TableFilter{ColumnID: "n", Op: "is_not_empty"}, Offset: 10001}
	query := func() {
		page, err := d.QueryTable(ctx, Actor{}, table, q)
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
	q.Sort = []TableSort{{Column: "_seq", Direction: "desc"}}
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
	d := &Store{Visible: map[string]int64{id: 7}, Search: Index{Name: DefaultIndex, URL: "http://es.test"}}
	counts := make(chan struct{}, 10)
	d.Search.Client = &http.Client{Transport: TableTestTransport(func(r *http.Request) (*http.Response, error) {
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
		return TableMockESResponse(200, `{"hits":{"total":{"value":0,"relation":"eq"},"hits":[]}}`), nil
	})}
	table := TableSummary{ID: id, Revision: 7, Columns: []TableColumn{{ID: "n", Type: "number", ESSlot: "num_0"}}}
	q := TableQuery{Filter: &TableFilter{ColumnID: "n", Op: "is_not_empty"}}
	query := func() {
		page, err := d.QueryTable(context.Background(), Actor{}, table, q)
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
