package agentplatform

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestTableSearchPairSharesHeavySlotAndCancelsLastWaiter(t *testing.T) {
	ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	searchCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	started, stopped := make(chan struct{}, 2), make(chan struct{}, 2)
	d := &tableStore{esURL: "http://es.test", heavySearchSem: make(chan struct{}, 1), es: &http.Client{Transport: tableTestTransport(func(r *http.Request) (*http.Response, error) {
		started <- struct{}{}
		<-r.Context().Done()
		stopped <- struct{}{}
		return nil, r.Context().Err()
	})}}
	done := make(chan error, 1)
	go func() {
		table := TableSummary{ID: "tbl_heavy", RowEstimate: tableHeavySearchRows}
		_, err := d.searchTablePageAndCount(searchCtx, table, 1, map[string]int{"size": 5}, map[string]int{"size": 0}, true)
		done <- err
	}()
	for range 2 {
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal("page and count did not start under the single available heavy slot")
		}
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("caller did not cancel: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("last waiter did not return promptly")
	}
	for range 2 {
		select {
		case <-stopped:
		case <-ctx.Done():
			t.Fatal("in-flight ES request survived the last waiter")
		}
	}
	release, err := d.enterHeavySearch(ctx)
	if err != nil {
		t.Fatal("heavy slot leaked on cancellation", err)
	}
	release()
}

type tableTargetListDB struct {
	tableDB
	t       *testing.T
	target  TableSummary
	queries int
}

type tableTargetListRows struct {
	pgx.Rows
	target TableSummary
	next   bool
}

func (r *tableTargetListRows) Next() bool { old := r.next; r.next = false; return old }
func (*tableTargetListRows) Close()       {}
func (*tableTargetListRows) Err() error   { return nil }
func (r *tableTargetListRows) Scan(values ...any) error {
	return tableP1SummaryScan(r.target, values...)
}
func (db *tableTargetListDB) Query(_ context.Context, sql string, args ...any) (pgx.Rows, error) {
	db.queries++
	if !strings.Contains(sql, "WHERE id = ANY($1)") || !slices.Equal(args[0].([]string), []string{"tbl_target", "tbl_missing"}) {
		db.t.Fatal("expected one deduplicated target metadata lookup")
	}
	return &tableTargetListRows{target: db.target, next: true}, nil
}

func TestTableLinkedTitleCacheRequiresFreshTargetACL(t *testing.T) {
	ctx := context.Background()
	db := &tableTargetListDB{t: t, target: TableSummary{ID: "tbl_target", Scope: "project", ProjectID: "prj_target", Revision: 4}}
	source := TableSummary{ID: "tbl_source", Columns: []TableColumn{
		{ID: "rel", Type: "relation", ESSlot: "rel_0", Config: tableColumnConfig{TargetTableID: "tbl_target"}},
		{ID: "rel2", Type: "relation", ESSlot: "rel_1", Config: tableColumnConfig{TargetTableID: "tbl_target"}},
		{ID: "obsolete", Type: "relation", ESSlot: "rel_2", Config: tableColumnConfig{TargetTableID: "tbl_missing"}},
	}}
	var searches atomic.Int32
	d := &tableStore{esURL: "http://es.test", visible: map[string]int64{db.target.ID: 4}, es: &http.Client{Transport: tableTestTransport(func(r *http.Request) (*http.Response, error) {
		searches.Add(1)
		return tableMockESResponse(200, `{"hits":{"hits":[{"_source":{"row_id":"row_private"}}]}}`), nil
	})}}
	filter := &tableFilter{ColumnID: "rel", Op: "linked_title_contains", Value: "private"}
	actor := tableActor{userID: "user_a", roles: map[string]string{"prj_target": "viewer"}}
	compile := func(a tableActor) error {
		before := db.queries
		targets, err := d.visibleTableTargets(ctx, db, a, source)
		if err != nil {
			return err
		}
		if db.queries != before+1 {
			t.Fatal("missing per-request target metadata load")
		}
		_, err = d.compileTableFilter(ctx, source, targets, filter)
		return err
	}
	for range 2 {
		if err := compile(actor); err != nil {
			t.Fatal(err)
		}
	}
	if searches.Load() != 1 {
		t.Fatal("linked results did not reuse revision cache")
	}
	for _, denied := range []tableActor{
		{userID: actor.userID}, // ACL revoked since warming the shared cache
		{userID: actor.userID, roles: actor.roles, token: &MemoryToken{ProjectIDs: []string{"prj_source"}}},
		{userID: "public:visitor", share: &TableShare{TableID: source.ID}},
	} {
		if err := compile(denied); err == nil {
			t.Fatal("cached private target reused without authorization")
		}
	}
	if searches.Load() != 1 {
		t.Fatal("unauthorized actor searched target index")
	}
	db.target.Revision++
	d.visible[db.target.ID]++
	if err := compile(actor); err != nil || searches.Load() != 2 {
		t.Fatalf("cache survived a target revision change: %v", err)
	}
}
