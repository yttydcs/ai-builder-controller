package tables

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/ai-builder/controller/internal/pgutil"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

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
	d := &Store{Search: Index{Name: DefaultIndex, URL: "http://elasticsearch", Client: &http.Client{Transport: TableTestTransport(func(r *http.Request) (*http.Response, error) {
		requests <- struct{}{}
		select {
		case <-respond:
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"hits":{"total":{"value":3,"relation":"eq"}}}`))}, nil
	})}}}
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

type TableQueryCount struct {
	pgutil.DB
	Queries int
}

func (db *TableQueryCount) Query(ctx context.Context, query string, args ...any) (pgx.Rows, error) {
	db.Queries++
	return db.DB.Query(ctx, query, args...)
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
			d := &Store{Search: Index{Name: DefaultIndex, URL: "http://elasticsearch", Client: &http.Client{Transport: TableTestTransport(func(r *http.Request) (*http.Response, error) {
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
			})}}}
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
	d := &Store{}
	original := TableSummary{ID: "tbl_cached", slots: map[string]int{"txt": 1}, Columns: []TableColumn{{
		ID: "col_cached", Config: TableColumnConfig{TargetTableID: "tbl_target", Options: []tableOption{{Label: "original"}}},
	}}}
	d.PutCachedTable(original, true)
	original.Columns[0].Config.Options[0].Label = "changed after put"
	row, err := d.Schema(context.Background(), original.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	row.Columns[0].Config.TargetTableID = ""
	row.Columns[0].Config.Options[0].Label = "changed after read"
	row.slots["txt"] = 2
	row, err = d.Schema(context.Background(), original.ID, true)
	if err != nil || row.Columns[0].Config.TargetTableID != "tbl_target" ||
		row.Columns[0].Config.Options[0].Label != "original" || row.slots["txt"] != 1 {
		t.Fatalf("cache entry changed through a caller's copy: %+v, %v", row, err)
	}
}

type TableTestPatch struct {
	actor Actor
	input TableRowsInput
}

func RunConcurrentTablePatches(t *testing.T, d *Store, id string, patches ...TableTestPatch) []patchGroupResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	release, err := d.EnterTableWrite(ctx, id)
	if err != nil {
		t.Fatal(NasTableFailure(err))
	}
	release = sync.OnceFunc(release)
	defer release()
	results := make([]chan patchGroupResult, len(patches))
	for i, p := range patches {
		done := make(chan patchGroupResult, 1)
		results[i] = done
		go func() {
			_, payload, err := d.WriteRows(ctx, p.actor, id, "patch", p.input)
			out := patchGroupResult{Err: err}
			if err == nil {
				result := payload.(map[string]any)
				out.Revision, out.Updated = result["revision"].(int64), result["updated"].(int)
			}
			done <- out
		}()
		for {
			d.Mu.Lock()
			queued := len(d.patchQueues[id])
			d.Mu.Unlock()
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

func TableTestRowPatch(id string, version int, cells map[string]any) map[string]any {
	return map[string]any{"rowId": id, "expectedVersion": json.Number(fmt.Sprint(version)), "cells": cells}
}
