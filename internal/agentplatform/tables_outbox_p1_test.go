package agentplatform

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

type tableRangeWriteTx struct {
	tableRecordingReindexTx
	insert []any
}

func (tx *tableRangeWriteTx) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	if !strings.Contains(sql, "'append_range'") {
		return pgconn.CommandTag{}, errors.New("unexpected range write")
	}
	tx.insert = args
	return pgconn.NewCommandTag("INSERT 0 1"), nil
}

func TestOutboxAppendRangeWrite(t *testing.T) {
	for _, tc := range []struct {
		appendOnly bool
		n          int
	}{{true, 2}, {false, 2}, {true, 1}} {
		tx := &tableRangeWriteTx{tableRecordingReindexTx: tableRecordingReindexTx{copied: map[string][][]any{}}}
		rows := []TableRow{{ID: "row_one", RowSeq: 7}, {ID: "row_two", RowSeq: 8}}
		if err := reindexTableRows(context.Background(), tx, TableSummary{ID: "tbl_a", Revision: 4}, rows[:tc.n], nil, nil, tc.appendOnly); err != nil {
			t.Fatal(err)
		}
		copied := tx.copied["aib_data_outbox"]
		if tc.appendOnly && tc.n == 2 {
			if !reflect.DeepEqual(tx.insert, []any{"tbl_a", "range:7:8", int64(4), int64(7), int64(8)}) || len(copied) != 0 {
				t.Fatalf("expected one non-marker range receipt, got %v / %v", tx.insert, copied)
			}
		} else if tx.insert != nil || len(copied) != tc.n {
			t.Fatalf("expected %d point receipts, got %v / %v", tc.n, tx.insert, copied)
		}
	}
}

type tableRangeAckTx struct {
	tableOutboxReceiptTx
	from, to int64
}

func (tx *tableRangeAckTx) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	if strings.HasPrefix(sql, "UPDATE aib_data_outbox AS o SET seq_from") {
		seqs, from, end := args[0].([]int64), args[1].([]int64), args[2].([]int64)
		if !slices.Equal(seqs, []int64{7}) || !slices.Equal(from, []int64{tx.from}) || len(end) != 1 || end[0] >= tx.to {
			tx.t.Fatalf("invalid partial ACK: %v", args)
		}
		tx.from = end[0] + 1
		tx.touched = true
		return pgconn.NewCommandTag("UPDATE 1"), nil
	}
	return tx.tableOutboxReceiptTx.Exec(ctx, sql, args...)
}

func TestOutboxAppendRangePartialAndCompleteAck(t *testing.T) {
	ctx := context.Background()
	key := tableOutboxKey{"tbl_heavy", "range:1:12000"}
	plan := planTableOutbox([]tableOutboxCandidate{
		{key: key, seq: 7, op: "append_range", from: 1, to: 12000},
		{key: tableOutboxKey{"tbl_small", "row_small"}, seq: 8},
	}, map[string]int{"tbl_heavy": 2000, "tbl_small": 2000})
	span := plan.entries[0].span
	if span.end != 2000 || !span.partial() || plan.entries[0].weight != 12000 {
		t.Fatalf("wrong range width/quota: %+v / %+v", span, plan.entries[0])
	}
	// The range contains one surviving row (now patched to version 3); the
	// deleted holes require no documents. Its pending revision stays put.
	row := plan.row(tableOutboxKey{"tbl_heavy", "row_patched"})
	row.ranges, span.rows = []*tableRangeReceipt{span}, 1
	small := plan.entries[1].key
	var order []string
	d := tableMockOutboxStore(func(r *http.Request) (*http.Response, error) {
		_, actions, err := tableMockBulkRequest(r)
		if err != nil {
			return nil, err
		}
		if len(actions) != 1 || strings.Contains(actions[0].Index.ID, "range:") {
			t.Fatal("only live row documents reach bulk")
		}
		order = append(order, actions[0].Index.Routing)
		return tableMockBulkOK(1), nil
	})
	tx := &tableRangeAckTx{tableOutboxReceiptTx: tableOutboxReceiptTx{t: t, pending: map[int64]int64{7: 4, 8: 4}}, from: 1, to: 12000}
	batch := &preparedTableOutbox{entries: plan.entries, docs: map[tableOutboxKey]map[string]any{row.key: {"row_id": "row_patched"}, small: {"row_id": "row_small"}}, versions: map[tableOutboxKey]int64{row.key: 3, small: 3}}
	publish := func(batch *preparedTableOutbox) (int, error) {
		n, _, err := d.publishPreparedTableOutbox(ctx, batch, func(ctx context.Context, seqs []int64, partial []tableRangeReceipt, tables, discarded []string) error {
			tx.touched = false
			if err := advanceTableOutboxRanges(ctx, tx, partial); err != nil {
				return err
			}
			acks, err := deleteTableOutboxReceipts(ctx, tx, seqs, tables, discarded)
			if err == nil {
				d.mergeTableOutboxAcks(acks, discarded, time.Now())
			}
			return err
		})
		return n, err
	}
	n, err := publish(batch)
	if err != nil || n != 2001 || !slices.Equal(order, []string{"tbl_small", "tbl_heavy"}) || tx.from != 2001 || tx.pending[7] != 4 || d.outboxAckRevision["tbl_heavy"] != 3 {
		t.Fatalf("partial ACK or fast-lane ordering failed: n=%d, err=%v, order=%v, pending=%v, from=%d", n, err, order, tx.pending, tx.from)
	}
	plan = planTableOutbox([]tableOutboxCandidate{{key: key, seq: 7, op: "append_range", from: tx.from, to: tx.to}}, map[string]int{key.tableID: 10000})
	n, err = publish(&preparedTableOutbox{entries: plan.entries})
	if err != nil || n != 10000 || len(tx.pending) != 0 || d.outboxAckRevision["tbl_heavy"] != 5 || len(order) != 2 {
		t.Fatalf("final ACK failed: n=%d err=%v pending=%v", n, err, tx.pending)
	}
}

func TestOutboxAppendRangeRejectDoesNotAdvance(t *testing.T) {
	key := tableOutboxKey{"tbl_a", "row_retry"}
	span := &tableRangeReceipt{seq: 7, from: 1, end: 10000, to: 12000, rows: 1}
	batch := &preparedTableOutbox{entries: []*tableDirtyRow{
		{key: tableOutboxKey{key.tableID, "range:1:12000"}, span: span, weight: 12000},
		{key: key, ranges: []*tableRangeReceipt{span}},
	}, docs: map[tableOutboxKey]map[string]any{key: {"row_id": key.rowID}}, versions: map[tableOutboxKey]int64{key: 3}}
	d := tableMockOutboxStore(func(r *http.Request) (*http.Response, error) {
		return tableMockESResponse(200, `{"items":[{"index":{"status":429}}]}`), nil
	})
	n, _, err := d.publishPreparedTableOutbox(context.Background(), batch,
		func(context.Context, []int64, []tableRangeReceipt, []string, []string) error {
			t.Error("the rejected slice must not be acknowledged")
			return nil
		})
	if n != 0 || err == nil {
		t.Fatalf("expected the entire range slice to remain pending, got %d, %v", n, err)
	}
}

func TestOutboxAppendRangeDeleteMarker(t *testing.T) {
	const id = "tbl_gone"
	plan := planTableOutbox([]tableOutboxCandidate{
		{key: tableOutboxKey{id, "range:1:20000"}, seq: 7, op: "append_range", from: 1, to: 20000},
		{key: tableOutboxKey{tableID: id}, seq: 8, op: "delete"},
	}, map[string]int{id: 10000})
	d := tableMockOutboxStore(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/_tasks/n:1" {
			return tableMockESResponse(200, `{"completed":true,"response":{"version_conflicts":0}}`), nil
		}
		return nil, errors.New("unexpected bulk or ES request")
	})
	d.deleteTasks[id] = "n:1"
	called := false
	n, _, err := d.publishPreparedTableOutbox(context.Background(), &preparedTableOutbox{entries: plan.entries}, func(_ context.Context, seqs []int64, partial []tableRangeReceipt, _, _ []string) error {
		called = true
		if !slices.Equal(seqs, []int64{7, 8}) || len(partial) != 0 {
			t.Errorf("delete marker failed to cover full range: %v, %v", seqs, partial)
		}
		return nil
	})
	if err != nil || !called || n != 20001 {
		t.Fatalf("marker coverage: n=%d, called=%v, error=%v", n, called, err)
	}
}

func TestOutboxPipelinePrefetchAndACKBarrier(t *testing.T) {
	for _, fail := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		first := &preparedTableOutbox{entries: []*tableDirtyRow{
			{key: tableOutboxKey{"tbl_a", "range:1:12000"}, span: &tableRangeReceipt{seq: 8, from: 1, end: 10000, to: 12000}, weight: 12000},
			{key: tableOutboxKey{"tbl_a", "row_one"}, seqs: []int64{9}},
			{key: tableOutboxKey{tableID: "tbl_gone"}, seqs: []int64{10}},
		}}
		next := &preparedTableOutbox{}
		prefetched := make(chan struct{})
		var acked, sentNext bool
		stop := errors.New("simulated failed ACK")
		err := runTableOutboxPipeline(ctx, func(ctx context.Context, r tableOutboxReservation) (*preparedTableOutbox, error) {
			if r.skip == nil {
				return first, nil
			}
			if len(r.start) == 0 {
				return nil, nil
			}
			if r.skip[7] || !r.skip[9] || r.skip[8] || r.start[8] != 10001 || !slices.Equal(r.excludedTables, []string{"tbl_gone"}) {
				t.Error("prefetch must not skip a late lower seq or an unconsumed range suffix")
			}
			close(prefetched)
			return next, nil
		}, func(ctx context.Context, batch *preparedTableOutbox) (int, error) {
			if batch == first {
				select {
				case <-prefetched:
				case <-ctx.Done():
					return 0, ctx.Err()
				}
				if fail {
					return 0, stop
				}
				acked = true
			} else {
				sentNext = true
				if !acked {
					t.Error("prefetched batch was submitted before ACK")
				}
			}
			return 1, nil
		})
		if fail && (!errors.Is(err, stop) || sentNext) || !fail && (err != nil || !sentNext) {
			t.Fatalf("fail=%v sentNext=%v err=%v", fail, sentNext, err)
		}
	}
}
