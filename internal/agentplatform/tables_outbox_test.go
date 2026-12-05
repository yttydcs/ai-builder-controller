package agentplatform

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func tableMockESResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}
}

func tableMockOutboxStore(transport tableTestTransport) *tableStore {
	return &tableStore{
		es: &http.Client{Transport: transport}, esURL: "http://es.test",
		deleteTasks: map[string]string{}, visible: map[string]int64{}, progress: make(chan struct{}),
		outboxAckRevision: map[string]int64{}, outboxAckAt: map[string]time.Time{},
	}
}

type tableOutboxFixture struct {
	ordered  []*tableDirtyRow
	docs     map[tableOutboxKey]map[string]any
	versions map[tableOutboxKey]int64
	lastSeq  int64
}

func (f *tableOutboxFixture) add(tableID, rowID, body string, receipts int) []int64 {
	if f.docs == nil {
		f.docs, f.versions = make(map[tableOutboxKey]map[string]any), make(map[tableOutboxKey]int64)
	}
	key := tableOutboxKey{tableID, rowID}
	e := &tableDirtyRow{key: key}
	for range receipts {
		f.lastSeq++
		e.seqs = append(e.seqs, f.lastSeq)
	}
	f.ordered = append(f.ordered, e)
	if rowID != "" {
		f.docs[key] = map[string]any{"table_id": tableID, "row_id": rowID, "txt_1": body}
		f.versions[key] = 3
	}
	return e.seqs
}

type tableMockBulkAction struct {
	Index struct {
		ID          string `json:"_id"`
		Routing     string `json:"routing"`
		Version     int    `json:"version"`
		VersionType string `json:"version_type"`
	} `json:"index"`
}

func tableMockBulkRequest(r *http.Request) (int, []tableMockBulkAction, error) {
	payload, err := io.ReadAll(r.Body)
	if err != nil {
		return 0, nil, err
	}
	lines := bytes.Split(bytes.TrimSuffix(payload, []byte("\n")), []byte("\n"))
	if len(lines)%2 != 0 {
		return 0, nil, errors.New("incomplete NDJSON")
	}
	actions := make([]tableMockBulkAction, len(lines)/2)
	for i := range actions {
		if err := json.Unmarshal(lines[2*i], &actions[i]); err != nil {
			return 0, nil, err
		}
		if !json.Valid(lines[2*i+1]) || actions[i].Index.VersionType != "external" || actions[i].Index.Version != 3 {
			return 0, nil, errors.New("invalid externally versioned NDJSON document")
		}
	}
	return len(payload), actions, nil
}

func tableMockBulkOK(count int) *http.Response {
	return tableMockESResponse(http.StatusOK, `{"items":[`+strings.Repeat(`{"index":{"status":201}},`, count-1)+`{"index":{"status":201}}]}`)
}

func TestOutboxFastLaneAndDeleteBarrier(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	var f tableOutboxFixture
	const heavy, small, gone = "tbl_heavy", "tbl_small", "tbl_gone"
	for i := range tableFastLaneMaxRows + 1 {
		body := "small payload at the tail of the third sub-bulk"
		if i < 3 {
			body = strings.Repeat("x", 3<<20)
		} else if i == 3 {
			body = strings.Repeat("x", 7<<20)
		}
		f.add(heavy, fmt.Sprintf("row_%04d", i), body, 1)
	}
	// The delete group is ordered after heavy; it includes a stale row
	// whose document must never reach ES even though we supplied one.
	f.add(gone, "row_stale", "stale", 1)
	f.add(gone, "", "", tableFastLaneMaxRows+1)
	// More than 500 receipts for one row still represent a one-row batch.
	smallSeqs := f.add(small, "row_latest", "v3", tableFastLaneMaxRows+2)

	var inFlightBytes, peakBytes atomic.Int64
	var active, started, finished atomic.Int32
	var fastSent, fastAcked, deletionStarted, largeSent atomic.Bool
	allHeavyStarted := make(chan struct{})
	d := tableMockOutboxStore(func(r *http.Request) (*http.Response, error) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/_bulk"):
			size, items, err := tableMockBulkRequest(r)
			if err != nil {
				return nil, err
			}
			if len(items) > tableSubBulkMaxDocs {
				t.Errorf("sub-bulk exceeded doc budget: %d", len(items))
			}
			if items[0].Index.Routing == small {
				if len(items) != 1 || started.Load() != 0 || !fastSent.CompareAndSwap(false, true) {
					t.Error("small table must be the first independent request")
				}
				return tableMockBulkOK(1), nil
			}
			for _, item := range items {
				if item.Index.Routing != heavy {
					t.Error("delete group row leaked into bulk")
				}
			}
			if !fastAcked.Load() {
				t.Error("heavy bulk started before the fast lane was acknowledged")
			}
			if size > tableSubBulkMaxBytes {
				if size > tableBulkMaxBytes || len(items) != 1 || finished.Load() != 3 || active.Load() != 0 || !largeSent.CompareAndSwap(false, true) {
					t.Errorf("large document was not dispatched alone after draining the wave: %d bytes", size)
				}
				return tableMockBulkOK(1), nil
			}
			n := inFlightBytes.Add(int64(size))
			for old := peakBytes.Load(); n > old && !peakBytes.CompareAndSwap(old, n); old = peakBytes.Load() {
			}
			if active.Add(1) > 3 || n > tableBulkMaxBytes {
				t.Error("concurrent bulk request budget exceeded")
			}
			defer func() { inFlightBytes.Add(-int64(size)); active.Add(-1); finished.Add(1) }()
			if started.Add(1) == 3 {
				close(allHeavyStarted)
			}
			select {
			case <-allHeavyStarted:
			case <-r.Context().Done():
				return nil, r.Context().Err()
			}
			return tableMockBulkOK(len(items)), nil
		case strings.HasSuffix(r.URL.Path, "/_refresh"):
			if active.Load() != 0 || finished.Load() != 4 || !largeSent.Load() {
				t.Error("delete refresh crossed the in-flight bulk barrier")
			}
			return tableMockESResponse(200, `{"_shards":{"failed":0}}`), nil
		case strings.HasSuffix(r.URL.Path, "/_delete_by_query"):
			if active.Load() != 0 || finished.Load() != 4 || r.URL.Query().Get("routing") != gone {
				t.Error("delete did not wait for prior sub-bulks or lost routing")
			}
			deletionStarted.Store(true)
			return tableMockESResponse(200, `{"task":"node:1"}`), nil
		default:
			return nil, errors.New("unexpected ES request")
		}
	})
	d.outboxBulkParallel = 3
	ack := func(_ context.Context, seqs []int64, tables, discarded []string) error {
		switch {
		case slices.Equal(tables, []string{small}):
			if !fastSent.Load() || !slices.Equal(seqs, smallSeqs) || !fastAcked.CompareAndSwap(false, true) {
				t.Error("fast-lane acknowledgement did not match selected receipts")
			}
		case slices.Equal(tables, []string{heavy}):
			if !deletionStarted.Load() || len(seqs) != tableFastLaneMaxRows+1 {
				t.Error("heavy lane acknowledged the wrong receipts")
			}
		default:
			t.Errorf("unconfirmed tables acknowledged: %v", tables)
		}
		if len(discarded) != 0 {
			t.Errorf("unexpected discarded tables: %v", discarded)
		}
		return nil
	}
	count, stats, err := d.publishTableOutbox(ctx, f.ordered, f.docs, f.versions, ack)
	if err != nil || count != len(smallSeqs)+tableFastLaneMaxRows+1 || stats.subBatches != 6 || peakBytes.Load() < 9<<20 || d.deleteTasks[gone] != "node:1" {
		t.Fatalf("outbox drain: count=%d batches=%d peak=%d delete task=%q err=%v", count, stats.subBatches, peakBytes.Load(), d.deleteTasks[gone], err)
	}
}

func TestOutboxPartialFailuresRetainOnlyUnconfirmedReceipts(t *testing.T) {
	var f tableOutboxFixture
	large := strings.Repeat("x", 5<<20)
	oversizeSeq := f.add("tbl_fast", "row_large", large, 1)[0]
	var heavySeqs []int64
	for i := range 2*tableSubBulkMaxDocs + 1 {
		heavySeqs = append(heavySeqs, f.add("tbl_heavy", fmt.Sprintf("row_%04d", i), "", 1)[0])
	}
	var requests atomic.Int32
	d := tableMockOutboxStore(func(r *http.Request) (*http.Response, error) {
		size, items, err := tableMockBulkRequest(r)
		if err != nil {
			return nil, err
		}
		requests.Add(1)
		switch id := items[0].Index.ID; id {
		case "tbl_fast:row_large":
			if size <= tableSubBulkMaxBytes || size > tableBulkMaxBytes || len(items) != 1 || requests.Load() != 1 {
				t.Error("a supported large document must go alone before the heavy lane")
			}
			return tableMockBulkOK(1), nil
		case "tbl_heavy:row_0000":
			var statuses []string
			for i := range items {
				status := `{"index":{"status":201}}`
				switch i {
				case 0:
					status = `{"index":{"status":429,"error":{"type":"es_rejected_execution_exception"}}}`
				case 1:
					status = `{"index":{"status":409,"error":{"type":"version_conflict_engine_exception"}}}`
				case 2:
					status = `{"index":{"status":400,"error":{"type":"mapper_parsing_exception"}}}`
				}
				statuses = append(statuses, status)
			}
			return tableMockESResponse(200, `{"items":[`+strings.Join(statuses, ",")+`]}`), nil
		case "tbl_heavy:row_2000":
			return tableMockESResponse(429, `{"error":{"type":"es_rejected_execution_exception"}}`), nil
		case "tbl_heavy:row_4000":
			return tableMockESResponse(200, `{"items":[{"index":{"status":503}}]}`), nil
		default:
			return nil, errors.New("unexpected HTTP bulk request")
		}
	})
	var acknowledged, held []int64
	var degraded []string
	ack := func(_ context.Context, seqs []int64, _ []string, discarded []string) error {
		acknowledged = append(acknowledged, seqs...)
		degraded = append(degraded, discarded...)
		return nil
	}
	count, _, err := d.publishTableOutbox(context.Background(), f.ordered, f.docs, f.versions, ack)
	var status *tableESStatus
	if !errors.As(err, &status) || status.status != 429 || !strings.Contains(err.Error(), "(1 throttled)") || !strings.Contains(err.Error(), "(0 throttled)") {
		t.Fatalf("partial and whole-request errors were not joined: %v", err)
	}
	want := append([]int64{oversizeSeq}, heavySeqs[1:tableSubBulkMaxDocs]...)
	slices.Sort(acknowledged)
	for seq := int64(1); seq <= f.lastSeq; seq++ {
		if _, found := slices.BinarySearch(acknowledged, seq); !found {
			held = append(held, seq)
		}
	}
	if requests.Load() != 4 || count != len(want) || !slices.Equal(acknowledged, want) || !slices.Equal(degraded, []string{"tbl_heavy"}) ||
		len(held) != tableSubBulkMaxDocs+2 || held[0] != heavySeqs[0] {
		t.Fatalf("incorrect result: ack=%d held=%d degraded=%v requests=%d", count, len(held), degraded, requests.Load())
	}
}

func TestOutboxDeleteConflictsAndShardFailures(t *testing.T) {
	const id = "tbl_delete"
	var f tableOutboxFixture
	row := f.add(id, "row_old", "", 2)
	marker := f.add(id, "", "", 1)
	var refreshes, launches, polls int
	d := tableMockOutboxStore(func(r *http.Request) (*http.Response, error) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/_refresh"):
			refreshes++
			if refreshes == 1 {
				return tableMockESResponse(200, `{"_shards":{"failed":1}}`), nil
			}
			return tableMockESResponse(200, `{"_shards":{"failed":0}}`), nil
		case strings.HasSuffix(r.URL.Path, "/_delete_by_query"):
			launches++
			return tableMockESResponse(200, `{"task":"node:1"}`), nil
		case r.URL.Path == "/_tasks/node:1":
			polls++
			switch polls {
			case 1:
				return tableMockESResponse(200, `{"completed":true,"response":{"version_conflicts":1}}`), nil
			case 2:
				return tableMockESResponse(200, `{"completed":true}`), nil
			default:
				return tableMockESResponse(200, `{"completed":true,"error":null,"response":{"version_conflicts":0}}`), nil
			}
		default:
			return nil, errors.New("unexpected ES request")
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var ackCalls int
	ack := func(_ context.Context, seqs []int64, ids, discarded []string) error {
		ackCalls++
		if !slices.Equal(seqs, append(slices.Clone(row), marker...)) || !slices.Equal(ids, []string{id}) || len(discarded) > 0 {
			t.Error("successful delete should acknowledge only the selected table receipts")
		}
		return nil
	}
	publish := func() (int, error) {
		n, _, err := d.publishTableOutbox(ctx, f.ordered, f.docs, f.versions, ack)
		return n, err
	}
	if n, err := publish(); n != 0 || err == nil || !strings.Contains(err.Error(), "shard failures") || !d.refreshed.IsZero() || launches != 0 {
		t.Fatalf("shard failure advanced deletion or refresh barrier: %d, %v", n, err)
	}
	for attempt := 0; attempt < 5; attempt++ {
		n, err := publish()
		if n != 0 || (err != nil) != (attempt == 3) || ackCalls != 0 {
			t.Fatalf("attempt %d removed an unconfirmed marker: %d %v", attempt, n, err)
		}
	}
	if n, err := publish(); n != 3 || err != nil || ackCalls != 1 || launches != 3 || polls != 3 || !d.refreshed.After(time.Time{}) {
		t.Fatalf("marker not correctly retried and acknowledged: n=%d err=%v ack=%d launches=%d polls=%d", n, err, ackCalls, launches, polls)
	}
}

type tableOutboxReceiptTx struct {
	pgx.Tx
	t       *testing.T
	pending map[int64]int64
	touched bool
}

func (tx *tableOutboxReceiptTx) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	// Model DELETE in the same transaction, including an earlier seq that
	// committed only after the worker fetched its snapshot.
	if sql != "DELETE FROM aib_data_outbox WHERE seq=ANY($1)" || tx.touched {
		tx.t.Errorf("unexpected acknowledgement statement: %s", sql)
	}
	tx.touched = true
	for _, seq := range args[0].([]int64) {
		delete(tx.pending, seq)
	}
	return pgconn.NewCommandTag("DELETE 2"), nil
}

func (tx *tableOutboxReceiptTx) Query(_ context.Context, sql string, args ...any) (pgx.Rows, error) {
	if !tx.touched || !strings.Contains(sql, "ORDER BY revision LIMIT 1") {
		tx.t.Errorf("pending-revision lookup did not follow DELETE: %s", sql)
	}
	rev := int64(5)
	for _, pending := range tx.pending {
		rev = min(rev, pending-1)
	}
	return &tableOutboxReceiptRows{id: args[0].([]string)[0], revision: rev}, nil
}

type tableOutboxReceiptRows struct {
	pgx.Rows
	id       string
	revision int64
	read     bool
}

func (r *tableOutboxReceiptRows) Next() bool {
	if r.read {
		return false
	}
	r.read = true
	return true
}
func (*tableOutboxReceiptRows) Close()     {}
func (*tableOutboxReceiptRows) Err() error { return nil }
func (r *tableOutboxReceiptRows) Scan(dest ...any) error {
	*dest[0].(*string), *dest[1].(**int64) = r.id, &r.revision
	return nil
}

func TestOutboxAckRetainsLateLowerSequence(t *testing.T) {
	var f tableOutboxFixture
	f.lastSeq = 1 // already allocated by a not-yet-committed writer
	f.add("tbl_late", "row_one", "latest version", 2)
	tx := &tableOutboxReceiptTx{t: t, pending: map[int64]int64{2: 3, 3: 5}}
	d := tableMockOutboxStore(func(r *http.Request) (*http.Response, error) {
		_, items, err := tableMockBulkRequest(r)
		if err != nil {
			return nil, err
		}
		if len(items) != 1 {
			t.Error("receipts for the same row must submit one current document")
		}
		tx.pending[1] = 4 // commit after the snapshot, before acknowledgement
		return tableMockESResponse(200, `{"items":[{"index":{"status":409,"error":{"type":"version_conflict_engine_exception"}}}]}`), nil
	})
	n, _, err := d.publishTableOutbox(context.Background(), f.ordered, f.docs, f.versions, func(ctx context.Context, seqs []int64, tables, discarded []string) error {
		acks, err := deleteTableOutboxReceipts(ctx, tx, seqs, tables, discarded)
		if err == nil {
			d.mergeTableOutboxAcks(acks, discarded, time.Now())
		}
		return err
	})
	if err != nil || n != 2 || len(tx.pending) != 1 || tx.pending[1] != 4 || d.outboxAckRevision["tbl_late"] != 3 {
		t.Fatalf("early seq committed late was lost or covered: acked=%d pending=%v watermark=%v err=%v", n, tx.pending, d.outboxAckRevision, err)
	}
}

func TestOutboxAckRevisionMonotonic(t *testing.T) {
	d := tableMockOutboxStore(nil)
	const id = "tbl_ack"
	older := time.Now()
	stamp := older.Add(time.Second)
	later := stamp.Add(time.Second)
	low, high, next := int64(4), int64(5), int64(6)
	previous := d.progress
	d.mergeTableOutboxAcks([]tableOutboxAck{{id, &high}}, nil, stamp)
	select {
	case <-previous:
	default:
		t.Fatal("revision waiters were not notified")
	}
	d.mergeTableOutboxAcks([]tableOutboxAck{{id, &low}}, nil, later)
	d.mergeTableOutboxAcks([]tableOutboxAck{{id, &high}}, nil, later)
	if d.outboxAckRevision[id] != high || !d.outboxAckAt[id].Equal(stamp) {
		t.Fatal("a late or equal pending-revision bound changed the watermark pair")
	}
	d.mergeTableOutboxAcks([]tableOutboxAck{{id, &next}}, nil, later)
	if d.outboxAckRevision[id] != next || !d.outboxAckAt[id].Equal(later) {
		t.Fatal("verified progress did not move the watermark pair")
	}
	d.visible[id] = next
	if !d.isTableESRevisionVisible(id, next) {
		t.Fatal("visible revision should permit trusted count reuse")
	}
	d.mergeTableOutboxAcks([]tableOutboxAck{{id, &next}}, []string{id}, later)
	if d.isTableESRevisionVisible(id, next) {
		t.Fatal("discarded document must disable exact-count reuse")
	}
	d.mergeTableOutboxAcks([]tableOutboxAck{{id, nil}}, nil, later)
	if len(d.outboxAckRevision) != 0 || len(d.outboxAckAt) != 0 || len(d.visible) != 0 || len(d.esCountUnreliable) != 0 {
		t.Fatal("deleted table left visibility/ack state behind")
	}
}

func TestOutboxConcurrentAckMerge(t *testing.T) {
	d := tableMockOutboxStore(nil)
	var wg sync.WaitGroup
	start := time.Now()
	for rev := int64(1); rev <= 20; rev++ {
		wg.Go(func() { d.mergeTableOutboxAcks([]tableOutboxAck{{"tbl", &rev}}, nil, start.Add(time.Duration(rev))) })
	}
	wg.Wait()
	if d.outboxAckRevision["tbl"] != 20 || !d.outboxAckAt["tbl"].Equal(start.Add(20)) {
		t.Fatal("concurrent watermark merges did not preserve the newest revision")
	}
}

func TestTablePostgresJIT(t *testing.T) {
	for _, tc := range []struct {
		name, dsn, envOptions, key, want string
	}{
		{"URL", "postgresql://localhost/db?application_name=fixture", "", "jit", "off"},
		{"keyword", "host=localhost dbname=db application_name='jit=on'", "", "jit", "off"},
		{"URL override", "postgresql://localhost/db?jit=on", "", "jit", "on"},
		{"uppercase override", "host=localhost JIT=on", "", "JIT", "on"},
		{"URL options override", "postgresql://localhost/db?options=-c%20jit%3Don", "", "jit", ""},
		{"keyword options override", "host=localhost options='-c work_mem=16MB --jit=on'", "", "jit", ""},
		{"PGOPTIONS override", "host=localhost", "-cjit=on", "jit", ""},
		{"unrelated options", "host=localhost options='-c work_mem=16MB'", "", "jit", "off"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PGOPTIONS", tc.envOptions)
			cfg, err := pgxpool.ParseConfig(tc.dsn)
			if err != nil {
				t.Fatal("could not parse test DSN")
			}
			params := cfg.ConnConfig.RuntimeParams
			options := params["options"]
			defaultTablePostgresJIT(cfg)
			if got := params[tc.key]; got != tc.want || params["options"] != options || (tc.key != "jit" && params["jit"] != "") {
				t.Errorf("parsed configuration JIT value %q; want %q without modifying options", got, tc.want)
			}
		})
	}
}
