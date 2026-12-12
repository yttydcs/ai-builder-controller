package tables

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/ai-builder/controller/internal/pgutil"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

func OpenDefault(cfg Config) (*Store, error) {
	return Open(cfg, DefaultIndex)
}

func Open(cfg Config, index string) (*Store, error) {
	if cfg.DisableTables || cfg.ElasticsearchURL == "" {
		return nil, nil
	}
	search, err := NewIndex(cfg.ElasticsearchURL, cfg.ElasticsearchUser, cfg.ElasticsearchPassword, index)
	if err != nil {
		return nil, err
	}
	start, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pg, err := OpenPostgres(start, cfg.PostgresDSN)
	if err != nil {
		return nil, err
	}
	outboxParallel := 2
	if rawParallel := strings.TrimSpace(os.Getenv("AI_BUILDER_TABLE_OUTBOX_CONCURRENCY")); rawParallel != "" {
		if parsed, parseErr := strconv.Atoi(rawParallel); parseErr == nil {
			outboxParallel = max(1, min(3, parsed))
		}
	}
	ctx, stop := context.WithCancel(context.Background())
	patchCtx, stopPatches := context.WithCancel(context.Background())
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	d := &Store{Pg: pg, Search: search, shares: cfg.Shares, ledger: cfg.Ledger,
		outboxBulkParallel: outboxParallel,
		PatchCtx:           patchCtx, patchCancel: stopPatches,
		heavySearchSem: make(chan struct{}, 4),
		outboxAckAt:    map[string]time.Time{}, outboxAckRevision: map[string]int64{},
		Now: now, Ctx: ctx, Cancel: stop, wake: make(chan struct{}, 1), progress: make(chan struct{}), Visible: map[string]int64{}, deleteTasks: map[string]string{}, WriteGates: map[string]*TableWriteGate{}, presence: map[string]map[string]TablePresence{}, Collab: NewTableCollabHub(), snapshotGate: make(chan struct{}, 1)}
	if err = d.Search.Ensure(start); err != nil {
		d.Close()
		return nil, fmt.Errorf("initialize table search index: %w", err)
	}
	return d, nil
}

func (d *Store) Start() {
	if d != nil {
		d.Worker.Add(1)
		go d.syncTableOutbox()
	}
}

type tableOutboxKey struct{ tableID, rowID string }

type tableDirtyRow struct {
	key            tableOutboxKey
	seqs           []int64
	deletedVersion int64
	span           *tableRangeReceipt   // logical receipt, never an ES document
	ranges         []*tableRangeReceipt // ranges satisfied by this document
	weight         int                  // full still-pending range width for fairness
}

type tableBulkItem struct {
	Status int `json:"status"`
	Error  struct {
		Type string `json:"type"`
	} `json:"error"`
}

func (d *Store) syncTableOutbox() {
	defer d.Worker.Done()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-d.Ctx.Done():
			return
		case <-d.wake:
		case <-tick.C:
		}
		d.outboxMu.Lock()
		err := runTableOutboxPipeline(d.Ctx, d.prepareTableOutbox, d.submitPreparedTableOutbox)
		d.outboxMu.Unlock()
		if err != nil && d.Ctx.Err() == nil {
			slog.Warn("table outbox sync paused; retrying pending rows")
			// Wake signals must not turn ES overload into a tight retry loop.
			timer := time.NewTimer(time.Second)
			select {
			case <-d.Ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
	}
}

const TableBulkMaxBytes = 12 << 20

const tableSubBulkMaxBytes = 4 << 20

const tableSubBulkMaxDocs = 2000

const tableFastLaneMaxRows = 500

const tableOutboxMaxRows = 10000

type tableSubBulk struct {
	body    []byte
	entries []*tableDirtyRow
}

type tableRangeReceipt struct {
	seq, from, to, end int64 // inclusive; only [from,end] belongs to this batch
	rows               int   // live documents that must be confirmed
}

func (r *tableRangeReceipt) partial() bool { return r.end < r.to }

type tableOutboxReservation struct {
	excludedTables []string
	tableIDs       []string
	extra          []int
	skip           map[int64]bool
	start          map[int64]int64
}

func reserveTableOutbox(entries []*tableDirtyRow) tableOutboxReservation {
	r := tableOutboxReservation{excludedTables: []string{}, tableIDs: []string{}, extra: []int{}, skip: map[int64]bool{}, start: map[int64]int64{}}
	excluded := map[string]bool{}
	counts := map[string]int{}
	for _, group := range groupTableOutbox(entries) {
		if group.marker != nil || group.rows <= tableFastLaneMaxRows {
			// No speculative work for an in-flight fast lane or delete.
			// Only heavy tables need a continuation under the same routing key.
			excluded[group.id] = true
			r.excludedTables = append(r.excludedTables, group.id)
		}
	}
	for _, entry := range entries {
		id := entry.key.tableID
		if excluded[id] {
			continue
		}
		for _, seq := range entry.seqs {
			r.skip[seq] = true
			counts[id]++
		}
		if span := entry.span; span != nil {
			if span.partial() {
				r.start[span.seq] = span.end + 1
			} else {
				r.skip[span.seq] = true
				counts[id]++
			}
		}
	}
	for id, count := range counts {
		r.tableIDs = append(r.tableIDs, id)
		r.extra = append(r.extra, count)
	}
	return r
}

// Jump between table IDs on the revision index. Read a few extra candidates
// to replace exact receipts owned by the in-flight batch, without a seq
// watermark (an older seq can become visible at any time).
const tableOutboxBatchSQL = `
	WITH RECURSIVE queued(table_id) AS (
		(SELECT table_id FROM aib_data_outbox ORDER BY table_id LIMIT 1)
		UNION ALL
		SELECT next.table_id FROM queued
		CROSS JOIN LATERAL (
			SELECT table_id FROM aib_data_outbox WHERE table_id > queued.table_id ORDER BY table_id LIMIT 1
		) AS next
	),
	active AS (SELECT table_id FROM queued WHERE NOT (table_id=ANY($1::text[]))),
	budget AS (
		SELECT CASE WHEN count(*) <= 1 THEN 10000
			ELSE GREATEST(1, LEAST(2000, 10000 / count(*))) END AS per_table FROM active
	)
	SELECT batch.seq, active.table_id, batch.row_id, batch.deleted_version, batch.op,
		batch.seq_from, batch.seq_to, budget.per_table
	FROM active CROSS JOIN budget
	LEFT JOIN unnest($2::text[], $3::int[]) AS reserved(id, n) ON reserved.id=active.table_id
	CROSS JOIN LATERAL (
		SELECT seq, revision, row_id, deleted_version, op, seq_from, seq_to
		FROM aib_data_outbox WHERE table_id=active.table_id
		ORDER BY revision, seq LIMIT (budget.per_table + COALESCE(reserved.n, 0))
	) AS batch
	ORDER BY active.table_id, batch.revision, batch.seq LIMIT 20000`

type tableOutboxCandidate struct {
	key                    tableOutboxKey
	seq, deleted, from, to int64
	op                     string
}

type preparedTableOutbox struct {
	entries             []*tableDirtyRow
	docs                map[tableOutboxKey]map[string]any
	versions            map[tableOutboxKey]int64
	encoded             map[*tableDirtyRow][]byte
	start               time.Time
	scan, fetch, encode time.Duration
}

type tableOutboxPlan struct {
	entries []*tableDirtyRow
	dirty   map[tableOutboxKey]*tableDirtyRow
	tables  []string
	byTable map[string][]*tableDirtyRow
}

func planTableOutbox(candidates []tableOutboxCandidate, quotas map[string]int) tableOutboxPlan {
	p := tableOutboxPlan{dirty: map[tableOutboxKey]*tableDirtyRow{}, byTable: map[string][]*tableDirtyRow{}}
	markers := map[string]bool{}
	for _, c := range candidates {
		if c.key.rowID == "" {
			markers[c.key.tableID] = true
		}
	}
	used := map[string]int{}
	remaining := tableOutboxMaxRows
	for _, c := range candidates {
		id := c.key.tableID
		quota := min(quotas[id]-used[id], remaining)
		if quota <= 0 {
			continue
		}
		if used[id] == 0 {
			p.tables = append(p.tables, id)
		}
		if c.op == "append_range" {
			// Reserve a bounded interval, not just its live rows. This makes
			// progress across deleted gaps and keeps fairness independent of PG.
			span := &tableRangeReceipt{seq: c.seq, from: c.from, to: c.to, end: min(c.to, c.from+int64(quota)-1)}
			weight := int(c.to - c.from + 1)
			if markers[id] {
				span.end = c.to // the delete task covers the full interval
			}
			p.add(&tableDirtyRow{key: c.key, span: span, weight: weight})
			cost := min(quota, int(span.end-span.from+1))
			used[id] += cost
			remaining -= cost
		} else {
			entry := p.row(c.key)
			entry.seqs = append(entry.seqs, c.seq)
			entry.deletedVersion = max(entry.deletedVersion, c.deleted)
			used[id]++
			remaining--
		}
	}
	// A marker seen in the candidate window must win even if a preceding
	// range used the whole row quota. Only ACK the exact selected receipts.
	for _, c := range candidates {
		if c.key.rowID == "" && p.dirty[c.key] == nil && used[c.key.tableID] > 0 {
			p.row(c.key).seqs = []int64{c.seq}
		}
	}
	return p
}

func (p *tableOutboxPlan) add(entry *tableDirtyRow) {
	p.entries = append(p.entries, entry)
	id := entry.key.tableID
	p.byTable[id] = append(p.byTable[id], entry)
}

func (p *tableOutboxPlan) row(key tableOutboxKey) *tableDirtyRow {
	entry := p.dirty[key]
	if entry == nil {
		entry = &tableDirtyRow{key: key}
		p.dirty[key] = entry
		p.add(entry)
	}
	return entry
}

func (d *Store) prepareTableOutbox(ctx context.Context, r tableOutboxReservation) (*preparedTableOutbox, error) {
	start := time.Now()
	tx, err := d.Pg.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	// Use empty (not NULL) exclusion array in the initial fetch.
	if r.excludedTables == nil {
		r.excludedTables = []string{}
	}
	rows, err := tx.Query(ctx, tableOutboxBatchSQL, r.excludedTables, r.tableIDs, r.extra)
	if err != nil {
		return nil, err
	}
	var candidates []tableOutboxCandidate
	quotas := map[string]int{}
	for rows.Next() {
		var c tableOutboxCandidate
		var quota int
		if err := rows.Scan(&c.seq, &c.key.tableID, &c.key.rowID, &c.deleted, &c.op, &c.from, &c.to, &quota); err != nil {
			rows.Close()
			return nil, err
		}
		if r.skip[c.seq] {
			continue
		}
		if c.op == "append_range" {
			if c.key.rowID == "" || c.from <= 0 || c.to < c.from || c.to-c.from >= tableAppendBatchLimit {
				rows.Close()
				return nil, errors.New("invalid append range in table outbox")
			}
			c.from = max(c.from, r.start[c.seq])
		}
		quotas[c.key.tableID] = quota
		candidates = append(candidates, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	plan := planTableOutbox(candidates, quotas)
	if len(plan.entries) == 0 {
		return nil, nil
	}
	batch := &preparedTableOutbox{start: start, scan: time.Since(start), docs: map[tableOutboxKey]map[string]any{}, versions: map[tableOutboxKey]int64{}}
	fetchStart := time.Now()
	for _, id := range plan.tables {
		if plan.dirty[tableOutboxKey{tableID: id}] != nil {
			continue
		}
		cols, err := LoadTableColumns(ctx, tx, id)
		if err != nil {
			return nil, err
		}
		var pointIDs []string
		byRow := map[string]TableRow{}
		for _, entry := range plan.byTable[id] {
			if span := entry.span; span != nil {
				live, err := fetchTableOutboxRange(ctx, tx, id, span)
				if err != nil {
					return nil, err
				}
				span.rows = len(live)
				for _, row := range live {
					byRow[row.ID] = row
					doc := plan.row(tableOutboxKey{id, row.ID})
					doc.ranges = append(doc.ranges, span)
				}
			} else {
				pointIDs = append(pointIDs, entry.key.rowID)
			}
		}
		live, err := FetchTableRows(ctx, tx, id, pointIDs)
		if err != nil {
			return nil, err
		}
		for _, row := range live {
			byRow[row.ID] = row
		}
		var rels map[string]map[string][]TableLink
		if slices.ContainsFunc(cols, func(c TableColumn) bool { return c.Type == "relation" }) {
			liveIDs := make([]string, 0, len(byRow))
			for rowID := range byRow {
				liveIDs = append(liveIDs, rowID)
			}
			rels, err = LoadTableLinks(ctx, tx, id, liveIDs)
			if err != nil {
				return nil, err
			}
		}
		for _, row := range byRow {
			key := tableOutboxKey{id, row.ID}
			batch.docs[key] = tableDocument(id, cols, row, rels[row.ID])
			batch.versions[key] = row.Version
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, err
	}
	batch.fetch = time.Since(fetchStart)
	batch.entries = plan.entries
	// The synchronous entry point can encode as it sends. For a prefetched
	// batch, encode a bounded prefix before the previous batch's ACK.
	if r.skip != nil {
		batch.prefetchEncoding(ctx)
	}
	return batch, nil
}

func fetchTableOutboxRange(ctx context.Context, db pgutil.DB, table string, span *tableRangeReceipt) ([]TableRow, error) {
	rows, err := db.Query(ctx, "SELECT "+tableRowFields+` FROM aib_data_rows
		WHERE table_id=$1 AND row_seq BETWEEN $2 AND $3 ORDER BY row_seq LIMIT $4`, table, span.from, span.end, span.end-span.from+1)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanTableRow)
}

func (d *Store) FlushTableOutbox(ctx context.Context) (int, error) {
	d.outboxMu.Lock()
	defer d.outboxMu.Unlock()
	batch, err := d.prepareTableOutbox(ctx, tableOutboxReservation{})
	if batch == nil || err != nil {
		return 0, err
	}
	return d.submitPreparedTableOutbox(ctx, batch)
}

func runTableOutboxPipeline(ctx context.Context,
	prepare func(context.Context, tableOutboxReservation) (*preparedTableOutbox, error),
	submit func(context.Context, *preparedTableOutbox) (int, error),
) error {
	batch, err := prepare(ctx, tableOutboxReservation{})
	type prepared struct {
		batch *preparedTableOutbox
		err   error
	}
	for batch != nil && err == nil && ctx.Err() == nil {
		// Only one speculative batch. No connection is transferred to HTTP;
		// the producer owns and releases its own short PG read transaction.
		reserved := reserveTableOutbox(batch.entries)
		prefetchCtx, cancel := context.WithCancel(ctx)
		next := make(chan prepared, 1)
		go func() {
			b, err := prepare(prefetchCtx, reserved)
			next <- prepared{b, err}
		}()
		n, sendErr := submit(ctx, batch)
		if sendErr != nil || n == 0 {
			cancel()
			<-next
			return sendErr // Never submit a batch based on unconfirmed progress.
		}
		p := <-next
		cancel()
		batch, err = p.batch, p.err
	}
	return err
}

func (d *Store) submitPreparedTableOutbox(ctx context.Context, batch *preparedTableOutbox) (int, error) {
	confirmed, stats, err := d.publishPreparedTableOutbox(ctx, batch, d.ackTableOutbox)
	totalDur := time.Since(batch.start)
	if err != nil || len(batch.entries) >= 500 || totalDur >= 250*time.Millisecond {
		slog.Info("table outbox flush completed",
			"docs", len(batch.entries), "confirmed", confirmed, "subBatches", stats.subBatches, "parallel", stats.parallel,
			"retryPending", err != nil, "scanMs", batch.scan.Milliseconds(), "pgFetchMs", batch.fetch.Milliseconds(),
			"encodeMs", (stats.encode + batch.encode).Milliseconds(), "bulkMs", stats.bulk.Milliseconds(),
			"deleteMs", stats.deleting.Milliseconds(), "ackMs", stats.ack.Milliseconds(), "totalMs", totalDur.Milliseconds())
	}
	return confirmed, err
}

type tableOutboxGroup struct {
	id       string
	entries  []*tableDirtyRow
	marker   *tableDirtyRow
	receipts int
	rows     int
}

type tableOutboxTimings struct {
	parallel, subBatches        int
	encode, bulk, deleting, ack time.Duration
}

func groupTableOutbox(entries []*tableDirtyRow) []*tableOutboxGroup {
	byID := make(map[string]*tableOutboxGroup)
	groups := make([]*tableOutboxGroup, 0)
	for _, entry := range entries {
		id := entry.key.tableID
		g := byID[id]
		if g == nil {
			g = &tableOutboxGroup{id: id}
			byID[id] = g
			groups = append(groups, g)
		}
		g.entries = append(g.entries, entry)
		g.receipts += len(entry.seqs) + entry.weight
		if entry.span != nil {
			g.rows += entry.weight
		} else if len(entry.ranges) == 0 {
			g.rows++
		}
		if entry.key.rowID == "" {
			g.marker = entry
		}
	}
	// Keep the backlog-based priority even when many receipts coalesce.
	slices.SortStableFunc(groups, func(a, b *tableOutboxGroup) int { return a.receipts - b.receipts })
	return groups
}

// publishTableOutbox runs after the PG snapshot is released. Each document
// occurs only once per flush; only its selected sequence numbers are eligible
// for acknowledgement, irrespective of versions or later commits.
func (d *Store) publishTableOutbox(ctx context.Context, ordered []*tableDirtyRow, documents map[tableOutboxKey]map[string]any,
	versions map[tableOutboxKey]int64, ack func(context.Context, []int64, []string, []string) error) (int, tableOutboxTimings, error) {
	return d.publishPreparedTableOutbox(ctx, &preparedTableOutbox{entries: ordered, docs: documents, versions: versions},
		func(ctx context.Context, seqs []int64, _ []tableRangeReceipt, tables, discarded []string) error {
			return ack(ctx, seqs, tables, discarded)
		})
}

func (b *preparedTableOutbox) encodeEntry(entry *tableDirtyRow, encoder *json.Encoder) error {
	key := entry.key
	doc, version := b.docs[key], b.versions[key]
	if doc == nil {
		version = entry.deletedVersion
		doc = map[string]any{"table_id": key.tableID, "row_id": key.rowID, "row_seq": 0, "deleted": true}
	}
	meta := map[string]any{"_id": key.tableID + ":" + key.rowID, "routing": key.tableID, "version": version, "version_type": "external"}
	if err := encoder.Encode(map[string]any{"index": meta}); err != nil {
		return err
	}
	return encoder.Encode(doc)
}

func (b *preparedTableOutbox) prefetchEncoding(ctx context.Context) {
	start := time.Now()
	defer func() { b.encode = time.Since(start) }()
	b.encoded = map[*tableDirtyRow][]byte{}
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	budget := TableBulkMaxBytes
	for _, group := range groupTableOutbox(b.entries) {
		if group.marker != nil {
			continue
		}
		for _, e := range group.entries {
			if ctx.Err() != nil {
				return
			}
			if e.span != nil || b.docs[e.key] == nil && e.deletedVersion == 0 {
				continue
			}
			buf.Reset()
			if err := b.encodeEntry(e, encoder); err != nil {
				continue // normal submission reports the encoding failure
			}
			if buf.Len() > budget {
				return
			}
			b.encoded[e] = bytes.Clone(buf.Bytes())
			delete(b.docs, e.key)
			delete(b.versions, e.key)
			budget -= buf.Len()
		}
	}
}

func (d *Store) publishPreparedTableOutbox(ctx context.Context, batch *preparedTableOutbox,
	ack func(context.Context, []int64, []tableRangeReceipt, []string, []string) error) (int, tableOutboxTimings, error) {
	start := time.Now()
	parallel := d.outboxBulkParallel
	if parallel <= 0 {
		parallel = 2
	}
	parallel = min(parallel, 3)
	stats := tableOutboxTimings{parallel: parallel}
	var confirmed []int64
	var advance []tableRangeReceipt
	var rangeRows int
	rangeDocs := map[*tableRangeReceipt]int{}
	confirmedTables := map[string]struct{}{}
	discardedTables := map[string]struct{}{}
	record := func(entry *tableDirtyRow) {
		confirmed = append(confirmed, entry.seqs...)
		if len(entry.seqs) > 0 {
			confirmedTables[entry.key.tableID] = struct{}{}
		}
		for _, span := range entry.ranges {
			rangeDocs[span]++
		}
	}
	recordRange := func(entry *tableDirtyRow, covered bool) {
		span := *entry.span
		if covered {
			span.end = span.to // the delete task covered the full interval
		}
		rangeRows += int(span.end - span.from + 1)
		if span.partial() {
			advance = append(advance, span)
		} else {
			confirmed = append(confirmed, span.seq)
			rangeRows-- // already contributes one DELETE receipt
		}
		confirmedTables[entry.key.tableID] = struct{}{}
	}
	var flushed int
	ackConfirmed := func() error {
		if len(confirmed) == 0 && len(advance) == 0 {
			return nil
		}
		started := time.Now()
		ids := make([]string, 0, len(confirmedTables))
		for id := range confirmedTables {
			ids = append(ids, id)
		}
		discarded := make([]string, 0, len(discardedTables))
		for id := range discardedTables {
			discarded = append(discarded, id)
		}
		err := ack(ctx, confirmed, advance, ids, discarded)
		stats.ack += time.Since(started)
		if err != nil {
			return err
		}
		flushed += len(confirmed) + rangeRows
		confirmed = nil
		advance = nil
		rangeRows = 0
		clear(confirmedTables)
		clear(discardedTables)
		return nil
	}

	var failures []error
	var throttled bool
	runLane := func(groups []*tableOutboxGroup, workers int) {
		var body, document bytes.Buffer
		encoder := json.NewEncoder(&document)
		var current []*tableDirtyRow
		var pending []tableSubBulk
		dispatch := func() {
			if len(pending) == 0 {
				return
			}
			started := time.Now()
			var results [3]tableBulkResult
			if len(pending) == 1 {
				results[0] = d.submitTableBulk(ctx, pending[0])
			} else {
				var wg sync.WaitGroup
				for i, sb := range pending {
					wg.Go(func() { results[i] = d.submitTableBulk(ctx, sb) })
				}
				wg.Wait() // drain before recording results or crossing a delete marker
			}
			for _, res := range results[:len(pending)] {
				for _, entry := range res.confirmed {
					record(entry)
				}
				for _, entry := range res.discarded {
					record(entry)
					discardedTables[entry.key.tableID] = struct{}{}
				}
				if res.err != nil {
					failures = append(failures, res.err)
				}
				throttled = throttled || res.throttled
			}
			if throttled {
				// Do not retry rejected receipts in this pass. Send any
				// remaining independent batches serially to ease ES backpressure.
				workers = 1
			}
			stats.subBatches += len(pending)
			stats.bulk += time.Since(started)
			clear(pending)
			pending = pending[:0]
		}
		cut := func() {
			if len(current) == 0 {
				return
			}
			// Transfer ownership of the encoded payload; resetting/reusing
			// its backing array here would race with HTTP readers.
			pending = append(pending, tableSubBulk{body: body.Bytes(), entries: current})
			body, current = bytes.Buffer{}, nil
			if len(pending) == workers {
				dispatch()
			}
		}
		drain := func() { cut(); dispatch() }
		for _, group := range groups {
			if ctx.Err() != nil {
				break
			}
			if group.marker != nil {
				drain()
				started := time.Now()
				deleted, err := d.deleteIndexedTable(ctx, group.id)
				stats.deleting += time.Since(started)
				if err != nil {
					failures = append(failures, err)
				} else if deleted {
					for _, entry := range group.entries {
						if entry.span != nil {
							recordRange(entry, true)
						} else {
							record(entry)
						}
					}
				}
				continue
			}
			for _, entry := range group.entries {
				if ctx.Err() != nil {
					break
				}
				if entry.span != nil {
					continue
				}
				key := entry.key
				encoded := batch.encoded[entry]
				if encoded == nil {
					if batch.docs[key] == nil && entry.deletedVersion == 0 {
						record(entry)
						continue
					}
					document.Reset()
					if err := batch.encodeEntry(entry, encoder); err != nil {
						failures = append(failures, errors.New("could not encode table bulk document"))
						continue
					}
					encoded = document.Bytes()
				}
				if !batch.start.IsZero() {
					delete(batch.encoded, entry)
					delete(batch.docs, key)
					delete(batch.versions, key)
				}
				size := len(encoded)
				if size > TableBulkMaxBytes {
					slog.Warn("Table outbox document exceeds bulk byte limit", "tableId", key.tableID, "rowId", key.rowID)
					record(entry)
					discardedTables[key.tableID] = struct{}{}
					continue
				}
				if size > tableSubBulkMaxBytes {
					// Preserve accepted large cells. A single document cannot
					// be split and must be alone within the 12 MiB budget.
					drain()
					pending = append(pending, tableSubBulk{body: encoded, entries: []*tableDirtyRow{entry}})
					dispatch()
					continue
				}
				if len(current) == tableSubBulkMaxDocs || body.Len()+size > tableSubBulkMaxBytes {
					cut()
				}
				body.Write(encoded)
				current = append(current, entry)
			}
			if workers == 1 {
				drain()
			}
		}
		if ctx.Err() == nil {
			drain()
			for _, group := range groups {
				if group.marker != nil {
					continue
				}
				for _, entry := range group.entries {
					if span := entry.span; span != nil && rangeDocs[span] == span.rows {
						recordRange(entry, false)
					}
				}
			}
		}
	}

	groups := groupTableOutbox(batch.entries)
	var fast, heavy []*tableOutboxGroup
	for _, group := range groups {
		if group.marker == nil && group.rows <= tableFastLaneMaxRows {
			fast = append(fast, group)
		} else {
			heavy = append(heavy, group)
		}
	}
	runLane(fast, 1)
	// Confirm the fast lane before sending a slow bulk, not merely before
	// collecting its response. Visibility waiters can now proceed.
	if err := ackConfirmed(); err != nil {
		failures = append(failures, err)
	} else {
		heavyWorkers := parallel
		if throttled {
			heavyWorkers = 1
		}
		runLane(heavy, heavyWorkers)
		if err := ackConfirmed(); err != nil {
			failures = append(failures, err)
		}
	}
	if ctx.Err() != nil {
		failures = append(failures, ctx.Err())
	}
	stats.encode = time.Since(start) - stats.bulk - stats.deleting - stats.ack
	return flushed, stats, errors.Join(failures...)
}

type tableOutboxAck struct {
	id       string
	revision *int64
}

func (d *Store) ackTableOutbox(ctx context.Context, seqs []int64, advance []tableRangeReceipt, tableIDs, discardedTables []string) error {
	// Split DELETE and pending-revision lookup into two statements inside one
	// transaction so the lookup immediately sees the deletions via the
	// (table_id, revision, seq) index instead of O(n^2) seq<>ALL(cte_array).
	tx, err := d.Pg.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := advanceTableOutboxRanges(ctx, tx, advance); err != nil {
		return err
	}
	acks, err := deleteTableOutboxReceipts(ctx, tx, seqs, tableIDs, discardedTables)
	if err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	d.mergeTableOutboxAcks(acks, discardedTables, time.Now())
	return nil
}

func advanceTableOutboxRanges(ctx context.Context, tx pgx.Tx, advance []tableRangeReceipt) error {
	if len(advance) == 0 {
		return nil
	}
	seqs, from, end := make([]int64, len(advance)), make([]int64, len(advance)), make([]int64, len(advance))
	for i, span := range advance {
		seqs[i], from[i], end[i] = span.seq, span.from, span.end
	}
	_, err := tx.Exec(ctx, `UPDATE aib_data_outbox AS o SET seq_from = a.consumed_end + 1
		FROM unnest($1::bigint[], $2::bigint[], $3::bigint[]) AS a(seq, original_from, consumed_end)
		WHERE o.seq=a.seq AND o.op='append_range' AND o.seq_from BETWEEN a.original_from AND a.consumed_end
			AND a.consumed_end < o.seq_to`, seqs, from, end)
	return err
}

func deleteTableOutboxReceipts(ctx context.Context, tx pgx.Tx, seqs []int64, tableIDs, discardedTables []string) ([]tableOutboxAck, error) {
	if len(seqs) > 0 {
		if _, err := tx.Exec(ctx, `DELETE FROM aib_data_outbox WHERE seq=ANY($1)`, seqs); err != nil {
			return nil, err
		}
	}
	if len(discardedTables) > 0 {
		// A terminal rejection removes the receipt, not the PG row. Persist
		// the loss of count equivalence across restarts and Controllers.
		if _, err := tx.Exec(ctx, `UPDATE aib_data_tables SET es_count_unreliable=true
			WHERE id=ANY($1) AND NOT es_count_unreliable`, discardedTables); err != nil {
			return nil, err
		}
	}
	rows, err := tx.Query(ctx, `SELECT affected.id,
		CASE WHEN t.id IS NULL THEN NULL ELSE GREATEST(0, LEAST(t.revision, COALESCE(pending.rev - 1, t.revision))) END
		FROM unnest($1::text[]) AS affected(id)
		LEFT JOIN aib_data_tables t ON t.id=affected.id
		LEFT JOIN LATERAL (
			SELECT revision AS rev FROM aib_data_outbox WHERE table_id=t.id ORDER BY revision LIMIT 1
		) AS pending ON true`, tableIDs)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (a tableOutboxAck, err error) {
		err = r.Scan(&a.id, &a.revision)
		return
	})
}

func (d *Store) markTableESCountUnreliable(id string) {
	// Caller holds d.mu. Only deletion clears the flag, since replay of a
	// later revision alone does not prove an older discarded row recovered.
	if d.esCountUnreliable == nil {
		d.esCountUnreliable = make(map[string]bool)
	}
	d.esCountUnreliable[id] = true
}

func (d *Store) mergeTableOutboxAcks(acks []tableOutboxAck, discardedTables []string, now time.Time) {
	d.Mu.Lock()
	defer d.Mu.Unlock()
	for _, id := range discardedTables {
		d.markTableESCountUnreliable(id)
	}
	for _, a := range acks {
		if a.revision == nil {
			delete(d.outboxAckAt, a.id)
			delete(d.outboxAckRevision, a.id)
			delete(d.Visible, a.id)
			delete(d.esCountUnreliable, a.id)
		} else if prev, ok := d.outboxAckRevision[a.id]; !ok || *a.revision > prev {
			// pending.rev - 1 can be below the previous watermark; do not
			// regress it or replace the timestamp for an unchanged revision.
			if !now.Before(d.outboxAckAt[a.id]) {
				d.outboxAckAt[a.id] = now
			}
			d.outboxAckRevision[a.id] = *a.revision
		}
	}
	close(d.progress)
	d.progress = make(chan struct{})
}

type tableBulkResult struct {
	confirmed, discarded []*tableDirtyRow
	throttled            bool
	err                  error
}

func (d *Store) submitTableBulk(ctx context.Context, batch tableSubBulk) tableBulkResult {
	var response struct {
		Items []struct{ Index tableBulkItem } `json:"items"`
	}
	if err := d.Search.Request(ctx, "POST", "/"+d.Search.Name+"/_bulk", "application/x-ndjson", batch.body, &response); err != nil {
		var status *SearchStatus
		return tableBulkResult{err: err, throttled: errors.As(err, &status) && status.Status == http.StatusTooManyRequests}
	}
	if len(response.Items) != len(batch.entries) {
		return tableBulkResult{err: errors.New("incomplete Elasticsearch bulk response")}
	}
	var result tableBulkResult
	var rejected, throttled int
	for i, item := range response.Items {
		entry, x := batch.entries[i], item.Index
		switch {
		case x.Status >= 200 && x.Status < 300, x.Status == 409 && x.Error.Type == "version_conflict_engine_exception":
			result.confirmed = append(result.confirmed, entry)
		case x.Status == 400 && (x.Error.Type == "mapper_parsing_exception" || x.Error.Type == "illegal_argument_exception"):
			slog.Warn("Elasticsearch permanently rejected table outbox document", "tableId", entry.key.tableID, "rowId", entry.key.rowID, "errorType", x.Error.Type)
			result.discarded = append(result.discarded, entry)
		default:
			rejected++
			if x.Status == http.StatusTooManyRequests || x.Error.Type == "es_rejected_execution_exception" {
				throttled++
			}
		}
	}
	if rejected > 0 {
		result.throttled = throttled > 0
		result.err = fmt.Errorf("Elasticsearch rejected %d outbox items (%d throttled); receipts retained", rejected, throttled)
	}
	return result
}

func FetchTableRows(ctx context.Context, db pgutil.DB, id string, ids []string) ([]TableRow, error) {
	return fetchTableRowsProjected(ctx, db, id, ids, nil)
}

func fetchTableRowsProjected(ctx context.Context, db pgutil.DB, id string, ids []string, storedColIDs []string) ([]TableRow, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	fields, args := projectTableRowFields([]any{id, ids}, storedColIDs)
	rows, err := db.Query(ctx, "SELECT "+fields+" FROM aib_data_rows WHERE table_id=$1 AND row_id=ANY($2)", args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanTableRow)
}

func projectTableRowFields(args []any, storedColIDs []string) (string, []any) {
	if storedColIDs == nil {
		return tableRowFields, args
	}
	cells := "'{}'::jsonb"
	if len(storedColIDs) > 0 {
		args = append(args, storedColIDs)
		cells = fmt.Sprintf(`(SELECT COALESCE(jsonb_object_agg(k, cells->k), '{}'::jsonb) FROM unnest($%d::text[]) AS k WHERE cells ? k)`, len(args))
	}
	return "row_id,row_seq,version," + cells + ",created_at,updated_at,updated_by,claimed_by,lease_until", args
}

func tableDocument(id string, columns []TableColumn, row TableRow, links map[string][]TableLink) map[string]any {
	doc := map[string]any{"table_id": id, "row_id": row.ID, "row_seq": row.RowSeq, "deleted": false}
	for _, c := range columns {
		value := row.Cells[c.ID]
		if c.ESSlot == "" {
			continue
		}
		if c.Type == "relation" {
			ids := make([]string, 0, len(links[c.ID]))
			for _, link := range links[c.ID] {
				ids = append(ids, link.RowID)
			}
			if len(ids) > 0 {
				doc[c.ESSlot] = ids
			}
		} else if !tableEmpty(value) {
			switch c.Type {
			case "date", "datetime":
				if stamp, ok := tableDate(c.Type, value); ok {
					doc[c.ESSlot] = stamp.UnixMilli()
				}
			case "json", "attachment", "image":
				doc[c.ESSlot] = true
			default:
				doc[c.ESSlot] = value
			}
		}
	}
	return doc
}

// Refresh has one in-flight request and a shared 350ms start interval. A
// caller joins an existing refresh only if it starts after the caller's barrier.
func (d *Store) refreshTableIndex(ctx context.Context, barrier time.Time) error {
	for {
		d.Mu.Lock()
		if !d.refreshed.Before(barrier) {
			d.Mu.Unlock()
			return nil
		}
		if done := d.refreshDone; done != nil {
			d.Mu.Unlock()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-done:
			}
			continue
		}
		now := time.Now()
		delay := time.Until(d.refreshStarted.Add(350 * time.Millisecond))
		if delay > 0 {
			d.Mu.Unlock()
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
			continue
		}
		done := make(chan struct{})
		d.refreshDone, d.refreshStarted = done, now
		d.Mu.Unlock()
		var refreshRes struct {
			Shards *struct {
				Failed *int `json:"failed"`
			} `json:"_shards"`
		}
		err := d.Search.JSON(ctx, "POST", "/"+d.Search.Name+"/_refresh", nil, &refreshRes)
		if err == nil {
			switch {
			case refreshRes.Shards == nil || refreshRes.Shards.Failed == nil:
				err = errors.New("incomplete Elasticsearch index refresh response")
			case *refreshRes.Shards.Failed != 0:
				err = errors.New("Elasticsearch index refresh reported shard failures")
			}
		}
		d.Mu.Lock()
		if err == nil {
			d.refreshed = now
		}
		d.refreshDone = nil
		close(done)
		d.Mu.Unlock()
		return err
	}
}

func (d *Store) isTableESRevisionVisible(id string, revision int64) bool {
	d.Mu.Lock()
	defer d.Mu.Unlock()
	// A newer visible revision also makes older metadata unsafe to count
	// with; this check is for reuse of the exact revision's PG row count.
	if entry := d.SchemaCache[id]; entry != nil && entry.Table.Revision > revision {
		return false
	}
	return revision > 0 && d.Visible[id] == revision && d.outboxAckRevision[id] <= revision && !d.esCountUnreliable[id]
}

func (d *Store) waitTableRevision(ctx context.Context, id string, revision int64) error {
	if revision <= 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		d.Mu.Lock()
		visible, progress := d.Visible[id], d.progress
		d.Mu.Unlock()
		if visible >= revision {
			return nil
		}
		var pending, unreliable bool
		if err := d.Pg.QueryRow(ctx, `SELECT
			EXISTS(SELECT 1 FROM aib_data_outbox WHERE table_id=$1 AND revision<=$2),
			COALESCE((SELECT es_count_unreliable FROM aib_data_tables WHERE id=$1), false)`,
			id, revision).Scan(&pending, &unreliable); err != nil {
			return err
		}
		if !pending {
			barrier := time.Now()
			d.Mu.Lock()
			if at := d.outboxAckAt[id]; d.outboxAckRevision[id] >= revision && !at.IsZero() {
				barrier = at
			}
			d.Mu.Unlock()
			// Elapsed time alone does not prove refresh on idle shards, or
			// after a partial refresh failure. Reuse a successful barrier.
			if err := d.refreshTableIndex(ctx, barrier); err != nil {
				return err
			}
			d.Mu.Lock()
			if unreliable {
				d.markTableESCountUnreliable(id)
			}
			d.Visible[id] = max(revision, d.Visible[id])
			d.Mu.Unlock()
			return nil
		}
		d.signal()
		select {
		case <-ctx.Done():
			return problem(503, "TABLE_INDEX_PENDING", "The requested revision is still indexing. Retry with the same minRevision.")
		case <-progress:
		case <-ticker.C:
		}
	}
}

// A large delete-by-query runs as an Elasticsearch task. The outbox marker
// stays pending until ES confirms completion, without blocking other rows.
func (d *Store) deleteIndexedTable(ctx context.Context, tableID string) (bool, error) {
	d.Mu.Lock()
	task := d.deleteTasks[tableID]
	d.Mu.Unlock()
	if task == "" {
		if err := d.refreshTableIndex(ctx, time.Now()); err != nil {
			return false, err
		}
		path := "/" + d.Search.Name + "/_delete_by_query?routing=" + url.QueryEscape(tableID) + "&conflicts=proceed&refresh=true&wait_for_completion=false"
		var started struct {
			Task string `json:"task"`
		}
		if err := d.Search.JSON(ctx, "POST", path, map[string]any{"query": esTerm("table_id", tableID)}, &started); err != nil {
			return false, err
		}
		if started.Task == "" {
			return false, errors.New("Elasticsearch did not identify its deletion task")
		}
		d.Mu.Lock()
		d.deleteTasks[tableID] = started.Task
		d.Mu.Unlock()
		return false, nil
	}
	var result struct {
		Completed bool            `json:"completed"`
		Error     json.RawMessage `json:"error"`
		Response  *struct {
			Failures         []json.RawMessage `json:"failures"`
			TimedOut         bool              `json:"timed_out"`
			VersionConflicts int64             `json:"version_conflicts"`
		} `json:"response"`
	}
	err := d.Search.JSON(ctx, "GET", "/_tasks/"+url.PathEscape(task), nil, &result)
	var status *SearchStatus
	forgotten := errors.As(err, &status) && status.Status == 404
	if forgotten || (err == nil && result.Completed) {
		d.Mu.Lock()
		delete(d.deleteTasks, tableID)
		delete(d.Visible, tableID)
		d.Mu.Unlock()
	}
	if forgotten {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !result.Completed {
		return false, nil
	}
	if (len(result.Error) > 0 && string(result.Error) != "null") || result.Response == nil ||
		result.Response.TimedOut || len(result.Response.Failures) > 0 {
		return false, errors.New("Elasticsearch table deletion did not complete")
	}
	if result.Response.VersionConflicts > 0 {
		// Under conflicts=proceed, version conflicts mean documents may have
		// landed concurrently with the delete snapshot; sweep once more.
		return false, nil
	}
	return true, nil
}
