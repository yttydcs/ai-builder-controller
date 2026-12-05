package agentplatform

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const tablePatchGroupLimit = 64

type tablePatchWaiter struct {
	ctx   context.Context
	actor tableActor
	input tableRowsInput
	done  chan patchGroupResult
}

type patchGroupResult struct {
	revision int64
	updated  int
	err      error
}

func (d *tableStore) queueTablePatch(ctx context.Context, actor tableActor, id string, input tableRowsInput) (int, any, error) {
	if err := ctx.Err(); err != nil {
		return 0, nil, err
	}
	w := &tablePatchWaiter{ctx: ctx, actor: actor, input: input, done: make(chan patchGroupResult, 1)}
	d.mu.Lock()
	if err := d.patchCtx.Err(); err != nil {
		d.mu.Unlock()
		return 0, nil, err
	}
	if d.patchQueues == nil {
		d.patchQueues = make(map[string][]*tablePatchWaiter)
	}
	queue, running := d.patchQueues[id]
	d.patchQueues[id] = append(queue, w)
	if !running {
		d.patchWorkers.Go(func() { d.runTablePatchQueue(id) })
	}
	d.mu.Unlock()

	select {
	case result := <-w.done:
		if result.err != nil {
			return 0, nil, result.err
		}
		return 200, map[string]any{"revision": result.revision, "updated": result.updated}, nil
	case <-ctx.Done():
		return 0, nil, ctx.Err()
	}
}

func (d *tableStore) runTablePatchQueue(id string) {
	for {
		d.mu.Lock()
		if len(d.patchQueues[id]) == 0 {
			delete(d.patchQueues, id)
			d.mu.Unlock()
			return
		}
		d.mu.Unlock()

		release, err := d.enterTableWrite(d.patchCtx, id)
		if err != nil {
			d.mu.Lock()
			queue := d.patchQueues[id]
			delete(d.patchQueues, id)
			d.mu.Unlock()
			for _, w := range queue {
				w.done <- patchGroupResult{err: err}
			}
			return
		}
		batch := d.takeTablePatchGroup(id)
		if len(batch) > 0 {
			d.runTablePatchGroup(id, batch)
		}
		release()
	}
}

func (d *tableStore) takeTablePatchGroup(id string) []*tablePatchWaiter {
	d.mu.Lock()
	defer d.mu.Unlock()

	queue := d.patchQueues[id]
	batch := make([]*tablePatchWaiter, 0, min(len(queue), tablePatchGroupLimit))
	seen := map[string]bool{}
	count, taken := 0, 0
	for _, w := range queue {
		if w.ctx.Err() != nil {
			taken++
			continue
		}
		rows := w.input.Rows
		if len(rows) == 0 {
			rows = w.input.Patches
		}
		n := min(len(rows), tableBatchLimit)
		if len(batch) == tablePatchGroupLimit || count+n > tableBatchLimit {
			break
		}
		// Leave overlapping requests in FIFO order for the next revision.
		overlap := false
		for _, row := range rows[:n] {
			if seen[tablePatchRowID(row)] {
				overlap = true
				break
			}
		}
		if overlap {
			break
		}
		for _, row := range rows[:n] {
			if id := tablePatchRowID(row); id != "" {
				seen[id] = true
			}
		}
		batch = append(batch, w)
		count += n
		taken++
	}
	clear(queue[:taken])
	d.patchQueues[id] = queue[taken:]
	return batch
}

type preparedTablePatch struct {
	waiter      *tablePatchWaiter
	inputs      []tableRowInput
	colIndex    map[string]int
	relations   map[string]map[string]bool
	relationErr error
	err         error
	updated     int
}

func (d *tableStore) runTablePatchGroup(id string, batch []*tablePatchWaiter) {
	if len(batch) == 1 {
		batch[0].done <- d.runSingleTablePatch(id, batch[0])
		return
	}
	patches := make([]preparedTablePatch, len(batch))
	for i, w := range batch {
		patches[i].waiter = w
	}
	revision, replay, err := d.commitTablePatchGroup(id, patches)
	for _, p := range patches {
		result := patchGroupResult{err: p.err}
		if result.err == nil {
			switch {
			case replay && p.updated > 0:
				result = d.runSingleTablePatch(id, p.waiter)
			case err != nil:
				result.err = err
			default:
				result.revision, result.updated = revision, p.updated
			}
		}
		p.waiter.done <- result
	}
}

func (d *tableStore) runSingleTablePatch(id string, w *tablePatchWaiter) patchGroupResult {
	ctx, cancel := context.WithCancel(w.ctx)
	stop := context.AfterFunc(d.patchCtx, cancel)
	defer cancel()
	defer stop()
	_, result, err := d.mutateTableLocked(ctx, id, w.actor, "rows", d.tableRowsMutation(ctx, w.actor, "patch", w.input))
	if err != nil {
		return patchGroupResult{err: err}
	}
	response := result.(map[string]any)
	return patchGroupResult{revision: response["revision"].(int64), updated: response["updated"].(int)}
}

func (d *tableStore) commitTablePatchGroup(id string, patches []preparedTablePatch) (int64, bool, error) {
	started := time.Now()
	// A departing caller must leave the shared transaction usable by its peers.
	ctx, cancel := context.WithCancel(d.patchCtx)
	defer cancel()
	var active atomic.Int32
	active.Store(int32(len(patches)))
	for _, p := range patches {
		stop := context.AfterFunc(p.waiter.ctx, func() {
			if active.Add(-1) == 0 {
				cancel()
			}
		})
		defer stop()
	}
	tx, err := d.pg.Begin(ctx)
	if err != nil {
		return 0, false, err
	}
	defer tx.Rollback(ctx)
	t, err := loadTable(ctx, tx, id, true)
	if err != nil {
		return 0, false, err
	}
	t.Columns, err = loadTableColumns(ctx, tx, id)
	if err != nil {
		return 0, false, err
	}
	t.Revision++
	t.UpdatedAt = d.now().UTC()

	var ids []string
	hasRelations, autoOptions := false, false
	uniqueCols := map[string]TableColumn{}
	for _, c := range t.Columns {
		if c.Unique {
			uniqueCols[c.ID] = c
		}
		hasRelations = hasRelations || c.Type == "relation"
		autoOptions = autoOptions || c.Config.AllowAutoCreate
	}
	colIndex := indexTableCellColumns(t.Columns)
	for i := range patches {
		p := &patches[i]
		p.colIndex = colIndex
		if err := d.prepareTablePatch(ctx, tx, t, p); err != nil {
			return 0, false, err
		}
		if p.err != nil {
			continue
		}
		for _, in := range p.inputs {
			ids = append(ids, in.ID)
		}
		if hasRelations {
			p.collectRelations(t)
		}
	}
	if len(ids) == 0 {
		return 0, false, nil
	}
	if err := validatePatchGroupRelations(ctx, tx, patches); err != nil {
		return 0, false, err
	}
	rows, err := fetchTableRows(ctx, tx, id, ids)
	if err != nil {
		return 0, false, err
	}
	current := make(map[string]TableRow, len(rows))
	for _, row := range rows {
		current[row.ID] = row
	}

	tApply := time.Now()
	var applied []tableRowInput
	var updates []TableRow
	var updatedIDs []string
	options := map[int]bool{}
	releasedKeys, claimedKeys := map[tablePatchKey]int{}, map[tablePatchKey]int{}
	survivors := 0
	var actor tableActor
	for i := range patches {
		p := &patches[i]
		if p.err != nil {
			continue
		}
		changedOptions := applyPreparedTablePatch(&t, p, current, autoOptions)
		if p.err != nil {
			continue
		}
		for _, in := range p.inputs {
			row := current[in.ID]
			row.Version++
			row.UpdatedAt, row.UpdatedBy = t.UpdatedAt, p.waiter.actor.userID
			for col, value := range in.cells {
				if c, unique := uniqueCols[col]; unique {
					before, err := matchesTableUnique(c, row.Cells[col])
					if err != nil {
						return 0, false, err
					}
					after, err := matchesTableUnique(c, value)
					if err != nil {
						return 0, false, err
					}
					if before != after {
						if before != "" {
							releasedKeys[tablePatchKey{col, before}] = i
						}
						if after != "" {
							claimedKeys[tablePatchKey{col, after}] = i
						}
					}
				}
				if value == nil {
					delete(row.Cells, col)
				} else {
					row.Cells[col] = value
				}
			}
			updates = append(updates, row)
			updatedIDs = append(updatedIDs, row.ID)
		}
		for i := range changedOptions {
			options[i] = true
		}
		applied = append(applied, p.inputs...)
		p.updated = len(p.inputs)
		if survivors == 0 {
			actor = p.waiter.actor
		} else if actor.userID != p.waiter.actor.userID {
			actor = tableActor{}
		}
		survivors++
	}
	if survivors == 0 {
		return 0, false, nil
	}
	for key, releaser := range releasedKeys {
		// A bulk update deletes old unique keys together. Replay handoffs
		// in request order so they see the same constraints as separate writes.
		if claimant, ok := claimedKeys[key]; ok && claimant != releaser {
			return 0, true, nil
		}
	}
	for i := range options {
		if err := writeTableColumn(ctx, tx, id, t.Columns[i]); err != nil {
			return 0, false, err
		}
	}
	if len(options) > 0 {
		t.SchemaVersion++
	}
	tPersist := time.Now()
	if err := persistTableRows(ctx, tx, t, nil, updates, tableTouchedRowColumns(applied), false); err != nil {
		return 0, survivors > 1, err
	}
	if err := updateTableMetadata(ctx, tx, t); err != nil {
		return 0, false, err
	}
	tCommit := time.Now()
	if err := tx.Commit(ctx); err != nil {
		return 0, survivors > 1 && tablePatchCommitRejected(err), err
	}
	if len(updates) >= 1000 {
		slog.Info("table patch group committed", "tableId", id, "requests", survivors, "rows", len(updates),
			"prepareMs", tApply.Sub(started).Milliseconds(), "applyMs", tPersist.Sub(tApply).Milliseconds(),
			"persistMs", tCommit.Sub(tPersist).Milliseconds(), "commitMs", time.Since(tCommit).Milliseconds())
	}
	t.collabNotice = tableRowWriteNotice(t, "patch", applied, updatedIDs, updates)
	d.tableMutationCommitted(t, actor, "rows")
	return t.Revision, false, nil
}

type tablePatchKey struct {
	column string
	value  string
}

func tablePatchCommitRejected(err error) bool {
	// Replay only when the server rejected the commit. A lost response can
	// leave its outcome unknown, so replaying could apply the patch twice.
	var pgErr *pgconn.PgError
	return errors.Is(err, pgx.ErrTxCommitRollback) ||
		errors.As(err, &pgErr) && (strings.HasPrefix(pgErr.Code, "23") || pgErr.Code == "40001" || pgErr.Code == "40P01")
}

func (d *tableStore) prepareTablePatch(ctx context.Context, tx pgx.Tx, t TableSummary, p *preparedTablePatch) error {
	w := p.waiter
	p.err = w.ctx.Err()
	if p.err == nil {
		p.err = w.actor.authorize(t, "rows")
	}
	if p.err != nil {
		return nil
	}
	if w.actor.share != nil {
		if err := d.checkTableShareActive(ctx, tx, *w.actor.share); err != nil {
			var api *apiError
			if !errors.As(err, &api) {
				return err
			}
			p.err = err
			return nil
		}
	}
	p.inputs, p.err = tableRowInputs(w.input, tableBatchLimit)
	return nil
}

func (p *preparedTablePatch) collectRelations(t TableSummary) {
	changes := tableCellChanges{relations: map[string]map[string]bool{}, colIndex: p.colIndex}
	for _, in := range p.inputs {
		for key, raw := range in.cells {
			if i, err := changes.columnIndex(&t, key); err == nil && t.Columns[i].Type == "relation" {
				c := t.Columns[i]
				// The patch's full normalization reports malformed values.
				value, _ := normalizeTableCell(&c, raw, false)
				changes.addRelations(c, value)
			}
		}
	}
	p.relations = changes.relations
}

func validatePatchGroupRelations(ctx context.Context, tx pgx.Tx, patches []preparedTablePatch) error {
	relations := map[string]map[string]bool{}
	actors := map[string][]tableActor{}
	count, last := 0, 0
	for i, p := range patches {
		if len(p.relations) > 0 {
			count, last = count+1, i
		}
		for target, ids := range p.relations {
			if relations[target] == nil {
				relations[target] = map[string]bool{}
			}
			maps.Copy(relations[target], ids)
			actors[target] = append(actors[target], p.waiter.actor)
		}
	}
	err := validateTableRelations(ctx, tx, relations, func(t TableSummary) bool {
		for _, actor := range actors[t.ID] {
			if !actor.canRead(t) {
				return false
			}
		}
		return true
	})
	var api *apiError
	if err == nil || !errors.As(err, &api) {
		return err
	}
	if count == 1 {
		patches[last].relationErr = err
		return nil
	}
	for i := range patches {
		p := &patches[i]
		err = validateTableRelations(ctx, tx, p.relations, p.waiter.actor.canRead)
		if err != nil && !errors.As(err, &api) {
			return err
		}
		p.relationErr = err
	}
	return nil
}

func applyPreparedTablePatch(t *TableSummary, p *preparedTablePatch, current map[string]TableRow, autoOptions bool) map[int]bool {
	if p.err = p.waiter.ctx.Err(); p.err != nil {
		return nil
	}
	working := *t
	manageSchema := p.waiter.actor.permissions(*t).CanManageSchema
	if manageSchema && autoOptions {
		working.Columns = cloneTableColumns(t.Columns)
	}
	changes := tableCellChanges{options: map[int]bool{}, colIndex: p.colIndex}
	for i, in := range p.inputs {
		p.inputs[i].cells, p.err = changes.normalize(&working, in.cells, manageSchema)
		if p.err != nil {
			return nil
		}
		if in.ID == "" {
			p.err = invalid("Every patch requires rowId and cells.")
			return nil
		}
	}
	if p.err = p.relationErr; p.err != nil {
		return nil
	}
	seen := make(map[string]bool, len(p.inputs))
	for _, in := range p.inputs {
		row, exists := current[in.ID]
		switch {
		case !exists:
			p.err = missing()
		case seen[in.ID]:
			p.err = invalid("A batch cannot change the same row twice.")
		case in.expected != 0 && row.Version != in.expected:
			p.err = problem(409, "ROW_CHANGED", "A row version changed. Reload it before patching.")
		}
		if p.err != nil {
			return nil
		}
		seen[in.ID] = true
	}
	t.Columns = working.Columns
	return changes.options
}
