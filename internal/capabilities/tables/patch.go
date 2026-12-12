package tables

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
	Actor Actor
	input TableRowsInput
	done  chan patchGroupResult
}

type patchGroupResult struct {
	Revision int64
	Updated  int
	Err      error
}

func (d *Store) queueTablePatch(ctx context.Context, actor Actor, id string, input TableRowsInput) (int, any, error) {
	if err := ctx.Err(); err != nil {
		return 0, nil, err
	}
	w := &tablePatchWaiter{ctx: ctx, Actor: actor, input: input, done: make(chan patchGroupResult, 1)}
	d.Mu.Lock()
	if err := d.PatchCtx.Err(); err != nil {
		d.Mu.Unlock()
		return 0, nil, err
	}
	if d.patchQueues == nil {
		d.patchQueues = make(map[string][]*tablePatchWaiter)
	}
	queue, running := d.patchQueues[id]
	d.patchQueues[id] = append(queue, w)
	if !running {
		d.PatchWorkers.Go(func() { d.runTablePatchQueue(id) })
	}
	d.Mu.Unlock()

	select {
	case result := <-w.done:
		if result.Err != nil {
			return 0, nil, result.Err
		}
		return 200, map[string]any{"revision": result.Revision, "updated": result.Updated}, nil
	case <-ctx.Done():
		return 0, nil, ctx.Err()
	}
}

func (d *Store) runTablePatchQueue(id string) {
	for {
		d.Mu.Lock()
		if len(d.patchQueues[id]) == 0 {
			delete(d.patchQueues, id)
			d.Mu.Unlock()
			return
		}
		d.Mu.Unlock()

		release, err := d.EnterTableWrite(d.PatchCtx, id)
		if err != nil {
			d.Mu.Lock()
			queue := d.patchQueues[id]
			delete(d.patchQueues, id)
			d.Mu.Unlock()
			for _, w := range queue {
				w.done <- patchGroupResult{Err: err}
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

func (d *Store) takeTablePatchGroup(id string) []*tablePatchWaiter {
	d.Mu.Lock()
	defer d.Mu.Unlock()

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

type PreparedTablePatch struct {
	Waiter      *tablePatchWaiter
	inputs      []tableRowInput
	colIndex    map[string]int
	relations   map[string]map[string]bool
	relationErr error
	err         error
	Updated     int
}

func (d *Store) runTablePatchGroup(id string, batch []*tablePatchWaiter) {
	if len(batch) == 1 {
		batch[0].done <- d.runSingleTablePatch(id, batch[0])
		return
	}
	patches := make([]PreparedTablePatch, len(batch))
	for i, w := range batch {
		patches[i].Waiter = w
	}
	revision, replay, err := d.commitTablePatchGroup(id, patches)
	for _, p := range patches {
		result := patchGroupResult{Err: p.err}
		if result.Err == nil {
			switch {
			case replay && p.Updated > 0:
				result = d.runSingleTablePatch(id, p.Waiter)
			case err != nil:
				result.Err = err
			default:
				result.Revision, result.Updated = revision, p.Updated
			}
		}
		p.Waiter.done <- result
	}
}

func (d *Store) runSingleTablePatch(id string, w *tablePatchWaiter) patchGroupResult {
	ctx, cancel := context.WithCancel(w.ctx)
	stop := context.AfterFunc(d.PatchCtx, cancel)
	defer cancel()
	defer stop()
	_, result, err := d.mutateTableLocked(ctx, id, w.Actor, "rows", d.tableRowsMutation(ctx, w.Actor, "patch", w.input))
	if err != nil {
		return patchGroupResult{Err: err}
	}
	response := result.(map[string]any)
	return patchGroupResult{Revision: response["revision"].(int64), Updated: response["updated"].(int)}
}

func (d *Store) commitTablePatchGroup(id string, patches []PreparedTablePatch) (int64, bool, error) {
	started := time.Now()
	// A departing caller must leave the shared transaction usable by its peers.
	ctx, cancel := context.WithCancel(d.PatchCtx)
	defer cancel()
	var active atomic.Int32
	active.Store(int32(len(patches)))
	for _, p := range patches {
		stop := context.AfterFunc(p.Waiter.ctx, func() {
			if active.Add(-1) == 0 {
				cancel()
			}
		})
		defer stop()
	}
	tx, err := d.Pg.Begin(ctx)
	if err != nil {
		return 0, false, err
	}
	defer tx.Rollback(ctx)
	t, err := LoadTable(ctx, tx, id, true)
	if err != nil {
		return 0, false, err
	}
	t.Columns, err = LoadTableColumns(ctx, tx, id)
	if err != nil {
		return 0, false, err
	}
	t.Revision++
	t.UpdatedAt = d.Now().UTC()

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
	rows, err := FetchTableRows(ctx, tx, id, ids)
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
	var actor Actor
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
			row.UpdatedAt, row.UpdatedBy = t.UpdatedAt, p.Waiter.Actor.UserID
			for col, value := range in.cells {
				if c, unique := uniqueCols[col]; unique {
					before, err := MatchesTableUnique(c, row.Cells[col])
					if err != nil {
						return 0, false, err
					}
					after, err := MatchesTableUnique(c, value)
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
		p.Updated = len(p.inputs)
		if survivors == 0 {
			actor = p.Waiter.Actor
		} else if actor.UserID != p.Waiter.Actor.UserID {
			actor = Actor{}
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
	t.CollabNotice = tableRowWriteNotice(t, "patch", applied, updatedIDs, updates)
	if d.MessageRowsChanged != nil {
		writers := make([]Actor, 0, len(patches))
		for _, patch := range patches {
			if patch.Updated != 0 {
				writers = append(writers, patch.Waiter.Actor)
			}
		}
		if err := d.MessageRowsChanged(ctx, tx, t, actor, writers); err != nil {
			return 0, false, err
		}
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

func (d *Store) prepareTablePatch(ctx context.Context, tx pgx.Tx, t TableSummary, p *PreparedTablePatch) error {
	w := p.Waiter
	p.err = w.ctx.Err()
	if p.err == nil {
		p.err = w.Actor.Authorize(t, "rows")
	}
	if p.err != nil {
		return nil
	}
	if w.Actor.Share != nil {
		if err := d.checkTableShareActive(ctx, tx, *w.Actor.Share); err != nil {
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

func (p *PreparedTablePatch) collectRelations(t TableSummary) {
	changes := tableCellChanges{relations: map[string]map[string]bool{}, colIndex: p.colIndex}
	for _, in := range p.inputs {
		for key, raw := range in.cells {
			if i, err := changes.columnIndex(&t, key); err == nil && t.Columns[i].Type == "relation" {
				c := t.Columns[i]
				// The patch's full normalization reports malformed values.
				value, _ := NormalizeTableCell(&c, raw, false)
				changes.addRelations(c, value)
			}
		}
	}
	p.relations = changes.relations
}

func validatePatchGroupRelations(ctx context.Context, tx pgx.Tx, patches []PreparedTablePatch) error {
	relations := map[string]map[string]bool{}
	actors := map[string][]Actor{}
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
			actors[target] = append(actors[target], p.Waiter.Actor)
		}
	}
	err := validateTableRelations(ctx, tx, relations, func(t TableSummary) bool {
		for _, actor := range actors[t.ID] {
			if !actor.CanRead(t) {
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
		err = validateTableRelations(ctx, tx, p.relations, p.Waiter.Actor.CanRead)
		if err != nil && !errors.As(err, &api) {
			return err
		}
		p.relationErr = err
	}
	return nil
}

func applyPreparedTablePatch(t *TableSummary, p *PreparedTablePatch, current map[string]TableRow, autoOptions bool) map[int]bool {
	if p.err = p.Waiter.ctx.Err(); p.err != nil {
		return nil
	}
	working := *t
	manageSchema := p.Waiter.Actor.Permissions(*t).CanManageSchema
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

func (d *Store) PendingPatches(id string) int {
	d.Mu.Lock()
	defer d.Mu.Unlock()
	return len(d.patchQueues[id])
}
