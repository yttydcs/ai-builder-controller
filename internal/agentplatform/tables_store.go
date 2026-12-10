package agentplatform

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed tables_schema.sql
var tableDDL string

const tableIndex = "aib_rows_v1"
const tableBatchLimit = 5000
const tableAppendBatchLimit = 20000
const tableSchemaTTL = 15 * time.Second
const tableHeavySearchRows = 200_000

type tableStore struct {
	messageRowsChanged        func(context.Context, pgx.Tx, TableSummary, tableActor, []preparedTablePatch) error
	outboxMu                  sync.Mutex
	pg                        *pgxpool.Pool
	ownPool                   bool
	es                        *http.Client
	esURL, esUser, esPassword string
	searchFlight              tableSearchFlights
	countCache                boundedTableCache[tableCountKey, int64]
	titleCache                boundedTableCache[tableTitleKey, [][]string]
	anchorCache               boundedTableCache[tableAnchorKey, tableAnchor]
	heavySearchSem            chan struct{}
	now                       func() time.Time
	outboxPrefix              string
	outboxBulkParallel        int
	legacyAppendReceipts      bool
	ctx                       context.Context
	cancel                    context.CancelFunc
	wake                      chan struct{}
	worker                    sync.WaitGroup
	mu                        sync.Mutex
	progress                  chan struct{}
	refreshDone               chan struct{}
	refreshStarted, refreshed time.Time
	visible                   map[string]int64
	esCountUnreliable         map[string]bool
	outboxAckAt               map[string]time.Time
	outboxAckRevision         map[string]int64
	deleteTasks               map[string]string
	writeGates                map[string]*tableWriteGate
	patchCtx                  context.Context
	patchCancel               context.CancelFunc
	patchWorkers              sync.WaitGroup
	patchQueues               map[string][]*tablePatchWaiter
	schemaCache               map[string]*cachedTableSchema
	schemaPruned              time.Time
	presenceMu                sync.Mutex
	presence                  map[string]map[string]tablePresence
	collab                    *tableCollabHub
	targetCacheMu             sync.RWMutex
	targetCache               map[targetCacheKey]TableRow
	snapshotGate              chan struct{}
}

type TableSummary struct {
	ID               string        `json:"id"`
	Scope            string        `json:"scope"`
	ProjectID        string        `json:"projectId,omitempty"`
	OwnerID          string        `json:"ownerId"`
	Name             string        `json:"name"`
	Description      string        `json:"description"`
	PrimaryColID     string        `json:"primaryColId"`
	DefaultRowHeight int           `json:"defaultRowHeight,omitempty"`
	SchemaVersion    int64         `json:"schemaVersion"`
	Revision         int64         `json:"revision"`
	RowEstimate      int64         `json:"rowEstimate"`
	CreatedAt        time.Time     `json:"createdAt"`
	UpdatedAt        time.Time     `json:"updatedAt"`
	Columns          []TableColumn `json:"columns,omitempty"`
	nextSeq          int64
	slots            map[string]int
	collabNotice     *tableMutationNotice
}

type TableColumn struct {
	ID     string            `json:"id"`
	Name   string            `json:"name"`
	Type   string            `json:"type"`
	Ord    int               `json:"ord"`
	Unique bool              `json:"unique"`
	ESSlot string            `json:"esSlot,omitempty"`
	Config tableColumnConfig `json:"config"`
}

type tableColumnConfig struct {
	Options         []tableOption `json:"options,omitempty"`
	AllowAutoCreate bool          `json:"allowAutoCreate,omitempty"`
	TargetTableID   string        `json:"targetTableId,omitempty"`
	RelationColID   string        `json:"relationColId,omitempty"`
	TargetColumnID  string        `json:"targetColumnId,omitempty"`
	Width           int           `json:"width,omitempty"`
}

type tableOption struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Color string `json:"color,omitempty"`
}

type TableRow struct {
	ID             string         `json:"id"`
	RowSeq         int64          `json:"rowSeq"`
	Version        int64          `json:"version"`
	Cells          map[string]any `json:"cells"`
	RelationCounts map[string]int `json:"relationCounts,omitempty"`
	CreatedAt      time.Time      `json:"createdAt"`
	UpdatedAt      time.Time      `json:"updatedAt"`
	UpdatedBy      string         `json:"updatedBy,omitempty"`
	ClaimedBy      string         `json:"claimedBy,omitempty"`
	LeaseUntil     *time.Time     `json:"leaseUntil,omitempty"`
}

type targetCacheKey struct {
	tableID  string
	revision int64
	rowID    string
}

const tableTargetCacheLimit = 8192

func (d *tableStore) readCachedTargetRows(target TableSummary, ids []string) (rows []TableRow, missing []string) {
	d.targetCacheMu.RLock()
	defer d.targetCacheMu.RUnlock()
	for _, id := range ids {
		if row, ok := d.targetCache[targetCacheKey{target.ID, target.Revision, id}]; ok {
			rows = append(rows, row)
		} else {
			missing = append(missing, id)
		}
	}
	return rows, missing
}

func (d *tableStore) cacheTargetRows(target TableSummary, rows []TableRow) {
	d.targetCacheMu.Lock()
	defer d.targetCacheMu.Unlock()
	if d.targetCache == nil {
		d.targetCache = make(map[targetCacheKey]TableRow)
	}
	for _, row := range rows {
		key := targetCacheKey{target.ID, target.Revision, row.ID}
		if _, exists := d.targetCache[key]; !exists && len(d.targetCache) >= tableTargetCacheLimit {
			for evicted := range d.targetCache {
				delete(d.targetCache, evicted)
				break
			}
		}
		d.targetCache[key] = row
	}
}

type tableDB interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}

const tableFields = "id,scope,project_id,owner_id,name,description,primary_col_id,default_row_height,schema_version,revision,next_row_seq,row_estimate,slot_counters,created_at,updated_at"
const tableRowFields = "row_id,row_seq,version,cells,created_at,updated_at,updated_by,claimed_by,lease_until"

func scanTable(r pgx.Row) (t TableSummary, err error) {
	err = r.Scan(&t.ID, &t.Scope, &t.ProjectID, &t.OwnerID, &t.Name, &t.Description, &t.PrimaryColID, &t.DefaultRowHeight, &t.SchemaVersion, &t.Revision, &t.nextSeq, &t.RowEstimate, &t.slots, &t.CreatedAt, &t.UpdatedAt)
	if err == nil && t.DefaultRowHeight <= 0 {
		t.DefaultRowHeight = 36
	}
	return
}

func scanTableRow(r pgx.CollectableRow) (row TableRow, err error) {
	var cells json.RawMessage
	err = r.Scan(&row.ID, &row.RowSeq, &row.Version, &cells, &row.CreatedAt, &row.UpdatedAt, &row.UpdatedBy, &row.ClaimedBy, &row.LeaseUntil)
	if err == nil {
		decoder := json.NewDecoder(bytes.NewReader(cells))
		decoder.UseNumber()
		err = decoder.Decode(&row.Cells)
	}
	return
}

func loadTable(ctx context.Context, db tableDB, id string, lock bool) (TableSummary, error) {
	sql := "SELECT " + tableFields + " FROM aib_data_tables WHERE id=$1"
	if lock {
		sql += " FOR UPDATE"
	}
	t, err := scanTable(db.QueryRow(ctx, sql, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return t, missing()
	}
	return t, err
}

func loadTableColumns(ctx context.Context, db tableDB, id string) ([]TableColumn, error) {
	rows, err := db.Query(ctx, "SELECT id,name,type,ord,unique_flag,es_slot,config FROM aib_data_columns WHERE table_id=$1 ORDER BY ord,id", id)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (c TableColumn, err error) {
		err = r.Scan(&c.ID, &c.Name, &c.Type, &c.Ord, &c.Unique, &c.ESSlot, &c.Config)
		return
	})
}

func loadTableWithColumns(ctx context.Context, db tableDB, id string, forUpdate bool) (TableSummary, error) {
	if pool, ok := db.(*pgxpool.Pool); ok && !forUpdate {
		tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
		if err != nil {
			return TableSummary{}, err
		}
		defer tx.Rollback(ctx)
		t, err := loadTableWithColumns(ctx, tx, id, false)
		if err != nil {
			return TableSummary{}, err
		}
		return t, tx.Commit(ctx)
	}
	t, err := loadTable(ctx, db, id, forUpdate)
	if err == nil {
		t.Columns, err = loadTableColumns(ctx, db, id)
	}
	return t, err
}

type cachedTableSchema struct {
	table     TableSummary
	hasCols   bool
	expiresAt time.Time
	ready     chan struct{}
}

func cloneTableColumns(cols []TableColumn) []TableColumn {
	cols = slices.Clone(cols)
	for i := range cols {
		cols[i].Config.Options = slices.Clone(cols[i].Config.Options)
	}
	return cols
}

func cloneTableSchema(t TableSummary, withCols bool) TableSummary {
	t.slots = maps.Clone(t.slots)
	t.collabNotice = nil
	if withCols {
		t.Columns = cloneTableColumns(t.Columns)
	} else {
		t.Columns = nil
	}
	return t
}

func (d *tableStore) pruneCachedTables(now time.Time) {
	if d.schemaCache == nil {
		d.schemaCache = make(map[string]*cachedTableSchema)
	}
	if now.Sub(d.schemaPruned) >= tableSchemaTTL {
		maps.DeleteFunc(d.schemaCache, func(_ string, e *cachedTableSchema) bool {
			return e.ready == nil && !now.Before(e.expiresAt)
		})
		d.schemaPruned = now
	}
}

func (d *tableStore) cachedTable(ctx context.Context, id string, needCols bool) (TableSummary, error) {
	return d.cachedTableAtRevision(ctx, id, needCols, 0)
}

func (d *tableStore) cachedTableAtRevision(ctx context.Context, id string, needCols bool, minRevision int64) (TableSummary, error) {
	for {
		d.mu.Lock()
		now := time.Now()
		entry := d.schemaCache[id]
		if entry != nil && now.Before(entry.expiresAt) && (!needCols || entry.hasCols) && entry.table.Revision >= minRevision {
			d.mu.Unlock()
			return cloneTableSchema(entry.table, needCols), nil
		}
		if entry != nil && entry.ready != nil {
			d.mu.Unlock()
			select {
			case <-entry.ready:
				continue
			case <-ctx.Done():
				return TableSummary{}, ctx.Err()
			}
		}
		d.pruneCachedTables(now)
		loading := &cachedTableSchema{ready: make(chan struct{})}
		d.schemaCache[id] = loading
		d.mu.Unlock()

		var t TableSummary
		var err error
		if needCols {
			t, err = loadTableWithColumns(ctx, d.pg, id, false)
		} else {
			t, err = loadTable(ctx, d.pg, id, false)
		}

		d.mu.Lock()
		// A commit or deletion during the load takes precedence over its results.
		replaced := d.schemaCache[id] != loading
		if !replaced {
			if err != nil {
				delete(d.schemaCache, id)
			} else {
				d.schemaCache[id] = &cachedTableSchema{table: t, hasCols: needCols, expiresAt: time.Now().Add(tableSchemaTTL)}
			}
		}
		close(loading.ready)
		d.mu.Unlock()
		if replaced {
			continue
		}
		return cloneTableSchema(t, needCols), err
	}
}

func (d *tableStore) putCachedTable(t TableSummary, hasCols bool) {
	entry := &cachedTableSchema{table: cloneTableSchema(t, hasCols), hasCols: hasCols, expiresAt: time.Now().Add(tableSchemaTTL)}
	d.mu.Lock()
	d.pruneCachedTables(time.Now())
	d.schemaCache[t.ID] = entry
	d.mu.Unlock()
}

func (d *tableStore) invalidateCachedTable(id string) {
	d.mu.Lock()
	delete(d.schemaCache, id)
	d.mu.Unlock()
}

func (d *tableStore) refreshCachedTableRows(t TableSummary) {
	d.mu.Lock()
	defer d.mu.Unlock()
	entry := d.schemaCache[t.ID]
	if entry == nil || entry.ready != nil || entry.table.Revision >= t.Revision {
		return
	}
	if entry.table.SchemaVersion != t.SchemaVersion {
		delete(d.schemaCache, t.ID)
		return
	}
	updated := *entry
	updated.table.Revision, updated.table.RowEstimate, updated.table.nextSeq = t.Revision, t.RowEstimate, t.nextSeq
	d.schemaCache[t.ID] = &updated
}

func (t TableSummary) column(key string) (int, error) {
	for i, c := range t.Columns {
		if c.ID == key || c.Name == key {
			return i, nil
		}
	}
	return 0, invalid("Unknown column: " + key)
}

func tableIDs(ids []string, prefix string) bool {
	for _, id := range ids {
		if !safeID(id) || len(id) <= len(prefix) || id[:len(prefix)] != prefix {
			return false
		}
	}
	return true
}

func tableDBError(err error) error {
	var api *apiError
	if errors.As(err, &api) {
		return err
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch pg.Code {
		case "23505":
			return problem(409, "TABLE_UNIQUE_CONFLICT", "A unique column already has this value.")
		case "40001", "40P01":
			return problem(409, "TABLE_CHANGED", "The table changed concurrently. Retry the request.")
		}
	}
	return problem(503, "DATA_STORE_UNAVAILABLE", "The table data store could not complete the request.")
}

func (d *tableStore) signal() {
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

func (d *tableStore) close() {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.patchCancel()
	d.mu.Unlock()
	d.cancel()
	d.worker.Wait()
	d.patchWorkers.Wait()
	d.collab.close()
	d.es.CloseIdleConnections()
	if d.ownPool && d.pg != nil {
		d.pg.Close()
	}
}

func (d *tableStore) enterHeavySearch(ctx context.Context) (func(), error) {
	timer := time.NewTimer(8 * time.Second)
	defer timer.Stop()
	select {
	case d.heavySearchSem <- struct{}{}:
		return func() { <-d.heavySearchSem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
		return nil, problem(503, "TABLE_BUSY", "Large-table search is busy. Please retry shortly.")
	}
}

type tableWriteGate struct {
	active   chan struct{}
	requests int
}

// PostgreSQL's table-row lock serializes revisions across Controllers. Queue
// local writers before opening their transactions so a hot table cannot fill
// the connection pool with transactions waiting for the same lock.
func (d *tableStore) enterTableWrite(ctx context.Context, id string) (func(), error) {
	d.mu.Lock()
	gate := d.writeGates[id]
	if gate == nil {
		gate = &tableWriteGate{active: make(chan struct{}, 1)}
		d.writeGates[id] = gate
	}
	gate.requests++
	d.mu.Unlock()
	drop := func() {
		d.mu.Lock()
		gate.requests--
		if gate.requests == 0 {
			delete(d.writeGates, id)
		}
		d.mu.Unlock()
	}
	select {
	case gate.active <- struct{}{}:
		return func() { <-gate.active; drop() }, nil
	case <-ctx.Done():
		drop()
		return nil, ctx.Err()
	}
}

func (d *tableStore) mutate(ctx context.Context, id string, actor tableActor, level string, fn func(pgx.Tx, *TableSummary) (int, any, error)) (int, any, error) {
	release, err := d.enterTableWrite(ctx, id)
	if err != nil {
		return 0, nil, err
	}
	defer release()
	return d.mutateTableLocked(ctx, id, actor, level, fn)
}

func (d *tableStore) mutateTableLocked(ctx context.Context, id string, actor tableActor, level string, fn func(pgx.Tx, *TableSummary) (int, any, error)) (int, any, error) {
	return d.mutateTableLockedWithReplay(ctx, id, actor, level, nil, fn)
}

func (d *tableStore) mutateTableLockedWithReplay(ctx context.Context, id string, actor tableActor, level string, replay func(pgx.Tx) (any, error), fn func(pgx.Tx, *TableSummary) (int, any, error)) (int, any, error) {
	tx, err := d.pg.Begin(ctx)
	if err != nil {
		return 0, nil, err
	}
	defer tx.Rollback(ctx)
	return d.mutateTableTx(ctx, tx, id, actor, level, replay, fn)
}

func (d *tableStore) mutateTableTx(ctx context.Context, tx pgx.Tx, id string, actor tableActor, level string, replay func(pgx.Tx) (any, error), fn func(pgx.Tx, *TableSummary) (int, any, error)) (int, any, error) {
	t, err := loadTable(ctx, tx, id, true)
	if err != nil {
		return 0, nil, err
	}
	if err := actor.authorize(t, level); err != nil {
		return 0, nil, err
	}
	if actor.share != nil {
		if err := d.checkTableShareActive(ctx, tx, *actor.share); err != nil {
			return 0, nil, err
		}
	}
	if replay != nil {
		if result, err := replay(tx); result != nil || err != nil {
			// The read-only replay does not advance revision or broadcast.
			return 200, result, err
		}
	}
	t.Columns, err = loadTableColumns(ctx, tx, id)
	if err != nil {
		return 0, nil, err
	}
	t.Revision++
	t.UpdatedAt = d.now().UTC()
	status, result, err := fn(tx, &t)
	if err != nil {
		return 0, nil, err
	}
	if t.DefaultRowHeight <= 0 {
		t.DefaultRowHeight = 36
	}
	if err := updateTableMetadata(ctx, tx, t); err != nil {
		return 0, nil, err
	}
	if level == "rows" && d.messageRowsChanged != nil {
		if err := d.messageRowsChanged(ctx, tx, t, actor, nil); err != nil {
			return 0, nil, err
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return 0, nil, err
	}
	d.tableMutationCommitted(t, actor, level)
	return status, result, nil
}

func updateTableMetadata(ctx context.Context, tx pgx.Tx, t TableSummary) error {
	// A deleted table's final revision is on the outbox marker.
	_, err := tx.Exec(ctx, `UPDATE aib_data_tables SET name=$2,description=$3,default_row_height=$4,schema_version=$5,revision=$6,next_row_seq=$7,row_estimate=$8,slot_counters=$9,updated_at=$10 WHERE id=$1`, t.ID, t.Name, t.Description, t.DefaultRowHeight, t.SchemaVersion, t.Revision, t.nextSeq, t.RowEstimate, t.slots, t.UpdatedAt)
	return err
}

func (d *tableStore) tableMutationCommitted(t TableSummary, actor tableActor, level string) {
	if level == "delete" {
		d.invalidateCachedTable(t.ID)
	} else {
		d.putCachedTable(t, true)
	}
	d.signal()
	notice := tableMutationNotice{Kind: level}
	if t.collabNotice != nil {
		notice = *t.collabNotice
		if notice.Kind == "" && notice.RevokedShare == "" {
			notice.Kind = level
		}
	}
	notice.Revision = t.Revision
	notice.SchemaVersion = t.SchemaVersion
	notice.RowEstimate = t.RowEstimate
	notice.DefaultHeight = t.DefaultRowHeight
	if level != "share" || notice.RevokedShare != "" {
		d.broadcastTableMutation(t.ID, actor, notice)
	}
}

type tableActor struct {
	systemRouteTableID       string
	systemAccess, systemOnly bool
	messageCause             PlatformEvent
	messageScopes            []string
	userID                   string
	roles                    map[string]string
	runtimeProject           *string
	session                  *sessionRecord
	token                    *MemoryToken
	share                    *TableShare
}

type tablePermissions struct {
	CanWriteRows    bool `json:"canWriteRows"`
	CanManageSchema bool `json:"canManageSchema"`
	CanShare        bool `json:"canShare"`
}

func (a tableActor) permissions(t TableSummary) tablePermissions {
	if a.share != nil && a.share.TableID == t.ID {
		return tablePermissions{CanWriteRows: a.share.Permission == "write" && a.share.ContentMode == "live" && (a.token == nil || a.token.Mode == "write")}
	}
	if t.Scope == "system" {
		return tablePermissions{CanWriteRows: a.canRead(t), CanManageSchema: a.systemAccess && !a.systemOnly}
	}
	role := a.roles[t.ProjectID]
	if t.Scope == "personal" && a.userID == t.OwnerID {
		role = "owner"
	}
	if a.token != nil && a.token.Mode != "write" {
		return tablePermissions{}
	}
	return tablePermissions{editable(role), editable(role), manageable(role)}
}

func (a tableActor) canRead(t TableSummary) bool {
	if t.Scope == "system" {
		return t.ProjectID == "" && (a.systemAccess || a.systemRouteTableID != "" && a.systemRouteTableID == t.ID)
	}
	if a.systemOnly {
		return false
	}
	if a.runtimeProject != nil && *a.runtimeProject != t.ProjectID {
		return false
	}
	if a.token != nil && !a.token.AllScopes && ((t.Scope == "personal" && !a.token.IncludeGlobal) || (t.Scope == "project" && !slices.Contains(a.token.ProjectIDs, t.ProjectID))) {
		return false
	}
	if a.share != nil && a.share.TableID == t.ID {
		return true
	}
	if t.Scope == "personal" {
		return t.OwnerID == a.userID
	}
	return a.roles[t.ProjectID] != ""
}

func (a tableActor) authorize(t TableSummary, level string) error {
	if !a.canRead(t) {
		if t.Scope == "system" {
			return siteAdminRequired()
		}
		return missing()
	}
	p := a.permissions(t)
	switch level {
	case "read":
		return nil
	case "rows":
		if p.CanWriteRows {
			return nil
		}
	case "schema":
		if p.CanManageSchema {
			return nil
		}
	case "delete":
		if a.share == nil && p.CanManageSchema && (t.Scope == "personal" || t.Scope == "system" || manageable(a.roles[t.ProjectID])) && (a.token == nil || a.token.AllowDelete) {
			return nil
		}
	case "share":
		if p.CanShare {
			return nil
		}
	}
	return problem(403, "FORBIDDEN", "Your table access does not permit this action.")
}
