package tables

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/ai-builder/controller/internal/pgutil"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const tableBatchLimit = 5000

const tableAppendBatchLimit = 20000

const tableSchemaTTL = 15 * time.Second

const tableHeavySearchRows = 200_000

type Store struct {
	shares                    ShareServices
	ledger                    ReplayLedger
	MessageRowsChanged        func(context.Context, pgx.Tx, TableSummary, Actor, []Actor) error
	outboxMu                  sync.Mutex
	Pg                        *pgxpool.Pool
	Search                    Index
	searchFlight              tableSearchFlights
	countCache                boundedTableCache[tableCountKey, int64]
	titleCache                boundedTableCache[tableTitleKey, [][]string]
	anchorCache               boundedTableCache[tableAnchorKey, tableAnchor]
	heavySearchSem            chan struct{}
	Now                       func() time.Time
	outboxBulkParallel        int
	Ctx                       context.Context
	Cancel                    context.CancelFunc
	wake                      chan struct{}
	Worker                    sync.WaitGroup
	Mu                        sync.Mutex
	progress                  chan struct{}
	refreshDone               chan struct{}
	refreshStarted, refreshed time.Time
	Visible                   map[string]int64
	esCountUnreliable         map[string]bool
	outboxAckAt               map[string]time.Time
	outboxAckRevision         map[string]int64
	deleteTasks               map[string]string
	WriteGates                map[string]*TableWriteGate
	PatchCtx                  context.Context
	patchCancel               context.CancelFunc
	PatchWorkers              sync.WaitGroup
	patchQueues               map[string][]*tablePatchWaiter
	SchemaCache               map[string]*cachedTableSchema
	schemaPruned              time.Time
	presenceMu                sync.Mutex
	presence                  map[string]map[string]TablePresence
	Collab                    *tableCollabHub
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
	NextSeq          int64         `json:"-"`
	slots            map[string]int
	CollabNotice     *TableMutationNotice `json:"-"`
}

type TableColumn struct {
	ID     string            `json:"id"`
	Name   string            `json:"name"`
	Type   string            `json:"type"`
	Ord    int               `json:"ord"`
	Unique bool              `json:"unique"`
	ESSlot string            `json:"esSlot,omitempty"`
	Config TableColumnConfig `json:"config"`
}

type TableColumnConfig struct {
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

func (d *Store) readCachedTargetRows(target TableSummary, ids []string) (rows []TableRow, missing []string) {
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

func (d *Store) cacheTargetRows(target TableSummary, rows []TableRow) {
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

const tableFields = "id,scope,project_id,owner_id,name,description,primary_col_id,default_row_height,schema_version,revision,next_row_seq,row_estimate,slot_counters,created_at,updated_at"

const tableRowFields = "row_id,row_seq,version,cells,created_at,updated_at,updated_by,claimed_by,lease_until"

func scanTable(r pgx.Row) (t TableSummary, err error) {
	err = r.Scan(&t.ID, &t.Scope, &t.ProjectID, &t.OwnerID, &t.Name, &t.Description, &t.PrimaryColID, &t.DefaultRowHeight, &t.SchemaVersion, &t.Revision, &t.NextSeq, &t.RowEstimate, &t.slots, &t.CreatedAt, &t.UpdatedAt)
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

func LoadTable(ctx context.Context, db pgutil.DB, id string, lock bool) (TableSummary, error) {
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

func LoadTableColumns(ctx context.Context, db pgutil.DB, id string) ([]TableColumn, error) {
	rows, err := db.Query(ctx, "SELECT id,name,type,ord,unique_flag,es_slot,config FROM aib_data_columns WHERE table_id=$1 ORDER BY ord,id", id)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (c TableColumn, err error) {
		err = r.Scan(&c.ID, &c.Name, &c.Type, &c.Ord, &c.Unique, &c.ESSlot, &c.Config)
		return
	})
}

func LoadTableWithColumns(ctx context.Context, db pgutil.DB, id string, forUpdate bool) (TableSummary, error) {
	if pool, ok := db.(*pgxpool.Pool); ok && !forUpdate {
		tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
		if err != nil {
			return TableSummary{}, err
		}
		defer tx.Rollback(ctx)
		t, err := LoadTableWithColumns(ctx, tx, id, false)
		if err != nil {
			return TableSummary{}, err
		}
		return t, tx.Commit(ctx)
	}
	t, err := LoadTable(ctx, db, id, forUpdate)
	if err == nil {
		t.Columns, err = LoadTableColumns(ctx, db, id)
	}
	return t, err
}

type cachedTableSchema struct {
	Table     TableSummary
	HasCols   bool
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
	t.CollabNotice = nil
	if withCols {
		t.Columns = cloneTableColumns(t.Columns)
	} else {
		t.Columns = nil
	}
	return t
}

func (d *Store) pruneCachedTables(now time.Time) {
	if d.SchemaCache == nil {
		d.SchemaCache = make(map[string]*cachedTableSchema)
	}
	if now.Sub(d.schemaPruned) >= tableSchemaTTL {
		maps.DeleteFunc(d.SchemaCache, func(_ string, e *cachedTableSchema) bool {
			return e.ready == nil && !now.Before(e.expiresAt)
		})
		d.schemaPruned = now
	}
}

func (d *Store) Schema(ctx context.Context, id string, needCols bool) (TableSummary, error) {
	return d.SchemaAtRevision(ctx, id, needCols, 0)
}

func (d *Store) SchemaAtRevision(ctx context.Context, id string, needCols bool, minRevision int64) (TableSummary, error) {
	for {
		d.Mu.Lock()
		now := time.Now()
		entry := d.SchemaCache[id]
		if entry != nil && now.Before(entry.expiresAt) && (!needCols || entry.HasCols) && entry.Table.Revision >= minRevision {
			d.Mu.Unlock()
			return cloneTableSchema(entry.Table, needCols), nil
		}
		if entry != nil && entry.ready != nil {
			d.Mu.Unlock()
			select {
			case <-entry.ready:
				continue
			case <-ctx.Done():
				return TableSummary{}, ctx.Err()
			}
		}
		d.pruneCachedTables(now)
		loading := &cachedTableSchema{ready: make(chan struct{})}
		d.SchemaCache[id] = loading
		d.Mu.Unlock()

		var t TableSummary
		var err error
		if needCols {
			t, err = LoadTableWithColumns(ctx, d.Pg, id, false)
		} else {
			t, err = LoadTable(ctx, d.Pg, id, false)
		}

		d.Mu.Lock()
		// A commit or deletion during the load takes precedence over its results.
		replaced := d.SchemaCache[id] != loading
		if !replaced {
			if err != nil {
				delete(d.SchemaCache, id)
			} else {
				d.SchemaCache[id] = &cachedTableSchema{Table: t, HasCols: needCols, expiresAt: time.Now().Add(tableSchemaTTL)}
			}
		}
		close(loading.ready)
		d.Mu.Unlock()
		if replaced {
			continue
		}
		return cloneTableSchema(t, needCols), err
	}
}

func (d *Store) PutCachedTable(t TableSummary, hasCols bool) {
	entry := &cachedTableSchema{Table: cloneTableSchema(t, hasCols), HasCols: hasCols, expiresAt: time.Now().Add(tableSchemaTTL)}
	d.Mu.Lock()
	d.pruneCachedTables(time.Now())
	d.SchemaCache[t.ID] = entry
	d.Mu.Unlock()
}

func (d *Store) InvalidateCachedTable(id string) {
	d.Mu.Lock()
	delete(d.SchemaCache, id)
	d.Mu.Unlock()
}

func (d *Store) refreshCachedTableRows(t TableSummary) {
	d.Mu.Lock()
	defer d.Mu.Unlock()
	entry := d.SchemaCache[t.ID]
	if entry == nil || entry.ready != nil || entry.Table.Revision >= t.Revision {
		return
	}
	if entry.Table.SchemaVersion != t.SchemaVersion {
		delete(d.SchemaCache, t.ID)
		return
	}
	updated := *entry
	updated.Table.Revision, updated.Table.RowEstimate, updated.Table.NextSeq = t.Revision, t.RowEstimate, t.NextSeq
	d.SchemaCache[t.ID] = &updated
}

func (t TableSummary) Column(key string) (int, error) {
	for i, c := range t.Columns {
		if c.ID == key || c.Name == key {
			return i, nil
		}
	}
	return 0, invalid("Unknown column: " + key)
}

func TableIDs(ids []string, prefix string) bool {
	for _, id := range ids {
		if !safeID(id) || len(id) <= len(prefix) || id[:len(prefix)] != prefix {
			return false
		}
	}
	return true
}

func Error(err error) error {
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

func (d *Store) signal() {
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

func (d *Store) Close() {
	if d == nil {
		return
	}
	d.Mu.Lock()
	d.patchCancel()
	d.Mu.Unlock()
	d.Cancel()
	d.Worker.Wait()
	d.PatchWorkers.Wait()
	d.Collab.Close()
	d.Search.Client.CloseIdleConnections()
	d.Pg.Close()
}

func (d *Store) enterHeavySearch(ctx context.Context) (func(), error) {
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

type TableWriteGate struct {
	active   chan struct{}
	Requests int
}

// PostgreSQL's table-row lock serializes revisions across Controllers. Queue
// local writers before opening their transactions so a hot table cannot fill
// the connection pool with transactions waiting for the same lock.
func (d *Store) EnterTableWrite(ctx context.Context, id string) (func(), error) {
	d.Mu.Lock()
	gate := d.WriteGates[id]
	if gate == nil {
		gate = &TableWriteGate{active: make(chan struct{}, 1)}
		d.WriteGates[id] = gate
	}
	gate.Requests++
	d.Mu.Unlock()
	drop := func() {
		d.Mu.Lock()
		gate.Requests--
		if gate.Requests == 0 {
			delete(d.WriteGates, id)
		}
		d.Mu.Unlock()
	}
	select {
	case gate.active <- struct{}{}:
		return func() { <-gate.active; drop() }, nil
	case <-ctx.Done():
		drop()
		return nil, ctx.Err()
	}
}

func (d *Store) Mutate(ctx context.Context, id string, actor Actor, level string, fn func(pgx.Tx, *TableSummary) (int, any, error)) (int, any, error) {
	release, err := d.EnterTableWrite(ctx, id)
	if err != nil {
		return 0, nil, err
	}
	defer release()
	return d.mutateTableLocked(ctx, id, actor, level, fn)
}

func (d *Store) mutateTableLocked(ctx context.Context, id string, actor Actor, level string, fn func(pgx.Tx, *TableSummary) (int, any, error)) (int, any, error) {
	return d.mutateTableLockedWithReplay(ctx, id, actor, level, nil, fn)
}

func (d *Store) mutateTableLockedWithReplay(ctx context.Context, id string, actor Actor, level string, replay func(pgx.Tx) (any, error), fn func(pgx.Tx, *TableSummary) (int, any, error)) (int, any, error) {
	tx, err := d.Pg.Begin(ctx)
	if err != nil {
		return 0, nil, err
	}
	defer tx.Rollback(ctx)
	return d.MutateTableTx(ctx, tx, id, actor, level, replay, fn)
}

func (d *Store) MutateTableTx(ctx context.Context, tx pgx.Tx, id string, actor Actor, level string, replay func(pgx.Tx) (any, error), fn func(pgx.Tx, *TableSummary) (int, any, error)) (int, any, error) {
	t, err := LoadTable(ctx, tx, id, true)
	if err != nil {
		return 0, nil, err
	}
	if err := actor.Authorize(t, level); err != nil {
		return 0, nil, err
	}
	if actor.Share != nil {
		if err := d.checkTableShareActive(ctx, tx, *actor.Share); err != nil {
			return 0, nil, err
		}
	}
	if replay != nil {
		if result, err := replay(tx); result != nil || err != nil {
			// The read-only replay does not advance revision or broadcast.
			return 200, result, err
		}
	}
	t.Columns, err = LoadTableColumns(ctx, tx, id)
	if err != nil {
		return 0, nil, err
	}
	t.Revision++
	t.UpdatedAt = d.Now().UTC()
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
	if level == "rows" && d.MessageRowsChanged != nil {
		if err := d.MessageRowsChanged(ctx, tx, t, actor, nil); err != nil {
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
	_, err := tx.Exec(ctx, `UPDATE aib_data_tables SET name=$2,description=$3,default_row_height=$4,schema_version=$5,revision=$6,next_row_seq=$7,row_estimate=$8,slot_counters=$9,updated_at=$10 WHERE id=$1`, t.ID, t.Name, t.Description, t.DefaultRowHeight, t.SchemaVersion, t.Revision, t.NextSeq, t.RowEstimate, t.slots, t.UpdatedAt)
	return err
}

func (d *Store) tableMutationCommitted(t TableSummary, actor Actor, level string) {
	if level == "delete" {
		d.InvalidateCachedTable(t.ID)
	} else {
		d.PutCachedTable(t, true)
	}
	d.signal()
	notice := TableMutationNotice{Kind: level}
	if t.CollabNotice != nil {
		notice = *t.CollabNotice
		if notice.Kind == "" && notice.RevokedShare == "" {
			notice.Kind = level
		}
	}
	notice.Revision = t.Revision
	notice.SchemaVersion = t.SchemaVersion
	notice.RowEstimate = t.RowEstimate
	notice.DefaultHeight = t.DefaultRowHeight
	if level != "share" || notice.RevokedShare != "" {
		d.BroadcastTableMutation(t.ID, actor, notice)
	}
}

type Actor struct {
	SystemRouteTableID       string
	SystemAccess, SystemOnly bool
	MessageCause             EventCause
	MessageScopes            []string
	UserID                   string
	Roles                    map[string]string
	RuntimeProject           *string
	SessionID                string
	SessionRoot              string
	SessionHop               int
	SessionScopes            []string
	Token                    *TokenScope
	Share                    *TableShare
}

type tablePermissions struct {
	CanWriteRows    bool `json:"canWriteRows"`
	CanManageSchema bool `json:"canManageSchema"`
	CanShare        bool `json:"canShare"`
}

func (a Actor) Permissions(t TableSummary) tablePermissions {
	if a.Share != nil && a.Share.TableID == t.ID {
		return tablePermissions{CanWriteRows: a.Share.Permission == "write" && a.Share.ContentMode == "live" && (a.Token == nil || a.Token.Mode == "write")}
	}
	if t.Scope == "system" {
		return tablePermissions{CanWriteRows: a.CanRead(t), CanManageSchema: a.SystemAccess && !a.SystemOnly}
	}
	role := a.Roles[t.ProjectID]
	if t.Scope == "personal" && a.UserID == t.OwnerID {
		role = "owner"
	}
	if a.Token != nil && a.Token.Mode != "write" {
		return tablePermissions{}
	}
	return tablePermissions{editable(role), editable(role), manageable(role)}
}

func (a Actor) CanRead(t TableSummary) bool {
	if t.Scope == "system" {
		return t.ProjectID == "" && (a.SystemAccess || a.SystemRouteTableID != "" && a.SystemRouteTableID == t.ID)
	}
	if a.SystemOnly {
		return false
	}
	if a.RuntimeProject != nil && *a.RuntimeProject != t.ProjectID {
		return false
	}
	if a.Token != nil && !a.Token.AllScopes && ((t.Scope == "personal" && !a.Token.IncludeGlobal) || (t.Scope == "project" && !slices.Contains(a.Token.ProjectIDs, t.ProjectID))) {
		return false
	}
	if a.Share != nil && a.Share.TableID == t.ID {
		return true
	}
	if t.Scope == "personal" {
		return t.OwnerID == a.UserID
	}
	return a.Roles[t.ProjectID] != ""
}

func (a Actor) Authorize(t TableSummary, level string) error {
	if !a.CanRead(t) {
		if t.Scope == "system" {
			return siteAdminRequired()
		}
		return missing()
	}
	p := a.Permissions(t)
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
		if a.Share == nil && p.CanManageSchema && (t.Scope == "personal" || t.Scope == "system" || manageable(a.Roles[t.ProjectID])) && (a.Token == nil || a.Token.AllowDelete) {
			return nil
		}
	case "share":
		if p.CanShare {
			return nil
		}
	}
	return problem(403, "FORBIDDEN", "Your table access does not permit this action.")
}

func ReadName(ctx context.Context, db pgutil.DB, id string) (name string, err error) {
	err = db.QueryRow(ctx, "SELECT name FROM aib_data_tables WHERE id=$1", id).Scan(&name)
	return
}

type Metadata struct{ Name, OwnerID, ProjectID, Scope string }

func ReadMetadata(ctx context.Context, db pgutil.DB, id string) (m Metadata, err error) {
	err = db.QueryRow(ctx, "SELECT name,owner_id,project_id,scope FROM aib_data_tables WHERE id=$1", id).Scan(&m.Name, &m.OwnerID, &m.ProjectID, &m.Scope)
	return
}

func (d *Store) Metadata(ctx context.Context, id string) (Metadata, error) {
	return ReadMetadata(ctx, d.Pg, id)
}
