package tables

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"github.com/ai-builder/controller/internal/pgutil"
	"time"

	"github.com/jackc/pgx/v5"
)

const tableSnapshotChunkSize = 1000

type tableSnapshot struct {
	Revision   int64
	ID         string    `json:"id"`
	TableID    string    `json:"tableId"`
	Name       string    `json:"name"`
	RowCount   int64     `json:"rowCount"`
	ChunkCount int       `json:"chunkCount"`
	CreatedBy  string    `json:"createdBy"`
	CreatedAt  time.Time `json:"createdAt"`
}

const tableSnapshotFields = "id,table_id,name,row_count,chunk_count,created_by,created_at"

func (d *Store) listTableSnapshots(ctx context.Context, id string) (any, error) {
	rows, err := d.Pg.Query(ctx, "SELECT "+tableSnapshotFields+" FROM aib_table_snapshots WHERE table_id=$1 ORDER BY created_at DESC,id", id)
	if err != nil {
		return nil, err
	}
	snapshots, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (entry tableSnapshot, err error) {
		err = r.Scan(&entry.ID, &entry.TableID, &entry.Name, &entry.RowCount, &entry.ChunkCount, &entry.CreatedBy, &entry.CreatedAt)
		return
	})
	return map[string]any{"snapshots": snapshots}, err
}

func (d *Store) CreateTableSnapshot(ctx context.Context, a Actor, id, name string, now time.Time) (tableSnapshot, error) {
	if !label(name, 160) {
		return tableSnapshot{}, invalid("A snapshot needs a name.")
	}
	// A snapshot needs a reader and a writer at the same time. Gate snapshot
	// creation so concurrent exports cannot each reserve half a pool slot pair.
	select {
	case d.snapshotGate <- struct{}{}:
		defer func() { <-d.snapshotGate }()
	default:
		return tableSnapshot{}, problem(429, "SNAPSHOT_BUSY", "Another table snapshot is being created. Retry after it completes.")
	}
	read, err := d.Pg.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return tableSnapshot{}, err
	}
	defer read.Rollback(ctx)
	t, err := LoadTable(ctx, read, id, false)
	if err != nil {
		return tableSnapshot{}, err
	}
	if err = a.Authorize(t, "share"); err != nil {
		return tableSnapshot{}, err
	}
	t.Columns, err = LoadTableColumns(ctx, read, id)
	if err != nil {
		return tableSnapshot{}, err
	}
	safeActor := Actor{Share: &TableShare{TableID: t.ID, Mode: "public", ContentMode: "snapshot", Permission: "read"}}
	safeSchema := t
	safeSchema.Columns, err = d.SafeTableColumns(ctx, read, safeActor, t)
	if err != nil {
		return tableSnapshot{}, err
	}
	safeSchema.ProjectID, safeSchema.OwnerID = "", ""

	snapshotID, err := newID("tsnap_")
	if err != nil {
		return tableSnapshot{}, err
	}
	snapshot := tableSnapshot{ID: snapshotID, TableID: id, Name: name, CreatedBy: a.UserID, CreatedAt: now}
	write, err := d.Pg.Begin(ctx)
	if err != nil {
		return tableSnapshot{}, err
	}
	defer write.Rollback(ctx)
	var seq int64
	for {
		rows, err := read.Query(ctx, "SELECT "+tableRowFields+" FROM aib_data_rows WHERE table_id=$1 AND row_seq>$2 ORDER BY row_seq LIMIT $3", id, seq, tableSnapshotChunkSize)
		if err != nil {
			return tableSnapshot{}, err
		}
		page, err := pgx.CollectRows(rows, scanTableRow)
		if err != nil {
			return tableSnapshot{}, err
		}
		if len(page) == 0 {
			break
		}
		if err = d.hydrateTableRows(ctx, read, safeActor, t, page); err != nil {
			return tableSnapshot{}, err
		}
		seq = page[len(page)-1].RowSeq
		for i := range page {
			page[i].UpdatedBy, page[i].ClaimedBy, page[i].LeaseUntil = "", "", nil
		}
		var buffer bytes.Buffer
		zipped, err := gzip.NewWriterLevel(&buffer, gzip.BestSpeed)
		if err != nil {
			return tableSnapshot{}, err
		}
		if err = json.NewEncoder(zipped).Encode(page); err != nil {
			return tableSnapshot{}, err
		}
		if err = zipped.Close(); err != nil {
			return tableSnapshot{}, err
		}
		if _, err = write.Exec(ctx, "INSERT INTO aib_table_snapshot_chunks(snapshot_id,chunk_seq,row_count,gzip_rows) VALUES($1,$2,$3,$4)", snapshotID, snapshot.ChunkCount, len(page), buffer.Bytes()); err != nil {
			return tableSnapshot{}, err
		}
		snapshot.ChunkCount++
		snapshot.RowCount += int64(len(page))
		if len(page) < tableSnapshotChunkSize {
			break
		}
	}
	if err = read.Commit(ctx); err != nil {
		return tableSnapshot{}, err
	}
	safeSchema.RowEstimate = snapshot.RowCount
	// Lock only publication against table deletion, not the duration of the scan.
	if err = write.QueryRow(ctx, "UPDATE aib_data_tables SET revision=revision+1,updated_at=GREATEST(updated_at,$2) WHERE id=$1 RETURNING revision", id, now).Scan(&snapshot.Revision); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			err = missing()
		}
		return tableSnapshot{}, err
	}
	_, err = write.Exec(ctx, `INSERT INTO aib_table_snapshots(id,table_id,name,schema_snapshot,row_count,chunk_count,created_by,created_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, snapshot.ID, id, name, safeSchema, snapshot.RowCount, snapshot.ChunkCount, a.UserID, now)
	if err != nil {
		return tableSnapshot{}, err
	}
	if err := write.Commit(ctx); err != nil {
		return tableSnapshot{}, err
	}
	d.InvalidateCachedTable(id)
	return snapshot, nil
}

func LoadTableSnapshot(ctx context.Context, db pgutil.DB, table, id string) (snap tableSnapshot, schema TableSummary, err error) {
	err = db.QueryRow(ctx, "SELECT "+tableSnapshotFields+",schema_snapshot FROM aib_table_snapshots WHERE table_id=$1 AND id=$2", table, id).
		Scan(&snap.ID, &snap.TableID, &snap.Name, &snap.RowCount, &snap.ChunkCount, &snap.CreatedBy, &snap.CreatedAt, &schema)
	if errors.Is(err, pgx.ErrNoRows) {
		err = missing()
	}
	return
}

func (d *Store) queryTableSnapshot(ctx context.Context, share TableShare, q TableQuery, limit int) (TablePage, error) {
	snap, schema, err := LoadTableSnapshot(ctx, d.Pg, share.TableID, share.SnapshotID)
	if err != nil {
		return TablePage{}, err
	}
	restricted := map[string]bool{}
	var maskedColumns []TableColumn
	for _, c := range schema.Columns {
		if id, linked := tableColumnTarget(schema, c); linked && id == "" {
			restricted[c.ID], restricted[c.Name] = true, true
			maskedColumns = append(maskedColumns, c)
		}
	}
	if len(q.Sort) > 0 || q.Filter != nil {
		for _, sort := range q.Sort {
			if restricted[sort.ColumnID] || restricted[sort.Column] {
				return TablePage{}, tableTargetForbidden()
			}
		}
		if snapshotFiltersRestricted(q.Filter, restricted) {
			return TablePage{}, tableTargetForbidden()
		}
		return TablePage{}, invalid("Snapshot pages use the frozen row order and accept cursor, offset and limit.")
	}
	if q.MinRevision > schema.Revision {
		return TablePage{}, invalid("This snapshot predates minRevision.")
	}
	selectedSet, _, _, err := resolveSelectedColumns(schema, q.SelectColumns)
	if err != nil {
		return TablePage{}, err
	}
	result := TablePage{Rows: []TableRow{}, Total: snap.RowCount, TotalExact: true, Revision: schema.Revision, Columns: schema.Columns}
	var offset int64
	if q.Cursor != "" {
		cursor, err := decodeTableCursor(q.Cursor, 1)
		if err != nil {
			return result, err
		}
		if err = json.Unmarshal(cursor[0], &offset); err != nil || offset > snap.RowCount {
			return result, invalid("Invalid snapshot cursor.")
		}
	} else if q.Offset > 0 {
		offset = min(q.Offset, snap.RowCount)
	}
	end := min(snap.RowCount, offset+int64(limit))
	if end == offset {
		return result, nil
	}
	firstChunk, lastChunk := offset/tableSnapshotChunkSize, (end-1)/tableSnapshotChunkSize
	rows, err := d.Pg.Query(ctx, `SELECT chunk_seq,gzip_rows FROM aib_table_snapshot_chunks
		WHERE snapshot_id=$1 AND chunk_seq BETWEEN $2 AND $3 ORDER BY chunk_seq`, snap.ID, firstChunk, lastChunk)
	if err != nil {
		return result, err
	}
	defer rows.Close()
	for rows.Next() {
		var chunk int64
		var raw []byte
		if err = rows.Scan(&chunk, &raw); err != nil {
			return result, err
		}
		zipped, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return result, err
		}
		var values []TableRow
		decoder := json.NewDecoder(zipped)
		decoder.UseNumber()
		err = decoder.Decode(&values)
		_ = zipped.Close()
		if err != nil {
			return result, err
		}
		begin := chunk * tableSnapshotChunkSize
		lo, hi := max(0, offset-begin), min(int64(len(values)), end-begin)
		if hi < lo {
			return result, errors.New("invalid snapshot chunk boundaries")
		}
		for i := lo; i < hi; i++ {
			for _, c := range maskedColumns {
				redactTableCell(&values[i], c)
			}
			if selectedSet != nil && values[i].Cells != nil {
				for colID := range values[i].Cells {
					if !selectedSet[colID] {
						delete(values[i].Cells, colID)
					}
				}
			}
		}
		result.Rows = append(result.Rows, values[lo:hi]...)
	}
	if err = rows.Err(); err != nil {
		return result, err
	}
	if int64(len(result.Rows)) != end-offset {
		return result, errors.New("snapshot is missing chunks")
	}
	if end < snap.RowCount {
		result.HasMore = true
		value, _ := json.Marshal(end)
		result.NextCursor = EncodeTableCursor([]json.RawMessage{value})
	}
	return result, nil
}

func snapshotFiltersRestricted(f *TableFilter, restricted map[string]bool) bool {
	if f == nil {
		return false
	}
	if restricted[f.ColumnID] || restricted[f.Column] {
		return true
	}
	for i := range f.Conditions {
		if snapshotFiltersRestricted(&f.Conditions[i], restricted) {
			return true
		}
	}
	return false
}

type SnapshotRow struct {
	ID      string
	Version int64
	Cells   json.RawMessage
}

func (d *Store) ReadSnapshotRows(ctx context.Context, id string, ids []string, limit int, authorize func(TableSummary) error, consume func(SnapshotRow) error) (TableSummary, error) {
	var table TableSummary
	err := pgx.BeginTxFunc(ctx, d.Pg, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var err error
		table, err = LoadTableWithColumns(ctx, tx, id, false)
		if err != nil {
			return err
		}
		if err = authorize(table); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT row_id,version,cells FROM aib_data_rows
 WHERE table_id=$1 AND (NOT $2 OR row_id=ANY($3)) ORDER BY row_seq LIMIT $4`, id, len(ids) > 0, ids, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var row SnapshotRow
			if err := rows.Scan(&row.ID, &row.Version, &row.Cells); err != nil {
				return err
			}
			if err := consume(row); err != nil {
				return err
			}
		}
		return rows.Err()
	})
	return table, err
}

func (d *Store) Columns(ctx context.Context, id string) ([]TableColumn, error) {
	return LoadTableColumns(ctx, d.Pg, id)
}
