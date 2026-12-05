package agentplatform

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type tableRowsInput struct {
	beforeWrite  func(pgx.Tx, *TableSummary, *tableRowsInput) error
	receipt      func(pgx.Tx, []string) error
	appendKey    *tableAppendKey
	Rows         []map[string]any `json:"rows,omitempty"`
	Patches      []map[string]any `json:"patches,omitempty"`
	RowIDs       []string         `json:"rowIds,omitempty"`
	KeyColumn    string           `json:"keyColumn,omitempty"`
	ClaimToken   string           `json:"claimToken,omitempty"`
	Limit        int              `json:"limit,omitempty"`
	LeaseSeconds int              `json:"leaseSeconds,omitempty"`
}

type tableRowInput struct {
	ID       string
	expected int64
	cells    map[string]any
}

type tableLink struct {
	TableID    string `json:"tableId,omitempty"`
	RowID      string `json:"id"`
	Title      string `json:"title"`
	Restricted bool   `json:"restricted,omitempty"`
}

func loadTableLinks(ctx context.Context, db tableDB, table string, ids []string) (map[string]map[string][]tableLink, error) {
	return loadTableLinksFiltered(ctx, db, table, ids, nil)
}

func loadTableLinksFiltered(ctx context.Context, db tableDB, table string, ids []string, relColIDs []string) (map[string]map[string][]tableLink, error) {
	out := map[string]map[string][]tableLink{}
	if len(ids) == 0 || (relColIDs != nil && len(relColIDs) == 0) {
		return out, nil
	}
	var (
		rows pgx.Rows
		err  error
	)
	if relColIDs == nil {
		rows, err = db.Query(ctx, `SELECT src_row,col_id,dst_table,dst_row FROM aib_data_relations
			WHERE src_table=$1 AND src_row=ANY($2) ORDER BY src_row,col_id,ord,dst_row`, table, ids)
	} else {
		rows, err = db.Query(ctx, `SELECT src_row,col_id,dst_table,dst_row FROM aib_data_relations
			WHERE src_table=$1 AND src_row=ANY($2) AND col_id=ANY($3) ORDER BY src_row,col_id,ord,dst_row`, table, ids, relColIDs)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var row, col string
		var link tableLink
		if err = rows.Scan(&row, &col, &link.TableID, &link.RowID); err != nil {
			return nil, err
		}
		if out[row] == nil {
			out[row] = map[string][]tableLink{}
		}
		out[row][col] = append(out[row][col], link)
	}
	return out, rows.Err()
}

func loadTableLinksBounded(ctx context.Context, db tableDB, table string, ids []string, relColIDs []string, maxPerCell, offsetPerCell int) (map[string]map[string][]tableLink, map[string]map[string]int, error) {
	if maxPerCell <= 0 {
		links, err := loadTableLinksFiltered(ctx, db, table, ids, relColIDs)
		return links, nil, err
	}
	out := map[string]map[string][]tableLink{}
	counts := map[string]map[string]int{}
	if len(ids) == 0 || len(relColIDs) == 0 {
		return out, counts, nil
	}
	if offsetPerCell < 0 {
		offsetPerCell = 0
	}
	rows, err := db.Query(ctx, `SELECT x.row_id, c.col_id, l.dst_table, l.dst_row
		FROM unnest($2::text[]) AS x(row_id)
		CROSS JOIN unnest($3::text[]) AS c(col_id)
		CROSS JOIN LATERAL (
			SELECT dst_table, dst_row, ord
			FROM aib_data_relations
			WHERE src_table=$1 AND src_row=x.row_id AND col_id=c.col_id
			ORDER BY ord, dst_row
			OFFSET $5 LIMIT $4
		) l
		ORDER BY x.row_id, c.col_id, l.ord, l.dst_row`, table, ids, relColIDs, maxPerCell+1, offsetPerCell)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var row, col string
		var link tableLink
		if err = rows.Scan(&row, &col, &link.TableID, &link.RowID); err != nil {
			return nil, nil, err
		}
		if out[row] == nil {
			out[row] = map[string][]tableLink{}
		}
		out[row][col] = append(out[row][col], link)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	setCount := func(row, col string, count int) {
		if counts[row] == nil {
			counts[row] = map[string]int{}
		}
		counts[row][col] = count
	}
	var countRows, countCols []string
	for _, row := range ids {
		for _, col := range relColIDs {
			links := out[row][col]
			if len(links) > maxPerCell {
				out[row][col] = links[:maxPerCell]
			}
			if offsetPerCell > 0 || len(links) > maxPerCell {
				countRows = append(countRows, row)
				countCols = append(countCols, col)
			} else if len(links) > 0 {
				setCount(row, col, len(links))
			}
		}
	}
	if len(countRows) == 0 {
		return out, counts, nil
	}
	rows, err = db.Query(ctx, `SELECT p.row_id, p.col_id, (SELECT count(*)::int FROM aib_data_relations r
		WHERE r.src_table=$1 AND r.src_row=p.row_id AND r.col_id=p.col_id)
		FROM unnest($2::text[], $3::text[]) AS p(row_id, col_id)`, table, countRows, countCols)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var row, col string
		var count int
		if err := rows.Scan(&row, &col, &count); err != nil {
			return nil, nil, err
		}
		if count > 0 {
			setCount(row, col, count)
		}
	}
	return out, counts, rows.Err()
}

func decodeTableRowsInput(raw []byte) (tableRowsInput, error) {
	var input tableRowsInput
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return input, invalid("Provide a JSON row operation object.")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	decoder.UseNumber()
	if err := decoder.Decode(&input); err != nil {
		return input, invalid("Invalid row operation JSON: " + err.Error())
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return input, invalid("Send exactly one row operation object.")
	}
	return input, nil
}

func tableRowInputs(input tableRowsInput, maxRows int) ([]tableRowInput, error) {
	if maxRows <= 0 {
		maxRows = tableBatchLimit
	}
	if len(input.Rows) == 0 {
		input.Rows = input.Patches
	} else if len(input.Patches) > 0 {
		return nil, invalid("Provide rows or patches.")
	}
	if len(input.Rows) == 0 || len(input.Rows) > maxRows {
		if maxRows == tableAppendBatchLimit {
			return nil, invalid("Provide 1 to 20000 rows.")
		}
		return nil, invalid("Provide 1 to 5000 rows.")
	}
	out := make([]tableRowInput, len(input.Rows))
	for i, values := range input.Rows {
		in := tableRowInput{cells: values}
		if cells, ok := values["cells"].(map[string]any); ok {
			in.cells = cells
			in.ID = tablePatchRowID(values)
			if value, exists := values["expectedVersion"]; exists {
				n, ok := value.(json.Number)
				if !ok {
					return nil, invalid("expectedVersion must be a positive integer.")
				}
				version, err := n.Int64()
				if err != nil || version < 1 {
					return nil, invalid("expectedVersion must be a positive integer.")
				}
				in.expected = version
			}
		}
		if in.ID != "" && !tableIDs([]string{in.ID}, "row_") {
			return nil, invalid("Use a valid rowId.")
		}
		if in.cells == nil {
			return nil, invalid("Each row requires a cell object.")
		}
		out[i] = in
	}
	return out, nil
}

func tablePatchRowID(values map[string]any) string {
	id, _ := values["rowId"].(string)
	if id == "" {
		id, _ = values["id"].(string)
	}
	return id
}

type tableCellChanges struct {
	options   map[int]bool
	relations map[string]map[string]bool
	colIndex  map[string]int
}

func indexTableCellColumns(columns []TableColumn) map[string]int {
	idx := make(map[string]int, len(columns)*2)
	// Preserve TableSummary.column's first-column match, even when an
	// earlier column's name is another column's ID.
	for i := len(columns) - 1; i >= 0; i-- {
		c := columns[i]
		idx[c.Name] = i
		idx[c.ID] = i
	}
	return idx
}

func (changes *tableCellChanges) columnIndex(t *TableSummary, key string) (int, error) {
	if changes.colIndex == nil {
		changes.colIndex = indexTableCellColumns(t.Columns)
	}
	if i, ok := changes.colIndex[key]; ok {
		return i, nil
	}
	return 0, invalid("Unknown column: " + key)
}

func (changes *tableCellChanges) normalize(t *TableSummary, cells map[string]any, manageSchema bool) (map[string]any, error) {
	canonical := make(map[string]any, len(cells))
	for key, raw := range cells {
		i, err := changes.columnIndex(t, key)
		if err != nil {
			return nil, err
		}
		c := &t.Columns[i]
		if _, exists := canonical[c.ID]; exists {
			return nil, invalid("A cell was specified by both its name and ID.")
		}
		before := len(c.Config.Options)
		value, err := normalizeTableCell(c, raw, manageSchema)
		if err != nil {
			return nil, err
		}
		if len(c.Config.Options) != before {
			changes.options[i] = true
		}
		changes.addRelations(*c, value)
		canonical[c.ID] = value
	}
	return canonical, nil
}

type tableRowIDGenerator struct {
	mu   sync.Mutex
	ms   int64
	tail [10]byte
}

var tableRowIDs tableRowIDGenerator

func newBatchRowIDs(count int) ([]string, error) {
	return tableRowIDs.next(time.Now().UnixMilli(), count)
}

func newRowID() (string, error) {
	ids, err := newBatchRowIDs(1)
	if err != nil {
		return "", err
	}
	return ids[0], nil
}

func (g *tableRowIDGenerator) next(ms int64, count int) ([]string, error) {
	if count <= 0 {
		return nil, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if ms > g.ms {
		if _, err := rand.Read(g.tail[:]); err != nil {
			return nil, err
		}
		g.ms = ms
	}
	out := make([]string, count)
	var stamp [8]byte
	var raw [16]byte
	var buf [36]byte
	copy(buf[:], "row_")
	for i := range count {
		for j := len(g.tail) - 1; j >= 0; j-- {
			g.tail[j]++
			if g.tail[j] != 0 {
				break
			}
			if j == 0 {
				// Exhaustion is improbable; preserve ordering even then.
				g.ms++
			}
		}
		binary.BigEndian.PutUint64(stamp[:], uint64(g.ms))
		copy(raw[:6], stamp[2:])
		copy(raw[6:], g.tail[:])
		hex.Encode(buf[4:], raw[:])
		out[i] = string(buf[:])
	}
	return out, nil
}

func (changes tableCellChanges) addRelations(c TableColumn, value any) {
	if ids, ok := value.([]string); ok && c.Type == "relation" && changes.relations != nil {
		target := changes.relations[c.Config.TargetTableID]
		if target == nil {
			target = map[string]bool{}
			changes.relations[c.Config.TargetTableID] = target
		}
		for _, id := range ids {
			target[id] = true
		}
	}
}

func (changes tableCellChanges) validateRelations(ctx context.Context, db tableDB, actor tableActor) error {
	return validateTableRelations(ctx, db, changes.relations, actor.canRead)
}

func validateTableRelations(ctx context.Context, db tableDB, relations map[string]map[string]bool, canRead func(TableSummary) bool) error {
	for target, ids := range relations {
		table, err := loadTable(ctx, db, target, false)
		if err != nil {
			var api *apiError
			if !errors.As(err, &api) {
				return err
			}
		}
		if err != nil || !canRead(table) {
			return tableTargetForbidden()
		}
		values := make([]string, 0, len(ids))
		for id := range ids {
			values = append(values, id)
		}
		var count int
		if err = db.QueryRow(ctx, "SELECT count(*) FROM aib_data_rows WHERE table_id=$1 AND row_id=ANY($2)", target, values).Scan(&count); err != nil {
			return err
		}
		if count != len(values) {
			return invalid("A relation refers to a missing target row.")
		}
	}
	return nil
}

func (d *tableStore) writeRows(ctx context.Context, actor tableActor, id, action string, input tableRowsInput) (int, any, error) {
	if action == "patch" && input.beforeWrite == nil && input.receipt == nil {
		return d.queueTablePatch(ctx, actor, id, input)
	}
	mutate := d.tableRowsMutation(ctx, actor, action, input)
	if action != "append" || input.appendKey == nil {
		return d.mutate(ctx, id, actor, "rows", mutate)
	}
	release, err := d.enterTableWrite(ctx, id)
	if err != nil {
		return 0, nil, err
	}
	defer release()
	actorID := actor.userID
	if actor.share != nil && actor.share.Mode == "public" {
		// A visitor ID only identifies a caller within this public capability.
		actorID = actor.share.ID + ":" + actorID
	}
	return d.mutateTableLockedWithReplay(ctx, id, actor, "rows", func(tx pgx.Tx) (any, error) {
		return loadTableAppendReceipt(ctx, tx, id, actorID, *input.appendKey)
	}, func(tx pgx.Tx, t *TableSummary) (int, any, error) {
		status, value, err := mutate(tx, t)
		if err == nil {
			result := value.(tableAppendResult)
			err = saveTableAppendReceipt(ctx, tx, id, actorID, *input.appendKey, result)
		}
		return status, value, err
	})
}

type tableAppendKey struct{ key, hash string }

type tableAppendResult struct {
	Inserted int      `json:"inserted"`
	RowIDs   []string `json:"rowIds"`
	Revision int64    `json:"revision"`
	replayed bool
}

func loadTableAppendReceipt(ctx context.Context, db tableDB, id, actorID string, key tableAppendKey) (any, error) {
	var result tableAppendResult
	var hash string
	err := db.QueryRow(ctx, `SELECT body_sha256,revision,inserted,row_ids FROM aib_data_write_receipts
		WHERE table_id=$1 AND actor_id=$2 AND idempotency_key=$3`, id, actorID, key.key).
		Scan(&hash, &result.Revision, &result.Inserted, &result.RowIDs)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if hash != key.hash {
		return nil, problem(409, "IDEMPOTENCY_CONFLICT", "This Idempotency-Key has already been used with a different body.")
	}
	result.replayed = true
	return result, nil
}

func saveTableAppendReceipt(ctx context.Context, tx pgx.Tx, id, actorID string, key tableAppendKey, result tableAppendResult) error {
	// The table row lock serializes lookup and insert across Controllers.
	// Clean a bounded number of expired receipts without blocking other writers.
	_, err := tx.Exec(ctx, `WITH expired AS (
		SELECT table_id,actor_id,idempotency_key FROM aib_data_write_receipts
		WHERE created_at < now()-interval '1 hour' ORDER BY created_at LIMIT 32 FOR UPDATE SKIP LOCKED
	), pruned AS (
		DELETE FROM aib_data_write_receipts r USING expired e
		WHERE (r.table_id,r.actor_id,r.idempotency_key)=(e.table_id,e.actor_id,e.idempotency_key)
	)
	INSERT INTO aib_data_write_receipts(table_id,actor_id,idempotency_key,body_sha256,revision,inserted,row_ids,created_at)
	VALUES($1,$2,$3,$4,$5,$6,$7,now())`,
		id, actorID, key.key, key.hash, result.Revision, result.Inserted, result.RowIDs)
	return err
}

func (d *tableStore) tableRowsMutation(ctx context.Context, actor tableActor, action string, input tableRowsInput) func(pgx.Tx, *TableSummary) (int, any, error) {
	return func(tx pgx.Tx, t *TableSummary) (int, any, error) {
		id := t.ID
		if action == "delete" {
			if actor.token != nil && !actor.token.AllowDelete {
				return 0, nil, problem(403, "FORBIDDEN", "This token does not grant delete permission.")
			}
			deleted, err := deleteTableRows(ctx, tx, t, input.RowIDs)
			if err == nil {
				capped := input.RowIDs
				if len(capped) > 64 {
					capped = capped[:64]
				}
				t.collabNotice = &tableMutationNotice{Kind: "rows_delete", RowIDs: slices.Clone(capped)}
			}
			return 200, map[string]any{"deleted": deleted, "revision": t.Revision}, err
		}
		if action == "claim" || action == "release" {
			return d.applyRowLease(ctx, tx, t, actor, input, action)
		}
		if input.beforeWrite != nil {
			if err := input.beforeWrite(tx, t, &input); err != nil {
				return 0, nil, err
			}
		}
		maxRows := tableBatchLimit
		if action == "append" || action == "upsert" {
			maxRows = tableAppendBatchLimit
		}
		inputs, err := tableRowInputs(input, maxRows)
		if err != nil {
			return 0, nil, err
		}
		manageSchema := actor.permissions(*t).CanManageSchema
		changes := tableCellChanges{options: map[int]bool{}, relations: map[string]map[string]bool{}}
		var keyColumn TableColumn
		if action == "upsert" {
			key := input.KeyColumn
			if key == "" {
				key = t.PrimaryColID
			}
			i, err := t.column(key)
			if err != nil {
				return 0, nil, err
			}
			keyColumn = t.Columns[i]
		}
		tNormalize := time.Now()
		var ids []string
		keys := make([]string, len(inputs))
		var keyValues []string
		for i, in := range inputs {
			cells, err := changes.normalize(t, in.cells, manageSchema)
			if err != nil {
				return 0, nil, err
			}
			inputs[i].cells = cells
			if in.ID != "" {
				if action == "append" {
					return 0, nil, invalid("Append assigns row IDs.")
				}
				ids = append(ids, in.ID)
			} else if action == "patch" {
				return 0, nil, invalid("Every patch requires rowId and cells.")
			} else if action == "upsert" {
				if !keyColumn.Unique {
					return 0, nil, invalid("Upsert without rowId requires a unique keyColumn.")
				}
				key, err := matchesTableUnique(keyColumn, cells[keyColumn.ID])
				if err != nil {
					return 0, nil, err
				}
				if key == "" {
					return 0, nil, invalid("Each upsert needs a nonempty key value.")
				}
				keys[i] = key
				keyValues = append(keyValues, key)
			}
		}
		normalizeDur := time.Since(tNormalize)
		if err := changes.validateRelations(ctx, tx, actor); err != nil {
			return 0, nil, err
		}
		keyRows := map[string]string{}
		if len(keyValues) > 0 {
			rows, err := tx.Query(ctx, "SELECT key_value,row_id FROM aib_data_unique_keys WHERE table_id=$1 AND col_id=$2 AND key_value=ANY($3)", id, keyColumn.ID, keyValues)
			if err != nil {
				return 0, nil, err
			}
			for rows.Next() {
				var key, rowID string
				if err = rows.Scan(&key, &rowID); err != nil {
					rows.Close()
					return 0, nil, err
				}
				keyRows[key] = rowID
				ids = append(ids, rowID)
			}
			if err = rows.Err(); err != nil {
				return 0, nil, err
			}
		}
		current := map[string]TableRow{}
		if len(ids) > 0 {
			rows, err := fetchTableRows(ctx, tx, id, ids)
			if err != nil {
				return 0, nil, err
			}
			for _, row := range rows {
				current[row.ID] = row
			}
		}
		var inserts, updates []TableRow
		var batchIDs []string
		if action == "append" {
			batchIDs, err = newBatchRowIDs(len(inputs))
			if err != nil {
				return 0, nil, err
			}
			inserts = make([]TableRow, 0, len(inputs))
		}
		outIDs := make([]string, 0, len(inputs))
		seen := map[string]bool{}
		for i, in := range inputs {
			rowID := in.ID
			if rowID == "" {
				rowID = keyRows[keys[i]]
			}
			row, exists := current[rowID]
			if !exists && (rowID != "" || in.expected != 0) {
				return 0, nil, missing()
			}
			identity := rowID
			if identity == "" {
				identity = keys[i]
			}
			if identity != "" && seen[identity] {
				return 0, nil, invalid("A batch cannot change the same row twice.")
			}
			seen[identity] = true
			if exists {
				if in.expected != 0 && row.Version != in.expected {
					return 0, nil, problem(409, "ROW_CHANGED", "A row version changed. Reload it before patching.")
				}
				row.Version++
			} else {
				if i < len(batchIDs) {
					rowID = batchIDs[i]
				} else {
					rowID, err = newRowID()
					if err != nil {
						return 0, nil, err
					}
				}
				row = TableRow{ID: rowID, RowSeq: t.nextSeq, Version: 1, Cells: map[string]any{}, CreatedAt: t.UpdatedAt}
				t.nextSeq++
			}
			for col, value := range in.cells {
				if value == nil {
					delete(row.Cells, col)
				} else {
					row.Cells[col] = value
				}
			}
			row.UpdatedAt, row.UpdatedBy = t.UpdatedAt, actor.userID
			if exists {
				updates = append(updates, row)
			} else {
				inserts = append(inserts, row)
			}
			outIDs = append(outIDs, row.ID)
		}
		if len(changes.options) > 0 {
			for i := range changes.options {
				if err := writeTableColumn(ctx, tx, t.ID, t.Columns[i]); err != nil {
					return 0, nil, err
				}
			}
			t.SchemaVersion++
		}
		var touchedRowCols map[string]map[string]bool
		if action == "patch" {
			touchedRowCols = tableTouchedRowColumns(inputs)
		}
		tPersist := time.Now()
		if err := persistTableRows(ctx, tx, *t, inserts, updates, touchedRowCols, action == "append" && !d.legacyAppendReceipts); err != nil {
			return 0, nil, err
		}
		persistDur := time.Since(tPersist)
		if len(inputs) >= 1000 {
			slog.Info("table rows write batch", "tableId", t.ID, "action", action, "rows", len(inputs),
				"inserted", len(inserts), "updated", len(updates),
				"normalizeMs", normalizeDur.Milliseconds(), "persistMs", persistDur.Milliseconds())
		}
		if input.receipt != nil {
			if err := input.receipt(tx, outIDs); err != nil {
				return 0, nil, err
			}
		}
		t.RowEstimate += int64(len(inserts))
		t.collabNotice = tableRowWriteNotice(*t, action, inputs, outIDs, updates)
		result := map[string]any{"revision": t.Revision}
		switch action {
		case "append":
			if input.appendKey != nil {
				return 200, tableAppendResult{Inserted: len(inserts), RowIDs: outIDs, Revision: t.Revision}, nil
			}
			result["inserted"], result["rowIds"] = len(inserts), outIDs
		case "upsert":
			result["inserted"], result["updated"], result["rowIds"] = len(inserts), len(updates), outIDs
		case "patch":
			result["updated"] = len(updates)
		}
		return 200, result, nil
	}
}

func tableRowWriteNotice(t TableSummary, action string, inputs []tableRowInput, outIDs []string, updates []TableRow) *tableMutationNotice {
	colTypes := make(map[string]string, len(t.Columns))
	for _, c := range t.Columns {
		colTypes[c.ID] = c.Type
	}
	colSet := map[string]bool{}
	for _, in := range inputs {
		for cid := range in.cells {
			colSet[cid] = true
		}
	}
	changedCols := make([]string, 0, len(colSet))
	for cid := range colSet {
		changedCols = append(changedCols, cid)
	}
	slices.Sort(changedCols)
	cappedIDs := outIDs
	if len(cappedIDs) > 64 {
		cappedIDs = cappedIDs[:64]
	}
	var scalarPatches []TableRowScalarPatch
	if (action == "patch" || action == "upsert") && len(updates) > 0 && len(updates) <= 32 {
		updateByID := make(map[string]TableRow, len(updates))
		for _, u := range updates {
			updateByID[u.ID] = u
		}
		for _, in := range inputs {
			u, ok := updateByID[in.ID]
			if !ok {
				continue
			}
			safeCells := map[string]any{}
			for cid, val := range in.cells {
				ct := colTypes[cid]
				if ct == "relation" || ct == "lookup" {
					continue
				}
				safeCells[cid] = val
			}
			if len(safeCells) > 0 {
				scalarPatches = append(scalarPatches, TableRowScalarPatch{
					RowID:   u.ID,
					Version: u.Version,
					Cells:   safeCells,
				})
			}
		}
	}
	return &tableMutationNotice{
		Kind:          "rows_" + action,
		RowIDs:        slices.Clone(cappedIDs),
		ColIDs:        changedCols,
		ScalarPatches: scalarPatches,
	}
}

func copyTableRecords(ctx context.Context, tx pgx.Tx, table string, fields []string, rows [][]any) error {
	if len(rows) == 0 {
		return nil
	}
	_, err := tx.CopyFrom(ctx, pgx.Identifier{table}, fields, pgx.CopyFromRows(rows))
	return err
}

func tableTouchedRowColumns(inputs []tableRowInput) map[string]map[string]bool {
	byRow := make(map[string]map[string]bool, len(inputs))
	for _, in := range inputs {
		if in.ID == "" {
			continue
		}
		cols := byRow[in.ID]
		if cols == nil {
			cols = make(map[string]bool, len(in.cells))
			byRow[in.ID] = cols
		}
		for col := range in.cells {
			cols[col] = true
		}
	}
	return byRow
}

func persistTableRows(ctx context.Context, tx pgx.Tx, t TableSummary, inserts, updates []TableRow, touchedRowCols map[string]map[string]bool, appendOnly bool) error {
	if len(updates) > 0 {
		ids, cells, versions := make([]string, 0, len(updates)), make([]string, 0, len(updates)), make([]int64, 0, len(updates))
		updaters := make([]string, 0, len(updates))
		for _, row := range updates {
			raw, err := json.Marshal(row.Cells)
			if err != nil {
				return err
			}
			ids, cells, versions = append(ids, row.ID), append(cells, string(raw)), append(versions, row.Version)
			updaters = append(updaters, row.UpdatedBy)
		}
		if _, err := tx.Exec(ctx, `UPDATE aib_data_rows r SET cells=x.cells::jsonb,version=x.version,updated_at=$5,updated_by=x.updated_by
			FROM unnest($2::text[],$3::text[],$4::bigint[],$6::text[]) x(row_id,cells,version,updated_by)
			WHERE r.table_id=$1 AND r.row_id=x.row_id`, t.ID, ids, cells, versions, updates[0].UpdatedAt, updaters); err != nil {
			return err
		}
	}
	newRows := make([][]any, 0, len(inserts))
	for _, row := range inserts {
		newRows = append(newRows, []any{t.ID, row.ID, row.RowSeq, row.Version, row.Cells, row.CreatedAt, row.UpdatedAt, row.UpdatedBy})
	}
	if err := copyTableRecords(ctx, tx, "aib_data_rows", []string{"table_id", "row_id", "row_seq", "version", "cells", "created_at", "updated_at", "updated_by"}, newRows); err != nil {
		return err
	}
	return reindexTableRows(ctx, tx, t, inserts, updates, touchedRowCols, appendOnly)
}

func reindexTableRows(ctx context.Context, tx pgx.Tx, t TableSummary, inserts, updates []TableRow, touchedRowCols map[string]map[string]bool, appendOnly bool) error {
	indexedCols := make([]TableColumn, 0, len(t.Columns))
	for _, c := range t.Columns {
		if c.Unique || c.Type == "relation" {
			indexedCols = append(indexedCols, c)
		}
	}
	var keys, links [][]any
	rangeAppend := appendOnly && len(inserts) >= 2 && len(updates) == 0
	var events [][]any
	if !rangeAppend {
		events = make([][]any, 0, len(inserts)+len(updates))
	}
	var delUniqueRows, delUniqueCols []string
	var delRelRows, delRelCols []string

	for _, row := range inserts {
		if !rangeAppend {
			events = append(events, []any{t.ID, row.ID, t.Revision, "upsert"})
		}
		for _, c := range indexedCols {
			value := row.Cells[c.ID]
			if c.Unique {
				key, err := matchesTableUnique(c, value)
				if err != nil {
					return err
				}
				if key != "" {
					keys = append(keys, []any{t.ID, c.ID, key, row.ID})
				}
			}
			if c.Type == "relation" {
				to, _ := tableStrings(value)
				for idx, rowID := range to {
					links = append(links, []any{t.ID, row.ID, c.ID, c.Config.TargetTableID, rowID, idx})
				}
			}
		}
	}
	for _, row := range updates {
		events = append(events, []any{t.ID, row.ID, t.Revision, "upsert"})
		rowTouched := touchedRowCols[row.ID]
		if touchedRowCols != nil && len(rowTouched) == 0 {
			continue
		}
		for _, c := range indexedCols {
			if touchedRowCols != nil && !rowTouched[c.ID] {
				continue
			}
			value := row.Cells[c.ID]
			if c.Unique {
				if touchedRowCols != nil {
					delUniqueRows = append(delUniqueRows, row.ID)
					delUniqueCols = append(delUniqueCols, c.ID)
				}
				key, err := matchesTableUnique(c, value)
				if err != nil {
					return err
				}
				if key != "" {
					keys = append(keys, []any{t.ID, c.ID, key, row.ID})
				}
			}
			if c.Type == "relation" {
				if touchedRowCols != nil {
					delRelRows = append(delRelRows, row.ID)
					delRelCols = append(delRelCols, c.ID)
				}
				to, _ := tableStrings(value)
				for idx, rowID := range to {
					links = append(links, []any{t.ID, row.ID, c.ID, c.Config.TargetTableID, rowID, idx})
				}
			}
		}
	}
	if len(updates) > 0 {
		if touchedRowCols == nil {
			ids := make([]string, 0, len(updates))
			for _, row := range updates {
				ids = append(ids, row.ID)
			}
			if _, err := tx.Exec(ctx, "DELETE FROM aib_data_unique_keys WHERE table_id=$1 AND row_id=ANY($2)", t.ID, ids); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, "DELETE FROM aib_data_relations WHERE src_table=$1 AND src_row=ANY($2)", t.ID, ids); err != nil {
				return err
			}
		} else {
			if len(delUniqueRows) > 0 {
				if _, err := tx.Exec(ctx, `DELETE FROM aib_data_unique_keys u
					USING unnest($2::text[], $3::text[]) AS p(row_id, col_id)
					WHERE u.table_id=$1 AND u.row_id=p.row_id AND u.col_id=p.col_id`, t.ID, delUniqueRows, delUniqueCols); err != nil {
					return err
				}
			}
			if len(delRelRows) > 0 {
				if _, err := tx.Exec(ctx, `DELETE FROM aib_data_relations r
					USING unnest($2::text[], $3::text[]) AS p(src_row, col_id)
					WHERE r.src_table=$1 AND r.src_row=p.src_row AND r.col_id=p.col_id`, t.ID, delRelRows, delRelCols); err != nil {
					return err
				}
			}
		}
	}
	if err := copyTableRecords(ctx, tx, "aib_data_unique_keys", []string{"table_id", "col_id", "key_value", "row_id"}, keys); err != nil {
		return err
	}
	if err := copyTableRecords(ctx, tx, "aib_data_relations", []string{"src_table", "src_row", "col_id", "dst_table", "dst_row", "ord"}, links); err != nil {
		return err
	}
	if rangeAppend {
		from, to := inserts[0].RowSeq, inserts[len(inserts)-1].RowSeq
		_, err := tx.Exec(ctx, `INSERT INTO aib_data_outbox(table_id,row_id,revision,op,seq_from,seq_to)
			VALUES($1,$2,$3,'append_range',$4,$5)`, t.ID, fmt.Sprintf("range:%d:%d", from, to), t.Revision, from, to)
		return err
	}
	return copyTableRecords(ctx, tx, "aib_data_outbox", []string{"table_id", "row_id", "revision", "op"}, events)
}

func deleteTableRows(ctx context.Context, tx pgx.Tx, t *TableSummary, ids []string) (int64, error) {
	if len(ids) == 0 || len(ids) > tableBatchLimit || !tableIDs(ids, "row_") {
		return 0, invalid("Provide 1 to 5000 valid rowIds.")
	}
	result, err := tx.Exec(ctx, `WITH deleted AS (DELETE FROM aib_data_rows WHERE table_id=$1 AND row_id=ANY($2) RETURNING row_id,version)
		INSERT INTO aib_data_outbox(table_id,row_id,revision,op,deleted_version)
		SELECT $1,row_id,$3,'delete',version+1 FROM deleted`, t.ID, ids, t.Revision)
	if err != nil {
		return 0, err
	}
	for _, q := range []string{"DELETE FROM aib_data_unique_keys WHERE table_id=$1 AND row_id=ANY($2)", "DELETE FROM aib_data_relations WHERE src_table=$1 AND src_row=ANY($2)"} {
		if _, err = tx.Exec(ctx, q, t.ID, ids); err != nil {
			return 0, err
		}
	}
	t.RowEstimate -= result.RowsAffected()
	return result.RowsAffected(), nil
}

func (d *tableStore) applyRowLease(ctx context.Context, tx pgx.Tx, t *TableSummary, actor tableActor, input tableRowsInput, action string) (int, any, error) {
	if action == "release" {
		if input.ClaimToken == "" || len(input.RowIDs) > tableBatchLimit || !tableIDs(input.RowIDs, "row_") {
			return 0, nil, invalid("Release requires a claimToken and optional rowIds.")
		}
		command := `UPDATE aib_data_rows SET claim_token='',claimed_by='',lease_until=NULL WHERE table_id=$1 AND claim_token=$2 AND claimed_by=$3`
		args := []any{t.ID, input.ClaimToken, actor.userID}
		if len(input.RowIDs) > 0 {
			command += " AND row_id=ANY($4)"
			args = append(args, input.RowIDs)
		}
		tag, err := tx.Exec(ctx, command, args...)
		return 200, map[string]any{"released": tag.RowsAffected(), "revision": t.Revision}, err
	}
	if input.Limit == 0 {
		input.Limit = 1
	}
	if input.LeaseSeconds == 0 {
		input.LeaseSeconds = 60
	}
	if input.Limit < 1 || input.Limit > tableBatchLimit || input.LeaseSeconds < 1 || input.LeaseSeconds > 86400 {
		return 0, nil, invalid("Claim requires limit 1..5000 and leaseSeconds 1..86400.")
	}
	token, err := newID("tclaim_")
	if err != nil {
		return 0, nil, err
	}
	until := t.UpdatedAt.Add(time.Duration(input.LeaseSeconds) * time.Second)
	rows, err := tx.Query(ctx, `WITH candidates AS (
		SELECT row_id FROM aib_data_rows WHERE table_id=$1 AND COALESCE(lease_until,'-infinity'::timestamptz)<=$2
		ORDER BY COALESCE(lease_until,'-infinity'::timestamptz),row_seq LIMIT $3 FOR UPDATE SKIP LOCKED
	), claimed AS (
		UPDATE aib_data_rows SET claim_token=$4,claimed_by=$5,lease_until=$6
		WHERE table_id=$1 AND row_id IN (SELECT row_id FROM candidates) RETURNING *
	) SELECT `+tableRowFields+" FROM claimed ORDER BY row_seq", t.ID, t.UpdatedAt, input.Limit, token, actor.userID, until)
	if err != nil {
		return 0, nil, err
	}
	claimed, err := pgx.CollectRows(rows, scanTableRow)
	if err != nil {
		return 0, nil, err
	}
	if err := d.hydrateTableRows(ctx, tx, actor, *t, claimed); err != nil {
		return 0, nil, err
	}
	return 200, map[string]any{"claimed": claimed, "claimToken": token, "leaseUntil": until, "revision": t.Revision}, nil
}

func (d *tableStore) rewriteTableColumn(ctx context.Context, tx pgx.Tx, actor tableActor, t *TableSummary, old, next TableColumn) error {
	index, _ := t.column(old.ID)
	table := *t
	table.Columns = slices.Clone(t.Columns)
	table.Columns[index] = next
	var seq int64
	for {
		rows, err := tx.Query(ctx, "SELECT "+tableRowFields+" FROM aib_data_rows WHERE table_id=$1 AND row_seq>$2 AND cells ? $3 ORDER BY row_seq LIMIT 5000", t.ID, seq, old.ID)
		if err != nil {
			return err
		}
		page, err := pgx.CollectRows(rows, scanTableRow)
		if err != nil {
			return err
		}
		if len(page) == 0 {
			return nil
		}
		seq = page[len(page)-1].RowSeq
		changes := tableCellChanges{relations: map[string]map[string]bool{}}
		for i := range page {
			row := &page[i]
			value, err := convertTableCell(old, &next, row.Cells[old.ID])
			if err != nil {
				return schemaConflict(next, row.ID)
			}
			if value == nil {
				delete(row.Cells, old.ID)
			} else {
				row.Cells[old.ID] = value
			}
			if next.Type == "relation" && (old.Type != "relation" || next.Config.TargetTableID != old.Config.TargetTableID) {
				if changes.relations[next.Config.TargetTableID] == nil {
					changes.relations[next.Config.TargetTableID] = map[string]bool{}
				}
				ids, _ := tableStrings(value)
				for _, id := range ids {
					changes.relations[next.Config.TargetTableID][id] = true
				}
			}
			row.Version++
			row.UpdatedAt, row.UpdatedBy = t.UpdatedAt, actor.userID
		}
		if err := changes.validateRelations(ctx, tx, actor); err != nil {
			return schemaConflict(next, page[0].ID)
		}
		if err := persistTableRows(ctx, tx, table, nil, page, nil, false); err != nil {
			var pg *pgconn.PgError
			if errors.As(err, &pg) && pg.Code == "23505" {
				return schemaConflict(next, page[0].ID)
			}
			return err
		}
	}
}
