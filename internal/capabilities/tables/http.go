package tables

import (
	"context"
	"strconv"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5"
)

func (s *Store) Dispatch(ctx context.Context, req Request, a Actor, t TableSummary, raw []byte, action string) (int, any, error) {
	d := s
	id := t.ID
	switch action {
	case "schema", "query", "get-row":
		var err error
		switch action {
		case "schema":
			if a.Share != nil && a.Share.ContentMode == "snapshot" {
				_, t, err = LoadTableSnapshot(ctx, d.Pg, id, a.Share.SnapshotID)
			} else {
				t.Columns, err = d.SafeTableColumns(ctx, d.Pg, a, t)
			}
			return 200, map[string]any{"table": t, "permissions": a.Permissions(t)}, err
		case "query":
			var q TableQuery
			if err = req.Decode(raw, &q); err != nil {
				return 0, nil, err
			}
			result, err := d.QueryTable(ctx, a, t, q)
			return 200, result, err
		default:
			if a.Share != nil && a.Share.ContentMode == "snapshot" {
				return 0, nil, invalid("Read snapshot rows through query.")
			}
			rowID := req.RowID
			if !TableIDs([]string{rowID}, "row_") {
				return 0, nil, missing()
			}
			relLimit := drawerRelationPreviewLimit
			if rawLim := req.Query.Get("relLimit"); rawLim != "" {
				if parsed, pErr := strconv.Atoi(rawLim); pErr == nil && parsed >= 1 && parsed <= 500 {
					relLimit = parsed
				}
			}
			relOffset := 0
			if rawOff := req.Query.Get("relOffset"); rawOff != "" {
				if parsed, pErr := strconv.Atoi(rawOff); pErr == nil && parsed >= 0 {
					relOffset = parsed
				}
			}
			_, storedColIDs, neededRelColIDs, _ := resolveSelectedColumns(t, nil)
			var (
				rows          []TableRow
				rowsErr       error
				targets       map[string]TableSummary
				targetsErr    error
				links         map[string]map[string][]TableLink
				linkCounts    map[string]map[string]int
				linksErr      error
				backlinks     []tableBacklink
				backlinkTotal int64
				backlinksErr  error
				wg            sync.WaitGroup
			)
			wg.Add(2)
			go func() {
				defer wg.Done()
				rows, rowsErr = fetchTableRowsProjected(ctx, d.Pg, id, []string{rowID}, storedColIDs)
			}()
			go func() {
				defer wg.Done()
				backlinks, backlinkTotal, backlinksErr = d.tableBacklinks(ctx, d.Pg, a, id, rowID)
			}()
			if len(neededRelColIDs) > 0 {
				wg.Add(2)
				go func() {
					defer wg.Done()
					targets, targetsErr = d.VisibleTableTargets(ctx, d.Pg, a, t)
				}()
				go func() {
					defer wg.Done()
					links, linkCounts, linksErr = LoadTableLinksBounded(ctx, d.Pg, id, []string{rowID}, neededRelColIDs, relLimit, relOffset)
				}()
			}
			wg.Wait()
			if rowsErr != nil {
				return 0, nil, rowsErr
			}
			if len(rows) == 0 {
				return 0, nil, missing()
			}
			if targetsErr != nil {
				return 0, nil, targetsErr
			}
			if linksErr != nil {
				return 0, nil, linksErr
			}
			if backlinksErr != nil {
				return 0, nil, backlinksErr
			}
			if len(neededRelColIDs) > 0 {
				if err := d.HydrateTableRowsWithTargetsBounded(ctx, d.Pg, t, rows, targets, links, linkCounts, nil); err != nil {
					return 0, nil, err
				}
			}
			return 200, map[string]any{"row": rows[0], "backlinks": backlinks, "backlinkTotal": backlinkTotal}, nil
		}
	case "update":
		var input struct {
			Name             *string        `json:"name,omitempty"`
			Description      *string        `json:"description,omitempty"`
			DefaultRowHeight *int           `json:"defaultRowHeight,omitempty"`
			ColumnOrder      []string       `json:"columnOrder,omitempty"`
			ColumnWidths     map[string]int `json:"columnWidths,omitempty"`
		}
		if err := req.Decode(raw, &input); err != nil {
			return 0, nil, err
		}
		return d.Mutate(ctx, id, a, "schema", func(tx pgx.Tx, current *TableSummary) (int, any, error) {
			if input.Name != nil {
				current.Name = strings.TrimSpace(*input.Name)
			}
			if input.Description != nil {
				current.Description = *input.Description
			}
			if !label(current.Name, 160) || !bounded(current.Description, 4000) {
				return 0, nil, invalid("Provide a table name and a valid description.")
			}
			if input.DefaultRowHeight != nil {
				if *input.DefaultRowHeight < 28 || *input.DefaultRowHeight > 240 {
					return 0, nil, invalid("Row height must be between 28 and 240 pixels.")
				}
				current.DefaultRowHeight = *input.DefaultRowHeight
			}
			dirtyCols := map[string]bool{}
			if len(input.ColumnWidths) > 0 {
				for colKey, width := range input.ColumnWidths {
					idx, err := current.Column(colKey)
					if err != nil {
						return 0, nil, err
					}
					if width != 0 && (width < 60 || width > 1000) {
						return 0, nil, invalid("Column width must be between 60 and 1000 pixels.")
					}
					if current.Columns[idx].Config.Width != width {
						current.Columns[idx].Config.Width = width
						dirtyCols[current.Columns[idx].ID] = true
					}
				}
			}
			if len(input.ColumnOrder) > 0 {
				seen := make(map[string]bool, len(input.ColumnOrder))
				orderedIDs := make([]string, 0, len(current.Columns))
				for _, colKey := range input.ColumnOrder {
					idx, err := current.Column(colKey)
					if err != nil {
						return 0, nil, err
					}
					cid := current.Columns[idx].ID
					if seen[cid] {
						return 0, nil, invalid("Duplicate column in columnOrder.")
					}
					seen[cid] = true
					orderedIDs = append(orderedIDs, cid)
				}
				for _, c := range current.Columns {
					if !seen[c.ID] {
						orderedIDs = append(orderedIDs, c.ID)
					}
				}
				rank := make(map[string]int, len(orderedIDs))
				for pos, cid := range orderedIDs {
					rank[cid] = pos
				}
				for i := range current.Columns {
					nextOrd := rank[current.Columns[i].ID]
					if current.Columns[i].Ord != nextOrd {
						current.Columns[i].Ord = nextOrd
						dirtyCols[current.Columns[i].ID] = true
					}
				}
			}
			if len(dirtyCols) > 0 {
				current.SchemaVersion++
				for _, c := range current.Columns {
					if dirtyCols[c.ID] {
						if err := writeTableColumn(ctx, tx, current.ID, c); err != nil {
							return 0, nil, err
						}
					}
				}
				sortTableColumns(current)
			}
			cols, err := d.SafeTableColumns(ctx, tx, a, *current)
			if err != nil {
				return 0, nil, err
			}
			out := *current
			out.Columns = cols
			return 200, tableResult(out), nil
		})
	case "delete-table":
		return d.Mutate(ctx, id, a, "delete", func(tx pgx.Tx, current *TableSummary) (int, any, error) {
			if err := d.RemoveDataTable(ctx, tx, *current); err != nil {
				return 0, nil, err
			}
			return 200, map[string]any{"ok": true, "revision": current.Revision}, nil
		})
	case "column", "drop-column":
		var input TableColumnInput
		if err := req.Decode(raw, &input); err != nil {
			return 0, nil, err
		}
		if action == "drop-column" && a.Token != nil && !a.Token.AllowDelete {
			return 0, nil, problem(403, "FORBIDDEN", "This token does not grant delete permission.")
		}
		return d.ModifyColumn(ctx, a, id, req.ColumnID, input, action == "drop-column")
	case "create-share":
		var input TableShareInput
		if err := req.Decode(raw, &input); err != nil {
			return 0, nil, err
		}
		return s.CreateShare(ctx, a, t, input)
	case "revoke-share":
		return s.RevokeShare(ctx, a, id, req.ShareID)
	case "list-shares":
		if err := a.Authorize(t, "share"); err != nil {
			return 0, nil, err
		}
		list, err := s.ListShares(ctx, t)
		return 200, list, err
	case "open-share":
		var input struct {
			ShareID string `json:"shareId,omitempty"`
		}
		if err := req.Decode(raw, &input); err != nil {
			return 0, nil, err
		}
		result, err := s.OpenProjectShare(ctx, a, t, input.ShareID)
		return 200, result, err
	case "list-snapshots":
		if err := a.Authorize(t, "share"); err != nil {
			return 0, nil, err
		}
		list, err := d.listTableSnapshots(ctx, id)
		return 200, list, err
	case "create-snapshot":
		var input struct {
			Name string `json:"name"`
		}
		if err := req.Decode(raw, &input); err != nil {
			return 0, nil, err
		}
		if err := a.Authorize(t, "share"); err != nil {
			return 0, nil, err
		}
		result, err := d.CreateTableSnapshot(ctx, a, id, input.Name, s.Now().UTC())
		return 201, map[string]any{"snapshot": result, "revision": result.Revision}, err
	case "presence":
		var focus *TablePresenceInput
		if req.Method == "POST" {
			focus = &TablePresenceInput{}
			if err := req.Decode(raw, focus); err != nil {
				return 0, nil, err
			}
		}
		permLabel := "read"
		if a.Permissions(t).CanWriteRows {
			permLabel = "write"
		}
		roomID := id
		if a.Share != nil && a.Share.ContentMode == "snapshot" {
			roomID = "snapshot:" + a.Share.ID
		}
		viewerName := s.shares.ViewerName(a.UserID)
		result, err := d.TableViewers(roomID, id, a.UserID, viewerName, permLabel, false, false, focus, s.Now())
		return 200, result, err
	default:
		input, err := DecodeTableRowsInput(raw)
		if err != nil {
			return 0, nil, err
		}
		if action == "append" {
			input.AppendKey, err = req.Append()
			if err != nil {
				return 0, nil, err
			}
		}
		return d.WriteRows(ctx, a, id, action, input)
	}
}

type TableCreateInput struct {
	Scope             string             `json:"scope,omitempty"`
	ProjectID         string             `json:"projectId,omitempty"`
	Name              string             `json:"name"`
	Description       string             `json:"description,omitempty"`
	PrimaryColumnName string             `json:"primaryColumnName,omitempty"`
	DefaultRowHeight  *int               `json:"defaultRowHeight,omitempty"`
	Columns           []TableColumnInput `json:"columns,omitempty"`
}

func tableResult(t TableSummary) map[string]any {
	return map[string]any{"table": t, "revision": t.Revision}
}

func (d *Store) List(ctx context.Context, a Actor, scope, projectID string) (any, error) {
	scope, err := tableScope(scope, projectID)
	if err != nil {
		return nil, err
	}
	if err := a.Authorize(TableSummary{Scope: scope, ProjectID: projectID, OwnerID: a.UserID}, "read"); err != nil {
		return nil, err
	}
	q := "SELECT " + tableFields + " FROM aib_data_tables WHERE scope=$1 AND project_id=$2"
	args := []any{scope, projectID}
	if scope == "personal" {
		q += " AND owner_id=$3"
		args = append(args, a.UserID)
	}
	rows, err := d.Pg.Query(ctx, q+" ORDER BY updated_at DESC,id", args...)
	if err != nil {
		return nil, err
	}
	tables, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (TableSummary, error) { return scanTable(r) })
	return map[string]any{"tables": tables}, err
}

func (d *Store) Create(ctx context.Context, a Actor, id string, in TableCreateInput) (any, error) {
	release, err := d.EnterTableWrite(ctx, id)
	if err != nil {
		return nil, err
	}
	defer release()
	var table TableSummary
	err = pgx.BeginFunc(ctx, d.Pg, func(tx pgx.Tx) error {
		var err error
		table, err = d.CreateTableTx(ctx, tx, a, id, in)
		return err
	})
	if err != nil {
		return nil, err
	}
	d.PutCachedTable(table, true)
	return tableResult(table), nil
}

func (d *Store) CreateTableTx(ctx context.Context, tx pgx.Tx, a Actor, id string, in TableCreateInput) (TableSummary, error) {
	scope, err := tableScope(in.Scope, in.ProjectID)
	if err != nil {
		return TableSummary{}, err
	}
	if scope == "system" && (!a.SystemAccess || a.SystemOnly) {
		return TableSummary{}, siteAdminRequired()
	}
	name := strings.TrimSpace(in.Name)
	if !label(name, 160) || !bounded(in.Description, 4000) {
		return TableSummary{}, invalid("Provide a table name and a valid description.")
	}
	primary, err := newID("col_")
	if err != nil {
		return TableSummary{}, err
	}
	rowHeight := 36
	if in.DefaultRowHeight != nil {
		if *in.DefaultRowHeight < 28 || *in.DefaultRowHeight > 240 {
			return TableSummary{}, invalid("Row height must be between 28 and 240 pixels.")
		}
		rowHeight = *in.DefaultRowHeight
	}
	now := d.Now().UTC()
	t := TableSummary{ID: id, Scope: scope, ProjectID: in.ProjectID, OwnerID: a.UserID, Name: name, Description: in.Description,
		PrimaryColID: primary, DefaultRowHeight: rowHeight, SchemaVersion: 1, Revision: 1, NextSeq: 1, slots: map[string]int{}, CreatedAt: now, UpdatedAt: now}
	if err = a.Authorize(t, "schema"); err != nil {
		return TableSummary{}, err
	}
	p := TableColumn{ID: primary, Name: "Title", Type: "primary_text", ESSlot: "txt_0", Unique: true}
	if in.PrimaryColumnName != "" {
		p.Name = in.PrimaryColumnName
	}
	columns := in.Columns
	for i, column := range columns {
		if column.Type != nil && *column.Type == "primary_text" {
			if err := updateTableColumn(&t, &p, column); err != nil {
				return TableSummary{}, err
			}
			columns = append(columns[:i:i], columns[i+1:]...)
			break
		}
	}
	if err = updateTableColumn(&t, &p, TableColumnInput{}); err != nil {
		return TableSummary{}, err
	}
	t.Columns = []TableColumn{p}
	for i, input := range columns {
		newCol, err := newID("col_")
		if err != nil {
			return TableSummary{}, err
		}
		c := TableColumn{ID: newCol, Ord: i + 1}
		if err = updateTableColumn(&t, &c, input); err != nil {
			return TableSummary{}, err
		}
		if err = checkTableColumnTarget(ctx, tx, a, t, &c); err != nil {
			return TableSummary{}, err
		}
		t.Columns = append(t.Columns, c)
	}
	_, err = tx.Exec(ctx, `INSERT INTO aib_data_tables(id,scope,project_id,owner_id,name,description,primary_col_id,default_row_height,revision,slot_counters,created_at,updated_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$11)`, t.ID, t.Scope, t.ProjectID, t.OwnerID, t.Name, t.Description, t.PrimaryColID, t.DefaultRowHeight, t.Revision, t.slots, now)
	if err != nil {
		return TableSummary{}, err
	}
	for _, c := range t.Columns {
		if err = writeTableColumn(ctx, tx, t.ID, c); err != nil {
			return TableSummary{}, err
		}
	}
	sortTableColumns(&t)
	return t, nil
}

func (d *Store) RemoveDataTable(ctx context.Context, tx pgx.Tx, t TableSummary) error {
	if err := d.ledger.DeleteScope(ctx, tx, t.ID); err != nil {
		return err
	}
	for _, q := range []string{
		"DELETE FROM aib_table_snapshot_chunks WHERE snapshot_id IN (SELECT id FROM aib_table_snapshots WHERE table_id=$1)",
		"DELETE FROM aib_table_snapshots WHERE table_id=$1",
		"DELETE FROM aib_table_shares WHERE table_id=$1",
		"DELETE FROM aib_data_unique_keys WHERE table_id=$1",
		"DELETE FROM aib_data_relations WHERE src_table=$1 OR dst_table=$1",
		"DELETE FROM aib_data_rows WHERE table_id=$1",
		"DELETE FROM aib_data_columns WHERE table_id=$1",
		"DELETE FROM aib_data_tables WHERE id=$1",
	} {
		if _, err := tx.Exec(ctx, q, t.ID); err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx, "INSERT INTO aib_data_outbox(table_id,row_id,revision,op) VALUES($1,'',$2,'delete')", t.ID, t.Revision)
	return err
}
