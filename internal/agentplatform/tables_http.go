package agentplatform

import (
	"compress/gzip"
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

func tablesUnconfigured() error {
	return problem(503, "DATA_STORE_UNCONFIGURED", "Configure PostgreSQL and Elasticsearch to enable tables.")
}

func (s *Server) tableRoutes() {
	patterns := map[string]string{
		"GET /api/v1/tables": "list", "POST /api/v1/tables": "create",
		"GET /api/v1/tables/{id}": "schema", "POST /api/v1/tables/{id}": "update",
		"POST /api/v1/tables/{id}/delete":                  "delete-table",
		"POST /api/v1/tables/{id}/columns":                 "column",
		"POST /api/v1/tables/{id}/columns/{colId}":         "column",
		"POST /api/v1/tables/{id}/columns/{colId}/delete":  "drop-column",
		"POST /api/v1/tables/{id}/query":                   "query",
		"GET /api/v1/tables/{id}/rows/{rowId}":             "get-row",
		"GET /api/v1/tables/{id}/shares":                   "list-shares",
		"POST /api/v1/tables/{id}/shares":                  "create-share",
		"POST /api/v1/tables/{id}/shares/{shareId}/revoke": "revoke-share",
		"POST /api/v1/tables/{id}/open-share":              "open-share",
		"GET /api/v1/tables/{id}/snapshots":                "list-snapshots",
		"POST /api/v1/tables/{id}/snapshots":               "create-snapshot",
		"GET /api/v1/tables/{id}/presence":                 "presence",
		"POST /api/v1/tables/{id}/presence":                "presence",
	}
	for _, action := range []string{"append", "upsert", "patch", "delete", "claim", "release"} {
		patterns["POST /api/v1/tables/{id}/rows/"+action] = action
	}
	for pattern, action := range patterns {
		s.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) { s.handleTable(w, r, action) })
	}
	for _, action := range []string{"open", "query", "rows/append", "rows/patch", "presence"} {
		s.mux.HandleFunc("POST /api/v1/public-table-shares/{token}/"+action, func(w http.ResponseWriter, r *http.Request) {
			s.handlePublicTable(w, r, strings.TrimPrefix(action, "rows/"))
		})
	}
	s.mux.HandleFunc("GET /api/v1/tables/{id}/collab", s.handleTableCollabWS)
	s.mux.HandleFunc("GET /api/v1/public-table-shares/{token}/collab", s.handlePublicTableCollabWS)
	s.mux.HandleFunc("GET /api/v1/public-table-shares/{token}/assets/{assetId}", s.handlePublicTableAsset)
}

func readTableBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	if r.Method != "POST" {
		return nil, nil
	}
	if value := r.Header.Get("Content-Type"); value != "" {
		media, _, err := mime.ParseMediaType(value)
		if err != nil || media != "application/json" {
			return nil, problem(415, "UNSUPPORTED_MEDIA_TYPE", "Send an application/json request body.")
		}
	}
	return readEncodedTableBody(w, r, 64<<20)
}

func readEncodedTableBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	if r.ContentLength > limit {
		return nil, tableBodyTooLarge()
	}
	if len(r.Header.Values("Content-Encoding")) > 1 {
		return nil, problem(415, "UNSUPPORTED_CONTENT_ENCODING", "Use identity or gzip content encoding.")
	}
	var reader io.Reader = http.MaxBytesReader(w, r.Body, limit)
	switch strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding"))) {
	case "", "identity":
	case "gzip":
		gz, err := gzip.NewReader(reader)
		if err != nil {
			return nil, tableBodyReadError(err)
		}
		defer gz.Close()
		reader = io.LimitReader(gz, limit+1)
	default:
		return nil, problem(415, "UNSUPPORTED_CONTENT_ENCODING", "Use identity or gzip content encoding.")
	}
	raw, err := io.ReadAll(reader)
	if int64(len(raw)) > limit {
		return nil, tableBodyTooLarge()
	}
	if err != nil {
		return nil, tableBodyReadError(err)
	}
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	return raw, nil
}

func tableBodyTooLarge() error {
	return problem(413, "BODY_TOO_LARGE", "The table request exceeds 64 MiB.")
}

func tableBodyReadError(err error) error {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return tableBodyTooLarge()
	}
	return invalid("Unable to read the table request body.")
}

func readTableAppendKey(r *http.Request, raw []byte) (*tableAppendKey, error) {
	values := r.Header.Values("Idempotency-Key")
	if len(values) == 0 {
		return nil, nil
	}
	if len(values) != 1 || len(values[0]) < 1 || len(values[0]) > 128 ||
		strings.IndexFunc(values[0], func(c rune) bool { return c < 0x21 || c > 0x7e }) >= 0 {
		return nil, invalid("Provide one Idempotency-Key of 1 to 128 visible ASCII characters.")
	}
	return &tableAppendKey{values[0], digest(raw)}, nil
}

func writeTableResult(w http.ResponseWriter, status int, result any, err error) {
	if err != nil {
		writeError(w, tableDBError(err))
		return
	}
	writeJSON(w, status, result)
}

func (s *Server) newTableActor(r *http.Request) (tableActor, error) {
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	st := &s.store.state
	a, err := s.scopedModuleIdentity(st, r, "tables")
	if err != nil {
		return tableActor{}, err
	}
	return tableActor{userID: a.userID, runtimeProject: a.project, token: a.token, session: a.session, roles: tableProjectRoles(st, a.userID)}, nil
}

func tableProjectRoles(st *state, user string) map[string]string {
	roles := map[string]string{}
	for id, record := range st.Projects {
		if role := record.Members[user].Role; role != "" {
			roles[id] = role
		}
	}
	return roles
}

func (s *Server) handleTable(w http.ResponseWriter, r *http.Request, action string) {
	if s.tables == nil {
		writeError(w, tablesUnconfigured())
		return
	}
	a, err := s.newTableActor(r)
	if err != nil {
		writeError(w, err)
		return
	}
	raw, err := readTableBody(w, r)
	if err != nil {
		writeError(w, err)
		return
	}
	ctx := r.Context()
	if action == "list" {
		result, err := s.tables.listTables(ctx, a, r.URL.Query().Get("scope"), r.URL.Query().Get("projectId"))
		writeTableResult(w, 200, result, err)
		return
	}
	if action == "create" {
		var input tableCreateInput
		if err := decodeBody(raw, &input); err != nil {
			writeError(w, err)
			return
		}
		id, err := newID("tbl_")
		if err != nil {
			writeTableResult(w, 0, nil, err)
			return
		}
		result, err := s.tables.createTable(ctx, a, id, input)
		s.publishTableActivity(ctx, a, TableSummary{}, action, "", result, err)
		writeTableResult(w, 201, result, err)
		return
	}
	id := r.PathValue("id")
	if !tableIDs([]string{id}, "tbl_") {
		writeError(w, missing())
		return
	}
	needCols := action == "schema" || action == "query" || action == "get-row" || a.session != nil && action == "delete-table"
	t, err := s.tables.cachedTable(ctx, id, needCols)
	if err != nil {
		writeTableResult(w, 0, nil, err)
		return
	}
	if err = a.authorize(t, "read"); err != nil {
		writeError(w, err)
		return
	}
	protected := action == "query" || action == "get-row" || action == "append" || action == "upsert" || action == "patch" || action == "delete" || action == "claim" || action == "release" || action == "presence"
	if err = s.projectTableView(ctx, &a, t, r.Header.Get("X-Share-View-Token"), protected); err != nil {
		writeTableResult(w, 0, nil, err)
		return
	}
	if action == "create-snapshot" || action == "delete-table" || action == "column" || action == "drop-column" || action == "append" || action == "upsert" {
		// Large snapshots, schema changes, and bulk row imports may outlive the common
		// HTTP write deadline. Client cancellation still cancels the PostgreSQL transaction.
		if err := http.NewResponseController(w).SetWriteDeadline(time.Time{}); err != nil && !errors.Is(err, http.ErrNotSupported) {
			writeTableResult(w, 0, nil, err)
			return
		}
	}
	status, result, err := s.dispatchTable(ctx, r, a, t, raw, action)
	if receipt, ok := result.(tableAppendResult); !ok || !receipt.replayed {
		s.publishTableActivity(ctx, a, t, action, r.PathValue("colId"), result, err)
	}
	writeTableResult(w, status, result, err)
}

func (s *Server) dispatchTable(ctx context.Context, r *http.Request, a tableActor, t TableSummary, raw []byte, action string) (int, any, error) {
	d := s.tables
	id := t.ID
	switch action {
	case "schema", "query", "get-row":
		var err error
		switch action {
		case "schema":
			if a.share != nil && a.share.ContentMode == "snapshot" {
				_, t, err = loadTableSnapshot(ctx, d.pg, id, a.share.SnapshotID)
			} else {
				t.Columns, err = d.safeTableColumns(ctx, d.pg, a, t)
			}
			return 200, map[string]any{"table": t, "permissions": a.permissions(t)}, err
		case "query":
			var q tableQuery
			if err = decodeBody(raw, &q); err != nil {
				return 0, nil, err
			}
			result, err := d.queryTable(ctx, a, t, q)
			return 200, result, err
		default:
			if a.share != nil && a.share.ContentMode == "snapshot" {
				return 0, nil, invalid("Read snapshot rows through query.")
			}
			rowID := r.PathValue("rowId")
			if !tableIDs([]string{rowID}, "row_") {
				return 0, nil, missing()
			}
			relLimit := drawerRelationPreviewLimit
			if rawLim := r.URL.Query().Get("relLimit"); rawLim != "" {
				if parsed, pErr := strconv.Atoi(rawLim); pErr == nil && parsed >= 1 && parsed <= 500 {
					relLimit = parsed
				}
			}
			relOffset := 0
			if rawOff := r.URL.Query().Get("relOffset"); rawOff != "" {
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
				links         map[string]map[string][]tableLink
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
				rows, rowsErr = fetchTableRowsProjected(ctx, d.pg, id, []string{rowID}, storedColIDs)
			}()
			go func() {
				defer wg.Done()
				backlinks, backlinkTotal, backlinksErr = d.tableBacklinks(ctx, d.pg, a, id, rowID)
			}()
			if len(neededRelColIDs) > 0 {
				wg.Add(2)
				go func() {
					defer wg.Done()
					targets, targetsErr = d.visibleTableTargets(ctx, d.pg, a, t)
				}()
				go func() {
					defer wg.Done()
					links, linkCounts, linksErr = loadTableLinksBounded(ctx, d.pg, id, []string{rowID}, neededRelColIDs, relLimit, relOffset)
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
				if err := d.hydrateTableRowsWithTargetsBounded(ctx, d.pg, t, rows, targets, links, linkCounts, nil); err != nil {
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
		if err := decodeBody(raw, &input); err != nil {
			return 0, nil, err
		}
		return d.mutate(ctx, id, a, "schema", func(tx pgx.Tx, current *TableSummary) (int, any, error) {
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
					idx, err := current.column(colKey)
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
					idx, err := current.column(colKey)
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
			cols, err := d.safeTableColumns(ctx, tx, a, *current)
			if err != nil {
				return 0, nil, err
			}
			out := *current
			out.Columns = cols
			return 200, tableResult(out), nil
		})
	case "delete-table":
		return d.mutate(ctx, id, a, "delete", func(tx pgx.Tx, current *TableSummary) (int, any, error) {
			if err := removeDataTable(ctx, tx, *current); err != nil {
				return 0, nil, err
			}
			return 200, map[string]any{"ok": true, "revision": current.Revision}, nil
		})
	case "column", "drop-column":
		var input tableColumnInput
		if err := decodeBody(raw, &input); err != nil {
			return 0, nil, err
		}
		if action == "drop-column" && a.token != nil && !a.token.AllowDelete {
			return 0, nil, problem(403, "FORBIDDEN", "This token does not grant delete permission.")
		}
		return d.modifyColumn(ctx, a, id, r.PathValue("colId"), input, action == "drop-column")
	case "create-share":
		var input tableShareInput
		if err := decodeBody(raw, &input); err != nil {
			return 0, nil, err
		}
		return s.createTableShare(ctx, a, t, input)
	case "revoke-share":
		return s.revokeTableShare(ctx, a, id, r.PathValue("shareId"))
	case "list-shares":
		if err := a.authorize(t, "share"); err != nil {
			return 0, nil, err
		}
		list, err := s.listTableShares(ctx, t)
		return 200, list, err
	case "open-share":
		var input struct {
			ShareID string `json:"shareId,omitempty"`
		}
		if err := decodeBody(raw, &input); err != nil {
			return 0, nil, err
		}
		result, err := s.openProjectTableShare(ctx, a, t, input.ShareID)
		return 200, result, err
	case "list-snapshots":
		if err := a.authorize(t, "share"); err != nil {
			return 0, nil, err
		}
		list, err := d.listTableSnapshots(ctx, id)
		return 200, list, err
	case "create-snapshot":
		var input struct {
			Name string `json:"name"`
		}
		if err := decodeBody(raw, &input); err != nil {
			return 0, nil, err
		}
		if err := a.authorize(t, "share"); err != nil {
			return 0, nil, err
		}
		result, err := d.createTableSnapshot(ctx, a, id, input.Name, s.now().UTC())
		return 201, map[string]any{"snapshot": result, "revision": result.revision}, err
	case "presence":
		var focus *tablePresenceInput
		if r.Method == "POST" {
			focus = &tablePresenceInput{}
			if err := decodeBody(raw, focus); err != nil {
				return 0, nil, err
			}
		}
		permLabel := "read"
		if a.permissions(t).CanWriteRows {
			permLabel = "write"
		}
		roomID := id
		if a.share != nil && a.share.ContentMode == "snapshot" {
			roomID = "snapshot:" + a.share.ID
		}
		s.store.mu.Lock()
		viewer := authenticatedViewer(&s.store.state, a.userID, permLabel)
		s.store.mu.Unlock()
		result, err := d.tableViewers(roomID, id, a.userID, viewer.Name, permLabel, false, false, focus, s.now())
		return 200, result, err
	default:
		input, err := decodeTableRowsInput(raw)
		if err != nil {
			return 0, nil, err
		}
		if action == "append" {
			input.appendKey, err = readTableAppendKey(r, raw)
			if err != nil {
				return 0, nil, err
			}
		}
		return d.writeRows(ctx, a, id, action, input)
	}
}

type tableCreateInput struct {
	Scope             string             `json:"scope,omitempty"`
	ProjectID         string             `json:"projectId,omitempty"`
	Name              string             `json:"name"`
	Description       string             `json:"description,omitempty"`
	PrimaryColumnName string             `json:"primaryColumnName,omitempty"`
	DefaultRowHeight  *int               `json:"defaultRowHeight,omitempty"`
	Columns           []tableColumnInput `json:"columns,omitempty"`
}

func validateTableScope(scope, project string) (string, error) {
	if scope == "" {
		scope = "personal"
		if project != "" {
			scope = "project"
		}
	}
	if scope == "personal" && project == "" || scope == "project" && safeID(project) {
		return scope, nil
	}
	return "", invalid("Use personal scope, or project scope with a projectId.")
}

func tableResult(t TableSummary) map[string]any {
	return map[string]any{"table": t, "revision": t.Revision}
}

func (d *tableStore) listTables(ctx context.Context, a tableActor, scope, projectID string) (any, error) {
	scope, err := validateTableScope(scope, projectID)
	if err != nil {
		return nil, err
	}
	if !a.canRead(TableSummary{Scope: scope, ProjectID: projectID, OwnerID: a.userID}) {
		return nil, missing()
	}
	q := "SELECT " + tableFields + " FROM aib_data_tables WHERE scope=$1 AND project_id=$2"
	args := []any{scope, projectID}
	if scope == "personal" {
		q += " AND owner_id=$3"
		args = append(args, a.userID)
	}
	rows, err := d.pg.Query(ctx, q+" ORDER BY updated_at DESC,id", args...)
	if err != nil {
		return nil, err
	}
	tables, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (TableSummary, error) { return scanTable(r) })
	return map[string]any{"tables": tables}, err
}

func (d *tableStore) createTable(ctx context.Context, a tableActor, id string, in tableCreateInput) (any, error) {
	release, err := d.enterTableWrite(ctx, id)
	if err != nil {
		return nil, err
	}
	defer release()
	var table TableSummary
	err = pgx.BeginFunc(ctx, d.pg, func(tx pgx.Tx) error {
		var err error
		table, err = d.createTableTx(ctx, tx, a, id, in)
		return err
	})
	if err != nil {
		return nil, err
	}
	d.putCachedTable(table, true)
	return tableResult(table), nil
}

func (d *tableStore) createTableTx(ctx context.Context, tx pgx.Tx, a tableActor, id string, in tableCreateInput) (TableSummary, error) {
	scope, err := validateTableScope(in.Scope, in.ProjectID)
	if err != nil {
		return TableSummary{}, err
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
	now := d.now().UTC()
	t := TableSummary{ID: id, Scope: scope, ProjectID: in.ProjectID, OwnerID: a.userID, Name: name, Description: in.Description,
		PrimaryColID: primary, DefaultRowHeight: rowHeight, SchemaVersion: 1, Revision: 1, nextSeq: 1, slots: map[string]int{}, CreatedAt: now, UpdatedAt: now}
	if err = a.authorize(t, "schema"); err != nil {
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
	if err = updateTableColumn(&t, &p, tableColumnInput{}); err != nil {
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

func removeDataTable(ctx context.Context, tx pgx.Tx, t TableSummary) error {
	for _, q := range []string{
		"DELETE FROM aib_table_snapshot_chunks WHERE snapshot_id IN (SELECT id FROM aib_table_snapshots WHERE table_id=$1)",
		"DELETE FROM aib_table_snapshots WHERE table_id=$1",
		"DELETE FROM aib_table_shares WHERE table_id=$1",
		"DELETE FROM aib_data_write_receipts WHERE table_id=$1",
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
