package agentplatform

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type TableShare struct {
	ID             string     `json:"id"`
	TableID        string     `json:"tableId"`
	OwnerID        string     `json:"ownerId,omitempty"`
	Mode           string     `json:"mode"`
	Audience       string     `json:"audience,omitempty"`
	MemberIDs      []string   `json:"memberIds,omitempty"`
	ContentMode    string     `json:"contentMode"`
	SnapshotID     string     `json:"snapshotId,omitempty"`
	Permission     string     `json:"permission"`
	ShareToken     string     `json:"shareToken,omitempty"`
	Permanent      bool       `json:"permanent"`
	ExpiresAt      *time.Time `json:"expiresAt,omitempty"`
	UnlimitedViews bool       `json:"unlimitedViews"`
	MaxViews       int64      `json:"maxViews"`
	ViewCount      int64      `json:"viewCount"`
	RevokedAt      *time.Time `json:"revokedAt,omitempty"`
	CreatedAt      time.Time  `json:"createdAt"`
	sealed         string
}

type tableShareInput struct {
	Mode             string   `json:"mode"`
	Scope            string   `json:"scope,omitempty"`
	Audience         string   `json:"audience,omitempty"`
	MemberIDs        []string `json:"memberIds,omitempty"`
	ContentMode      string   `json:"contentMode"`
	SnapshotID       string   `json:"snapshotId,omitempty"`
	Permission       string   `json:"permission"`
	Permanent        bool     `json:"permanent,omitempty"`
	ExpiresInSeconds int      `json:"expiresInSeconds,omitempty"`
	UnlimitedViews   bool     `json:"unlimitedViews,omitempty"`
	MaxViews         int64    `json:"maxViews,omitempty"`
}

const tableShareFields = "id,table_id,owner_id,mode,audience,member_ids,content_mode,snapshot_id,permission,sealed_token,permanent,expires_at,unlimited_views,max_views,view_count,revoked_at,created_at"

func scanTableShare(row pgx.Row) (s TableShare, err error) {
	err = row.Scan(&s.ID, &s.TableID, &s.OwnerID, &s.Mode, &s.Audience, &s.MemberIDs, &s.ContentMode, &s.SnapshotID, &s.Permission, &s.sealed,
		&s.Permanent, &s.ExpiresAt, &s.UnlimitedViews, &s.MaxViews, &s.ViewCount, &s.RevokedAt, &s.CreatedAt)
	return
}

func (share TableShare) available(now time.Time) bool {
	return share.RevokedAt == nil && (share.Permanent || share.ExpiresAt != nil && share.ExpiresAt.After(now))
}

func (share TableShare) includes(user string) bool {
	return share.Audience == "all" || slices.Contains(share.MemberIDs, user)
}

func (s *Server) createTableShare(ctx context.Context, a tableActor, table TableSummary, in tableShareInput) (int, any, error) {
	members := map[string]bool{}
	s.store.mu.Lock()
	a.roles = tableProjectRoles(&s.store.state, a.userID)
	for _, id := range in.MemberIDs {
		members[id] = projectRole(&s.store.state, id, table.ProjectID) != ""
	}
	s.store.mu.Unlock()
	return s.tables.mutate(ctx, table.ID, a, "share", func(tx pgx.Tx, t *TableSummary) (int, any, error) {
		if in.Mode == "" {
			in.Mode = in.Scope
		}
		if in.Mode != "project" && in.Mode != "public" {
			return 0, nil, invalid("Share mode must be project or public.")
		}
		if in.ContentMode != "live" && in.ContentMode != "snapshot" {
			return 0, nil, invalid("contentMode must be live or snapshot.")
		}
		if in.Permission != "read" && (in.Permission != "write" || in.ContentMode != "live") {
			return 0, nil, invalid("Snapshots are read-only. Live shares accept read or write.")
		}
		if in.UnlimitedViews && in.MaxViews != 0 || !in.UnlimitedViews && in.MaxViews < 1 {
			return 0, nil, invalid("Set unlimitedViews or a positive maxViews.")
		}
		if in.ContentMode == "snapshot" {
			var exists bool
			if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT FROM aib_table_snapshots WHERE id=$1 AND table_id=$2)", in.SnapshotID, t.ID).Scan(&exists); err != nil {
				return 0, nil, err
			}
			if !exists {
				return 0, nil, invalid("Select a snapshot of this table.")
			}
		} else if in.SnapshotID != "" {
			return 0, nil, invalid("A live share cannot point to a snapshot.")
		}
		if in.MemberIDs == nil {
			in.MemberIDs = []string{}
		}
		if in.Mode == "project" {
			if t.ProjectID == "" {
				return 0, nil, invalid("A project share requires a project table.")
			}
			if in.Audience == "" {
				in.Audience = "all"
			}
			if in.Audience != "all" && in.Audience != "members" || in.Audience == "members" && len(in.MemberIDs) == 0 || in.Audience == "all" && len(in.MemberIDs) > 0 {
				return 0, nil, invalid("Use audience all or select members of the project.")
			}
			seen := map[string]bool{}
			for _, member := range in.MemberIDs {
				if seen[member] || !members[member] {
					return 0, nil, invalid("Select distinct current project members.")
				}
				seen[member] = true
			}
		} else if len(in.MemberIDs) > 0 || in.Audience != "" {
			return 0, nil, invalid("Audience selection is only available for project shares.")
		}
		now := s.now().UTC()
		expiry, err := shareExpiry(now, in.Permanent, in.ExpiresInSeconds)
		if err != nil {
			return 0, nil, err
		}
		shareID, err := newID("tshare_")
		if err != nil {
			return 0, nil, err
		}
		share := TableShare{ID: shareID, TableID: t.ID, OwnerID: a.userID, Mode: in.Mode, Audience: in.Audience, MemberIDs: in.MemberIDs, ContentMode: in.ContentMode,
			SnapshotID: in.SnapshotID, Permission: in.Permission, Permanent: in.Permanent, ExpiresAt: expiry, UnlimitedViews: in.UnlimitedViews, MaxViews: in.MaxViews, CreatedAt: now}
		var tokenHash string
		if in.Mode == "public" {
			share.ShareToken, err = newID("tsharetok_")
			if err != nil {
				return 0, nil, err
			}
			sealed, err := s.store.seal([]byte(share.ShareToken))
			if err != nil {
				return 0, nil, err
			}
			share.sealed = base64.RawStdEncoding.EncodeToString(sealed)
			tokenHash = digest([]byte(share.ShareToken))
		}
		_, err = tx.Exec(ctx, `INSERT INTO aib_table_shares (id,table_id,owner_id,mode,audience,member_ids,content_mode,snapshot_id,permission,token_hash,sealed_token,
			permanent,expires_at,unlimited_views,max_views,created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`,
			share.ID, share.TableID, share.OwnerID, share.Mode, share.Audience, share.MemberIDs, share.ContentMode, share.SnapshotID, share.Permission, tokenHash, share.sealed,
			share.Permanent, share.ExpiresAt, share.UnlimitedViews, share.MaxViews, share.CreatedAt)
		return 201, map[string]any{"share": share, "revision": t.Revision}, err
	})
}

func (s *Server) listTableShares(ctx context.Context, t TableSummary) (any, error) {
	pgRows, err := s.tables.pg.Query(ctx, "SELECT "+tableShareFields+" FROM aib_table_shares WHERE table_id=$1 ORDER BY created_at DESC,id", t.ID)
	if err != nil {
		return nil, err
	}
	shares, err := pgx.CollectRows(pgRows, func(r pgx.CollectableRow) (TableShare, error) { return scanTableShare(r) })
	if err != nil {
		return nil, err
	}
	for i := range shares {
		share := &shares[i]
		if share.sealed != "" && share.RevokedAt == nil {
			sealed, err := base64.RawStdEncoding.DecodeString(share.sealed)
			if err != nil {
				return nil, err
			}
			raw, err := s.store.unseal(sealed)
			if err != nil {
				return nil, err
			}
			share.ShareToken = string(raw)
		}
	}
	return map[string]any{"shares": shares}, nil
}

func (s *Server) revokeTableShare(ctx context.Context, a tableActor, t, shareID string) (int, any, error) {
	return s.tables.mutate(ctx, t, a, "share", func(tx pgx.Tx, table *TableSummary) (int, any, error) {
		row := tx.QueryRow(ctx, "UPDATE aib_table_shares SET revoked_at=COALESCE(revoked_at,$3),sealed_token='' WHERE table_id=$1 AND id=$2 RETURNING "+tableShareFields, t, shareID, s.now().UTC())
		share, err := scanTableShare(row)
		if errors.Is(err, pgx.ErrNoRows) {
			err = missing()
		}
		if err == nil {
			table.collabNotice = &tableMutationNotice{RevokedShare: shareID}
		}
		return 200, map[string]any{"share": share, "revision": table.Revision}, err
	})
}

func (d *tableStore) checkTableShareActive(ctx context.Context, tx pgx.Tx, share TableShare) error {
	var valid bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM aib_table_shares WHERE id=$1 AND table_id=$2
		AND revoked_at IS NULL AND (permanent OR expires_at>$3))`, share.ID, share.TableID, d.now().UTC()).Scan(&valid)
	if err != nil {
		return err
	}
	if !valid {
		return shareExpired()
	}
	return nil
}

func (s *Server) countTableView(ctx context.Context, share TableShare) (TableShare, error) {
	tx, err := s.tables.pg.Begin(ctx)
	if err != nil {
		return TableShare{}, err
	}
	defer tx.Rollback(ctx)
	accepted, err := scanTableShare(tx.QueryRow(ctx, `UPDATE aib_table_shares SET view_count=view_count+1
		WHERE table_id=$1 AND id=$2 AND revoked_at IS NULL AND (permanent OR expires_at>$3)
		AND (unlimited_views OR view_count<max_views) RETURNING `+tableShareFields, share.TableID, share.ID, s.now().UTC()))
	if errors.Is(err, pgx.ErrNoRows) {
		return TableShare{}, shareExpired()
	}
	if err != nil {
		return TableShare{}, err
	}
	return accepted, tx.Commit(ctx)
}

func (s *Server) validateTableView(share TableShare, token, viewer string) bool {
	payload, sig, ok := strings.Cut(token, ".")
	prefix, _, identified := strings.Cut(payload, ":")
	return ok && identified && prefix == share.ID && hmac.Equal([]byte(sig), []byte(s.shareViewSignature(payload, share.TableID, viewer)))
}

func tableViewRequired() error {
	return problem(428, "SHARE_OPEN_REQUIRED", "Open the table share to obtain a valid viewToken.")
}

func (s *Server) openProjectTableShare(ctx context.Context, a tableActor, t TableSummary, id string) (any, error) {
	if t.ProjectID == "" || a.roles[t.ProjectID] == "" {
		return nil, shareExpired()
	}
	q := `SELECT ` + tableShareFields + ` FROM aib_table_shares
		WHERE table_id=$1 AND mode='project' AND (audience='all' OR $2=ANY(member_ids)) AND ($3='' OR id=$3)
		AND revoked_at IS NULL AND (permanent OR expires_at>$4) AND (unlimited_views OR view_count<max_views)
		ORDER BY created_at DESC,id LIMIT 1`
	share, err := scanTableShare(s.tables.pg.QueryRow(ctx, q, t.ID, a.userID, id, s.now().UTC()))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, shareExpired()
	}
	if err != nil {
		return nil, err
	}
	share, err = s.countTableView(ctx, share)
	if err != nil {
		return nil, err
	}
	return map[string]any{"share": share, "viewToken": s.signShareView(share.ID, t.ID, "user:"+a.userID)}, nil
}

func (s *Server) projectTableView(ctx context.Context, a *tableActor, t TableSummary, token string, require bool) error {
	if token == "" {
		if !require || t.ProjectID == "" || manageable(a.roles[t.ProjectID]) {
			return nil
		}
		var restricted bool
		err := s.tables.pg.QueryRow(ctx, `SELECT EXISTS(SELECT FROM aib_table_shares WHERE table_id=$1 AND mode='project'
			AND (audience='all' OR $2=ANY(member_ids)) AND revoked_at IS NULL AND (permanent OR expires_at>$3)
			AND (NOT unlimited_views OR content_mode='snapshot'))`, t.ID, a.userID, s.now().UTC()).Scan(&restricted)
		if err != nil {
			return err
		}
		if restricted {
			return tableViewRequired()
		}
		return nil
	}
	id, _, ok := strings.Cut(token, ":")
	if !ok || !tableIDs([]string{id}, "tshare_") {
		return tableViewRequired()
	}
	share, err := scanTableShare(s.tables.pg.QueryRow(ctx, "SELECT "+tableShareFields+" FROM aib_table_shares WHERE table_id=$1 AND id=$2 AND mode='project'", t.ID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return tableViewRequired()
	}
	if err != nil {
		return err
	}
	if !share.available(s.now()) || a.roles[t.ProjectID] == "" || !share.includes(a.userID) || !s.validateTableView(share, token, "user:"+a.userID) {
		return tableViewRequired()
	}
	a.share = &share
	return nil
}

type publicTableInput struct {
	VisitorID   string `json:"visitorId"`
	VisitorName string `json:"visitorName,omitempty"`
	ViewToken   string `json:"viewToken,omitempty"`
}

func splitPublicTableInput(raw []byte) (publicTableInput, []byte, error) {
	var input publicTableInput
	var fields map[string]json.RawMessage
	if err := decodeBody(raw, &fields); err != nil {
		return input, nil, err
	}
	keys := map[string]*string{"visitorId": &input.VisitorID, "visitorName": &input.VisitorName, "viewToken": &input.ViewToken}
	for key, destination := range keys {
		if value, ok := fields[key]; ok {
			if json.Unmarshal(value, destination) != nil {
				return input, nil, invalid("Use string visitorId, visitorName and viewToken.")
			}
			delete(fields, key)
		}
	}
	if !safeID(input.VisitorID) || !bounded(input.VisitorName, 128) {
		return input, nil, invalid("Provide a safe visitorId and an optional visitorName.")
	}
	rest, err := json.Marshal(fields)
	return input, rest, err
}

func (s *Server) handlePublicTable(w http.ResponseWriter, r *http.Request, action string) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	if s.tables == nil {
		writeError(w, tablesUnconfigured())
		return
	}
	if r.Header.Get("Origin") != "" {
		if err := s.browserRequest(r, true); err != nil {
			writeError(w, err)
			return
		}
	}
	raw, err := readTableBody(w, r)
	if err != nil {
		writeError(w, err)
		return
	}
	input, body, err := splitPublicTableInput(raw)
	if err != nil {
		writeError(w, err)
		return
	}
	secret := r.PathValue("token")
	if !tableIDs([]string{secret}, "tsharetok_") {
		writeError(w, shareExpired())
		return
	}
	ctx := r.Context()
	q := "SELECT " + tableShareFields + " FROM aib_table_shares WHERE token_hash=$1 AND token_hash<>'' AND mode='public'"
	share, err := scanTableShare(s.tables.pg.QueryRow(ctx, q, digest([]byte(secret))))
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !share.available(s.now()) {
		writeError(w, shareExpired())
		return
	}
	if err != nil {
		writeError(w, tableDBError(err))
		return
	}
	viewer := "public:" + input.VisitorID
	a := tableActor{userID: viewer, share: &share}
	if action != "open" {
		token := input.ViewToken
		if header := r.Header.Get("X-Share-View-Token"); header != "" {
			token = header
		}
		if !s.validateTableView(share, token, viewer) {
			writeError(w, tableViewRequired())
			return
		}
	}
	needCols := action == "query" || action == "open" && share.ContentMode == "live"
	t, err := s.tables.cachedTable(ctx, share.TableID, needCols)
	if err != nil {
		writeError(w, tableDBError(err))
		return
	}
	var result any
	status := 200
	switch action {
	case "open":
		var focus tablePresenceInput
		if err = decodeBody(body, &focus); err != nil {
			break
		}
		share, err = s.countTableView(ctx, share)
		if err != nil {
			break
		}
		if share.ContentMode == "snapshot" {
			_, t, err = loadTableSnapshot(ctx, s.tables.pg, t.ID, share.SnapshotID)
		} else {
			t.Columns, err = s.tables.safeTableColumns(ctx, s.tables.pg, a, t)
		}
		if err != nil {
			break
		}
		share.OwnerID, t.OwnerID, t.ProjectID = "", "", ""
		result = map[string]any{"table": t, "share": share, "viewToken": s.signShareView(share.ID, t.ID, viewer), "permissions": a.permissions(t)}
	case "query":
		var q tableQuery
		if err = decodeBody(body, &q); err != nil {
			break
		}
		var page tablePage
		page, err = s.tables.queryTable(ctx, a, t, q)
		for i := range page.Rows {
			page.Rows[i].UpdatedBy, page.Rows[i].ClaimedBy, page.Rows[i].LeaseUntil = "", "", nil
		}
		result = page
	case "presence":
		var focus tablePresenceInput
		if err = decodeBody(body, &focus); err != nil {
			break
		}
		roomID := t.ID
		permLabel := "read"
		if share.ContentMode == "snapshot" {
			roomID = "snapshot:" + share.ID
		} else if share.Permission == "write" {
			permLabel = "write"
		}
		result, err = s.tables.tableViewers(roomID, t.ID, viewer, input.VisitorName, permLabel, true, true, &focus, s.now())
	default:
		var rows tableRowsInput
		rows, err = decodeTableRowsInput(body)
		if err != nil {
			break
		}
		if action == "append" {
			rows.appendKey, err = readTableAppendKey(r, raw)
			if err != nil {
				break
			}
		}
		status, result, err = s.tables.writeRows(ctx, a, t.ID, action, rows)
	}
	writeTableResult(w, status, result, err)
}

type tablePresenceInput struct {
	TabID            string          `json:"tabId,omitempty"`
	Leave            bool            `json:"leave,omitempty"`
	FocusRowID       string          `json:"focusRowId,omitempty"`
	FocusColID       string          `json:"focusColId,omitempty"`
	Editing          bool            `json:"editing,omitempty"`
	ViewportFirstRow *int64          `json:"viewportFirstRow,omitempty"`
	Cursor           *TableCursorPos `json:"cursor,omitempty"`
}

type tablePresence struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Permission string `json:"permission,omitempty"`
	IsPublic   bool   `json:"isPublic,omitempty"`
	tablePresenceInput
	SeenAt  time.Time `json:"seenAt"`
	actorID string
}

func (d *tableStore) tableViewers(partition, tableID, actor, name, permission string, isPublic, forPublic bool, focus *tablePresenceInput, now time.Time) (any, error) {
	if err := validateTablePresenceInput(focus); err != nil {
		return nil, err
	}
	if focus != nil {
		d.presenceMu.Lock()
		key := actor
		if focus.TabID != "" {
			key = actor + "#" + focus.TabID
		}
		if focus.Leave {
			if d.presence[partition] != nil {
				delete(d.presence[partition], key)
				if len(d.presence[partition]) == 0 {
					delete(d.presence, partition)
				}
			}
		} else {
			if d.presence[partition] == nil {
				d.presence[partition] = map[string]tablePresence{}
			}
			displayName := strings.TrimSpace(name)
			if displayName == "" {
				displayName = actor
			}
			stored := *focus
			stored.TabID = ""
			stored.Leave = false
			d.presence[partition][key] = tablePresence{
				ID:                 actor,
				Name:               displayName,
				Permission:         permission,
				IsPublic:           isPublic,
				tablePresenceInput: stored,
				SeenAt:             now,
				actorID:            actor,
			}
		}
		d.presenceMu.Unlock()
		d.broadcastRoomPresence(partition, tableID)
	}
	viewers := d.snapshotRoomViewers(partition, tableID, forPublic, now)
	return map[string]any{"viewers": viewers}, nil
}

func cellValueContainsAsset(v any, assetID string) bool {
	switch typed := v.(type) {
	case string:
		return strings.TrimSpace(typed) == assetID
	case []any:
		for _, item := range typed {
			switch elem := item.(type) {
			case string:
				if strings.TrimSpace(elem) == assetID {
					return true
				}
			case map[string]any:
				if id, ok := elem["id"].(string); ok && strings.TrimSpace(id) == assetID {
					return true
				}
			}
		}
	case []string:
		for _, item := range typed {
			if strings.TrimSpace(item) == assetID {
				return true
			}
		}
	}
	return false
}

func rowCellsContainAsset(cells map[string]any, columns []TableColumn, assetID string) bool {
	if len(cells) == 0 {
		return false
	}
	for _, col := range columns {
		if col.Type != "image" && col.Type != "attachment" {
			continue
		}
		if cellValueContainsAsset(cells[col.ID], assetID) {
			return true
		}
	}
	return false
}

func snapshotRowContainsAsset(ctx context.Context, db tableDB, tableID, snapshotID, rowID, assetID string) (bool, error) {
	_, schema, err := loadTableSnapshot(ctx, db, tableID, snapshotID)
	if err != nil {
		return false, err
	}
	rows, err := db.Query(ctx, "SELECT gzip_rows FROM aib_table_snapshot_chunks WHERE snapshot_id=$1 ORDER BY chunk_seq", snapshotID)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		if err = rows.Scan(&raw); err != nil {
			return false, err
		}
		zipped, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return false, err
		}
		var chunkRows []TableRow
		dec := json.NewDecoder(zipped)
		dec.UseNumber()
		err = dec.Decode(&chunkRows)
		_ = zipped.Close()
		if err != nil {
			return false, err
		}
		for i := range chunkRows {
			if chunkRows[i].ID == rowID {
				return rowCellsContainAsset(chunkRows[i].Cells, schema.Columns, assetID), nil
			}
		}
	}
	return false, rows.Err()
}

func (s *Server) handlePublicTableAsset(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	if s.tables == nil {
		writeError(w, tablesUnconfigured())
		return
	}
	secret := r.PathValue("token")
	assetID := r.PathValue("assetId")
	query := r.URL.Query()
	visitorID := query.Get("visitorId")
	viewToken := query.Get("viewToken")
	rowID := query.Get("rowId")
	if !tableIDs([]string{secret}, "tsharetok_") || !tableIDs([]string{assetID}, "asset_") || !tableIDs([]string{rowID}, "row_") || !safeID(visitorID) {
		writeError(w, missing())
		return
	}
	ctx := r.Context()
	q := "SELECT " + tableShareFields + " FROM aib_table_shares WHERE token_hash=$1 AND token_hash<>'' AND mode='public'"
	share, err := scanTableShare(s.tables.pg.QueryRow(ctx, q, digest([]byte(secret))))
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !share.available(s.now()) {
		writeError(w, shareExpired())
		return
	}
	if err != nil {
		writeError(w, tableDBError(err))
		return
	}
	if !s.validateTableView(share, viewToken, "public:"+visitorID) {
		writeError(w, tableViewRequired())
		return
	}
	var allowed bool
	if share.ContentMode == "snapshot" {
		allowed, err = snapshotRowContainsAsset(ctx, s.tables.pg, share.TableID, share.SnapshotID, rowID, assetID)
		if err != nil {
			writeError(w, tableDBError(err))
			return
		}
	} else {
		cols, colErr := loadTableColumns(ctx, s.tables.pg, share.TableID)
		if colErr != nil {
			writeError(w, tableDBError(colErr))
			return
		}
		var rawCells []byte
		rowErr := s.tables.pg.QueryRow(ctx, "SELECT cells FROM aib_data_rows WHERE table_id=$1 AND row_id=$2", share.TableID, rowID).Scan(&rawCells)
		if errors.Is(rowErr, pgx.ErrNoRows) {
			writeError(w, missing())
			return
		}
		if rowErr != nil {
			writeError(w, tableDBError(rowErr))
			return
		}
		var cells map[string]any
		if err := json.Unmarshal(rawCells, &cells); err == nil {
			allowed = rowCellsContainAsset(cells, cols, assetID)
		}
	}
	if !allowed {
		writeError(w, missing())
		return
	}
	s.writeAttachment(w, assetID, query.Get("preview") == "1")
}
