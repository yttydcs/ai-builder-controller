package tables

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/ai-builder/controller/internal/pgutil"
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

type TableShareInput struct {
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

const TableShareFields = "id,table_id,owner_id,mode,audience,member_ids,content_mode,snapshot_id,permission,sealed_token,permanent,expires_at,unlimited_views,max_views,view_count,revoked_at,created_at"

func ScanTableShare(row pgx.Row) (s TableShare, err error) {
	err = row.Scan(&s.ID, &s.TableID, &s.OwnerID, &s.Mode, &s.Audience, &s.MemberIDs, &s.ContentMode, &s.SnapshotID, &s.Permission, &s.sealed,
		&s.Permanent, &s.ExpiresAt, &s.UnlimitedViews, &s.MaxViews, &s.ViewCount, &s.RevokedAt, &s.CreatedAt)
	return
}

func (share TableShare) Available(now time.Time) bool {
	return share.RevokedAt == nil && (share.Permanent || share.ExpiresAt != nil && share.ExpiresAt.After(now))
}

func (share TableShare) includes(user string) bool {
	return share.Audience == "all" || slices.Contains(share.MemberIDs, user)
}

func (s *Store) CreateShare(ctx context.Context, a Actor, table TableSummary, in TableShareInput) (int, any, error) {
	roles, members := s.shares.Membership(a.UserID, table.ProjectID, in.MemberIDs)
	a.Roles = roles
	return s.Mutate(ctx, table.ID, a, "share", func(tx pgx.Tx, t *TableSummary) (int, any, error) {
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
		now := s.Now().UTC()
		expiry, err := shareExpiry(now, in.Permanent, in.ExpiresInSeconds)
		if err != nil {
			return 0, nil, err
		}
		shareID, err := newID("tshare_")
		if err != nil {
			return 0, nil, err
		}
		share := TableShare{ID: shareID, TableID: t.ID, OwnerID: a.UserID, Mode: in.Mode, Audience: in.Audience, MemberIDs: in.MemberIDs, ContentMode: in.ContentMode,
			SnapshotID: in.SnapshotID, Permission: in.Permission, Permanent: in.Permanent, ExpiresAt: expiry, UnlimitedViews: in.UnlimitedViews, MaxViews: in.MaxViews, CreatedAt: now}
		var tokenHash string
		if in.Mode == "public" {
			share.ShareToken, err = newID("tsharetok_")
			if err != nil {
				return 0, nil, err
			}
			sealed, err := s.shares.Seal([]byte(share.ShareToken))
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

func (s *Store) ListShares(ctx context.Context, t TableSummary) (any, error) {
	pgRows, err := s.Pg.Query(ctx, "SELECT "+TableShareFields+" FROM aib_table_shares WHERE table_id=$1 ORDER BY created_at DESC,id", t.ID)
	if err != nil {
		return nil, err
	}
	shares, err := pgx.CollectRows(pgRows, func(r pgx.CollectableRow) (TableShare, error) { return ScanTableShare(r) })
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
			raw, err := s.shares.Open(sealed)
			if err != nil {
				return nil, err
			}
			share.ShareToken = string(raw)
		}
	}
	return map[string]any{"shares": shares}, nil
}

func (s *Store) RevokeShare(ctx context.Context, a Actor, t, shareID string) (int, any, error) {
	return s.Mutate(ctx, t, a, "share", func(tx pgx.Tx, table *TableSummary) (int, any, error) {
		row := tx.QueryRow(ctx, "UPDATE aib_table_shares SET revoked_at=COALESCE(revoked_at,$3),sealed_token='' WHERE table_id=$1 AND id=$2 RETURNING "+TableShareFields, t, shareID, s.Now().UTC())
		share, err := ScanTableShare(row)
		if errors.Is(err, pgx.ErrNoRows) {
			err = missing()
		}
		if err == nil {
			table.CollabNotice = &TableMutationNotice{RevokedShare: shareID}
		}
		return 200, map[string]any{"share": share, "revision": table.Revision}, err
	})
}

func (d *Store) checkTableShareActive(ctx context.Context, tx pgx.Tx, share TableShare) error {
	var valid bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM aib_table_shares WHERE id=$1 AND table_id=$2
		AND revoked_at IS NULL AND (permanent OR expires_at>$3))`, share.ID, share.TableID, d.Now().UTC()).Scan(&valid)
	if err != nil {
		return err
	}
	if !valid {
		return shareExpired()
	}
	return nil
}

func (s *Store) CountView(ctx context.Context, share TableShare) (TableShare, error) {
	tx, err := s.Pg.Begin(ctx)
	if err != nil {
		return TableShare{}, err
	}
	defer tx.Rollback(ctx)
	accepted, err := ScanTableShare(tx.QueryRow(ctx, `UPDATE aib_table_shares SET view_count=view_count+1
		WHERE table_id=$1 AND id=$2 AND revoked_at IS NULL AND (permanent OR expires_at>$3)
		AND (unlimited_views OR view_count<max_views) RETURNING `+TableShareFields, share.TableID, share.ID, s.Now().UTC()))
	if errors.Is(err, pgx.ErrNoRows) {
		return TableShare{}, shareExpired()
	}
	if err != nil {
		return TableShare{}, err
	}
	return accepted, tx.Commit(ctx)
}

func (s *Store) ValidateView(share TableShare, Token, viewer string) bool {
	payload, sig, ok := strings.Cut(Token, ".")
	prefix, _, identified := strings.Cut(payload, ":")
	return ok && identified && prefix == share.ID && hmac.Equal([]byte(sig), []byte(s.shares.Signature(payload, share.TableID, viewer)))
}

func TableViewRequired() error {
	return problem(428, "SHARE_OPEN_REQUIRED", "Open the table share to obtain a valid viewToken.")
}

func (s *Store) OpenProjectShare(ctx context.Context, a Actor, t TableSummary, id string) (any, error) {
	if t.ProjectID == "" || a.Roles[t.ProjectID] == "" {
		return nil, shareExpired()
	}
	q := `SELECT ` + TableShareFields + ` FROM aib_table_shares
		WHERE table_id=$1 AND mode='project' AND (audience='all' OR $2=ANY(member_ids)) AND ($3='' OR id=$3)
		AND revoked_at IS NULL AND (permanent OR expires_at>$4) AND (unlimited_views OR view_count<max_views)
		ORDER BY created_at DESC,id LIMIT 1`
	share, err := ScanTableShare(s.Pg.QueryRow(ctx, q, t.ID, a.UserID, id, s.Now().UTC()))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, shareExpired()
	}
	if err != nil {
		return nil, err
	}
	share, err = s.CountView(ctx, share)
	if err != nil {
		return nil, err
	}
	return map[string]any{"share": share, "viewToken": s.shares.Sign(share.ID, t.ID, "user:"+a.UserID)}, nil
}

func (s *Store) AuthorizeProjectView(ctx context.Context, a *Actor, t TableSummary, Token string, require bool) error {
	if Token == "" {
		if !require || t.ProjectID == "" || manageable(a.Roles[t.ProjectID]) {
			return nil
		}
		var restricted bool
		err := s.Pg.QueryRow(ctx, `SELECT EXISTS(SELECT FROM aib_table_shares WHERE table_id=$1 AND mode='project'
			AND (audience='all' OR $2=ANY(member_ids)) AND revoked_at IS NULL AND (permanent OR expires_at>$3)
			AND (NOT unlimited_views OR content_mode='snapshot'))`, t.ID, a.UserID, s.Now().UTC()).Scan(&restricted)
		if err != nil {
			return err
		}
		if restricted {
			return TableViewRequired()
		}
		return nil
	}
	id, _, ok := strings.Cut(Token, ":")
	if !ok || !TableIDs([]string{id}, "tshare_") {
		return TableViewRequired()
	}
	share, err := ScanTableShare(s.Pg.QueryRow(ctx, "SELECT "+TableShareFields+" FROM aib_table_shares WHERE table_id=$1 AND id=$2 AND mode='project'", t.ID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return TableViewRequired()
	}
	if err != nil {
		return err
	}
	if !share.Available(s.Now()) || a.Roles[t.ProjectID] == "" || !share.includes(a.UserID) || !s.ValidateView(share, Token, "user:"+a.UserID) {
		return TableViewRequired()
	}
	a.Share = &share
	return nil
}

type TablePresenceInput struct {
	TabID            string          `json:"tabId,omitempty"`
	Leave            bool            `json:"leave,omitempty"`
	FocusRowID       string          `json:"focusRowId,omitempty"`
	FocusColID       string          `json:"focusColId,omitempty"`
	Editing          bool            `json:"editing,omitempty"`
	ViewportFirstRow *int64          `json:"viewportFirstRow,omitempty"`
	Cursor           *TableCursorPos `json:"cursor,omitempty"`
}

type TablePresence struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Permission string `json:"permission,omitempty"`
	IsPublic   bool   `json:"isPublic,omitempty"`
	TablePresenceInput
	SeenAt  time.Time `json:"seenAt"`
	actorID string
}

func (d *Store) TableViewers(partition, tableID, actor, name, permission string, isPublic, forPublic bool, focus *TablePresenceInput, now time.Time) (any, error) {
	if err := ValidateTablePresenceInput(focus); err != nil {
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
				d.presence[partition] = map[string]TablePresence{}
			}
			displayName := strings.TrimSpace(name)
			if displayName == "" {
				displayName = actor
			}
			stored := *focus
			stored.TabID = ""
			stored.Leave = false
			d.presence[partition][key] = TablePresence{
				ID:                 actor,
				Name:               displayName,
				Permission:         permission,
				IsPublic:           isPublic,
				TablePresenceInput: stored,
				SeenAt:             now,
				actorID:            actor,
			}
		}
		d.presenceMu.Unlock()
		d.BroadcastRoomPresence(partition, tableID)
	}
	viewers := d.SnapshotRoomViewers(partition, tableID, forPublic, now)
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

func RowCellsContainAsset(cells map[string]any, columns []TableColumn, assetID string) bool {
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

func SnapshotRowContainsAsset(ctx context.Context, db pgutil.DB, tableID, snapshotID, rowID, assetID string) (bool, error) {
	_, schema, err := LoadTableSnapshot(ctx, db, tableID, snapshotID)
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
				return RowCellsContainAsset(chunkRows[i].Cells, schema.Columns, assetID), nil
			}
		}
	}
	return false, rows.Err()
}

func (d *Store) PublicShare(ctx context.Context, secret string) (TableShare, error) {
	q := "SELECT " + TableShareFields + " FROM aib_table_shares WHERE token_hash=$1 AND token_hash<>'' AND mode='public'"
	share, err := ScanTableShare(d.Pg.QueryRow(ctx, q, digest([]byte(secret))))
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !share.Available(d.Now()) {
		return TableShare{}, shareExpired()
	}
	return share, err
}

func (d *Store) PublicSchema(ctx context.Context, actor Actor, table TableSummary) (TableSummary, error) {
	var err error
	if actor.Share.ContentMode == "snapshot" {
		_, table, err = LoadTableSnapshot(ctx, d.Pg, table.ID, actor.Share.SnapshotID)
	} else {
		table.Columns, err = d.SafeTableColumns(ctx, d.Pg, actor, table)
	}
	return table, err
}

func (d *Store) AuthorizeSharedAsset(ctx context.Context, share TableShare, rowID, assetID string) error {
	var allowed bool
	if share.ContentMode == "snapshot" {
		var err error
		allowed, err = SnapshotRowContainsAsset(ctx, d.Pg, share.TableID, share.SnapshotID, rowID, assetID)
		if err != nil {
			return err
		}
	} else {
		cols, err := LoadTableColumns(ctx, d.Pg, share.TableID)
		if err != nil {
			return err
		}
		var rawCells []byte
		err = d.Pg.QueryRow(ctx, "SELECT cells FROM aib_data_rows WHERE table_id=$1 AND row_id=$2", share.TableID, rowID).Scan(&rawCells)
		if errors.Is(err, pgx.ErrNoRows) {
			return missing()
		}
		if err != nil {
			return err
		}
		var cells map[string]any
		allowed = json.Unmarshal(rawCells, &cells) == nil && RowCellsContainAsset(cells, cols, assetID)
	}
	if !allowed {
		return missing()
	}
	return nil
}

func (d *Store) Load(ctx context.Context, id string) (TableSummary, error) {
	return LoadTable(ctx, d.Pg, id, false)
}
