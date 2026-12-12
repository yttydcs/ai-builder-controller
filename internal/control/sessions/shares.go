package sessions

import (
	"context"
	"errors"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

type Viewer struct {
	RequireLive bool
	UserID      string
	SiteAdmin   bool
	ViewToken   string
}

// VerifyViewer supplies current credentials within the history snapshot.
type VerifyViewer func(context.Context, pgx.Tx) (Viewer, error)

type Share struct {
	ID             string     `json:"id"`
	SessionID      string     `json:"sessionId"`
	ProjectID      string     `json:"projectId,omitempty"`
	OwnerID        string     `json:"ownerId,omitempty"`
	Scope          string     `json:"scope"`
	Audience       string     `json:"audience,omitempty"`
	MemberIDs      []string   `json:"memberIds,omitempty"`
	Permission     string     `json:"permission"`
	ContentMode    string     `json:"contentMode"`
	UpToSequence   int64      `json:"upToSequence,omitempty"`
	Permanent      bool       `json:"permanent,omitempty"`
	ExpiresAt      *time.Time `json:"expiresAt,omitempty"`
	UnlimitedViews bool       `json:"unlimitedViews,omitempty"`
	MaxViews       int        `json:"maxViews,omitempty"`
	ViewCount      int        `json:"viewCount"`
	ShareToken     string     `json:"shareToken,omitempty"`
	CreatedAt      time.Time  `json:"createdAt"`
	RevokedAt      *time.Time `json:"revokedAt,omitempty"`
}

const shareColumns = `id,session_id,project_id,owner_id,scope,audience,member_ids,permission,content_mode,
    cutoff,expires_at,max_views,view_count,created_at,revoked_at`

func scanShare(row pgx.Row) (Share, error) {
	var v Share
	var max *int
	err := row.Scan(&v.ID, &v.SessionID, &v.ProjectID, &v.OwnerID, &v.Scope, &v.Audience, &v.MemberIDs, &v.Permission,
		&v.ContentMode, &v.UpToSequence, &v.ExpiresAt, &max, &v.ViewCount, &v.CreatedAt, &v.RevokedAt)
	v.Permanent, v.UnlimitedViews = v.ExpiresAt == nil, max == nil
	if max != nil {
		v.MaxViews = *max
	}
	return v, err
}

func (r *Repository) CreateShare(ctx context.Context, owner, session string, requested Share, now time.Time) (Share, contract.CommittedChanges, error) {
	if requested.Scope != "project" && requested.Scope != "public" || requested.ContentMode != "snapshot" && requested.ContentMode != "live" ||
		requested.Permission != "read" && requested.Permission != "write" ||
		requested.ContentMode == "snapshot" && requested.Permission != "read" ||
		requested.ExpiresAt != nil && !requested.ExpiresAt.After(now) || requested.MaxViews < 0 || len(requested.MemberIDs) > 256 ||
		requested.Scope == "project" && (requested.Audience != "members" && requested.Audience != "all" ||
			requested.Audience == "members" && len(requested.MemberIDs) == 0) {
		return Share{}, nil, invalid("Invalid session share scope, audience, permission or expiry.")
	}
	requested.ID, requested.CreatedAt = newID("share_"), now
	requested.ShareToken, requested.ViewCount, requested.RevokedAt = "", 0, nil
	requested.Permanent = requested.ExpiresAt == nil
	requested.UnlimitedViews = requested.MaxViews == 0
	if requested.MemberIDs == nil {
		requested.MemberIDs = []string{}
	}
	var served Share
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		s, err := readSession(ctx, tx, session, true)
		if err != nil {
			return err
		}
		if s.OwnerID != owner {
			return missing()
		}
		if s.ResidentScope == "system" {
			return contract.NewProblem(403, "SYSTEM_SESSION_SHARE_FORBIDDEN", "System sessions cannot be shared.")
		}
		if requested.Scope == "project" {
			if s.ProjectID == "" {
				return invalid("Project sharing requires a project session.")
			}
			allowed, err := projectMember(ctx, tx, s.ProjectID, owner)
			if err != nil {
				return err
			}
			if !allowed {
				return missing()
			}
		}
		var hash string
		if requested.Scope == "public" {
			requested.ShareToken = newID("aslink_")
			hash = digest([]byte(requested.ShareToken))
		}
		if requested.ContentMode == "snapshot" {
			requested.UpToSequence = s.LastSeq
		} else {
			requested.UpToSequence = 0
		}
		served, err = scanShare(tx.QueryRow(ctx, `INSERT INTO aib_cp_session_shares(id,session_id,project_id,owner_id,scope,audience,member_ids,
            permission,content_mode,cutoff,token_hash,expires_at,max_views,created_at,record,updated_at)
            VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,nullif($11,''),$12,nullif($13,0),$14,'{}',$14)
            RETURNING `+shareColumns, requested.ID, s.ID, s.ProjectID, owner, requested.Scope, requested.Audience, requested.MemberIDs,
			requested.Permission, requested.ContentMode, requested.UpToSequence, hash, requested.ExpiresAt, requested.MaxViews, now))
		if err != nil {
			return err
		}
		served.ShareToken = requested.ShareToken
		if served.ContentMode == "snapshot" {
			_, err = tx.Exec(ctx, `WITH RECURSIVE lineage(id) AS (
                SELECT $2::text UNION SELECT s.id FROM aib_cp_sessions s JOIN lineage a ON a.id IN (s.parent_session_id,s.handoff_from_session_id)
                WHERE s.project_id=$3
            ) INSERT INTO aib_cp_session_share_cutoffs(share_id,session_id,cutoff)
              SELECT $1,s.id,s.last_seq FROM aib_cp_sessions s JOIN lineage a ON s.id=a.id`, served.ID, s.ID, s.ProjectID)
		}
		return err
	})
	if err != nil {
		return Share{}, nil, err
	}
	return served, shareChange(served), nil
}

func projectMember(ctx context.Context, tx pgx.Tx, project, user string) (bool, error) {
	var member bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_project_members WHERE project_id=$1 AND user_id=$2)`, project, user).Scan(&member)
	return member, err
}

func (r *Repository) Shares(ctx context.Context, owner, session string) ([]Share, error) {
	rows, err := r.pool.Query(ctx, `SELECT `+shareColumns+` FROM aib_cp_session_shares WHERE session_id=$1 AND owner_id=$2 ORDER BY created_at,id`, session, owner)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Share, error) { return scanShare(row) })
}

func (r *Repository) RevokeShare(ctx context.Context, owner, id string, now time.Time) (contract.CommittedChanges, error) {
	var changed contract.CommittedChanges
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		share, err := scanShare(tx.QueryRow(ctx, `UPDATE aib_cp_session_shares SET revoked_at=coalesce(revoked_at,$3),updated_at=$3
            WHERE id=$1 AND owner_id=$2 RETURNING `+shareColumns, id, owner, now))
		if err != nil {
			return missingRow(err)
		}
		rows, err := tx.Query(ctx, `WITH RECURSIVE lineage(id) AS (
            SELECT $1::text UNION SELECT s.id FROM aib_cp_sessions s
            JOIN lineage l ON l.id IN (s.parent_session_id,s.handoff_from_session_id) WHERE s.project_id=$2
        ) SELECT id FROM lineage WHERE $3='live'
          UNION SELECT session_id FROM aib_cp_session_share_cutoffs WHERE share_id=$4`,
			share.SessionID, share.ProjectID, share.ContentMode, share.ID)
		if err != nil {
			return err
		}
		changed, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (contract.Change, error) {
			var id contract.EntityID
			err := row.Scan(&id)
			return contract.Change{Kind: "session_access_revoked", ID: id}, err
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	return changed, nil
}

type OpenShare struct {
	Share     Share
	ViewToken string
}

func (r *Repository) OpenProjectShare(ctx context.Context, viewer Viewer, id string, now time.Time) (string, error) {
	var token string
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		session, err := readSession(ctx, tx, id, false)
		if err != nil {
			return err
		}
		if session.ResidentScope == "system" && !viewer.SiteAdmin {
			return missing()
		}
		if session.ProjectID != "" {
			var current bool
			err = tx.QueryRow(ctx, `SELECT true FROM aib_cp_project_members
				WHERE project_id=$1 AND user_id=$2 FOR SHARE`, session.ProjectID, viewer.UserID).Scan(&current)
			if err != nil {
				return missingRow(err)
			}
		}
		if session.OwnerID == viewer.UserID {
			token = "owner"
			return nil
		}
		share, err := scanShare(tx.QueryRow(ctx, `WITH RECURSIVE lineage(id) AS (
			SELECT $1::text UNION SELECT ancestor.id FROM aib_cp_sessions s JOIN lineage l ON l.id=s.id
			CROSS JOIN LATERAL (VALUES(s.parent_session_id),(s.handoff_from_session_id)) ancestor(id)
			WHERE ancestor.id IS NOT NULL AND s.project_id=$2
		) SELECT `+shareColumns+` FROM aib_cp_session_shares a
			LEFT JOIN LATERAL (SELECT cutoff AS selected_cutoff FROM aib_cp_session_share_cutoffs
				WHERE share_id=a.id AND session_id=$1) c ON true
			WHERE a.scope='project' AND a.project_id=$2 AND (a.audience='all' OR $3=ANY(a.member_ids))
			  AND ((a.content_mode='live' AND a.session_id IN (SELECT id FROM lineage))
				OR (a.content_mode='snapshot' AND c.selected_cutoff IS NOT NULL))
			ORDER BY (a.revoked_at IS NULL AND (a.expires_at IS NULL OR a.expires_at>$4)
				AND (a.max_views IS NULL OR a.view_count<a.max_views)) DESC,
				(a.content_mode='live') DESC,(a.permission='write') DESC,c.selected_cutoff DESC NULLS LAST,a.id
			LIMIT 1 FOR UPDATE OF a`, id, session.ProjectID, viewer.UserID, now))
		if err != nil {
			return missingRow(err)
		}
		opened, err := consumeShare(ctx, tx, share, viewer.UserID, now)
		token = opened.ViewToken
		return err
	})
	return token, err
}

func (r *Repository) OpenPublicShare(ctx context.Context, publicToken, user string, now time.Time) (OpenShare, error) {
	var result OpenShare
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		share, err := scanShare(tx.QueryRow(ctx, `SELECT `+shareColumns+` FROM aib_cp_session_shares
			WHERE token_hash=$1 AND scope='public' FOR UPDATE`, digest([]byte(publicToken))))
		if err != nil {
			return missingRow(err)
		}
		result, err = consumeShare(ctx, tx, share, user, now)
		return err
	})
	return result, err
}

func consumeShare(ctx context.Context, tx pgx.Tx, s Share, user string, now time.Time) (OpenShare, error) {
	if s.RevokedAt != nil || s.ExpiresAt != nil && !now.Before(*s.ExpiresAt) || s.MaxViews > 0 && s.ViewCount >= s.MaxViews {
		return OpenShare{}, contract.NewProblem(410, "SHARE_EXPIRED", "The session share is unavailable.")
	}
	s.ViewCount++
	token := newID("asview_")
	if _, err := tx.Exec(ctx, `UPDATE aib_cp_session_shares SET view_count=$2,updated_at=$3 WHERE id=$1`, s.ID, s.ViewCount, now); err != nil {
		return OpenShare{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO aib_cp_session_share_views(token_hash,share_id,user_id,created_at) VALUES($1,$2,$3,$4)`,
		digest([]byte(token)), s.ID, user, now); err != nil {
		return OpenShare{}, err
	}
	return OpenShare{s, token}, nil
}

func shareChange(s Share) contract.CommittedChanges {
	return contract.CommittedChanges{{Kind: "session_share", ID: contract.EntityID(s.SessionID)}}
}

type historyAccess struct {
	through int64
	expires *time.Time
}

func authorizeHistory(ctx context.Context, tx pgx.Tx, s Session, viewer Viewer, now time.Time) (historyAccess, error) {
	if s.ResidentScope == "system" && !viewer.SiteAdmin {
		return historyAccess{}, contract.NewProblem(403, "SITE_ADMIN_REQUIRED", "Only a site administrator may read system sessions.")
	}
	if viewer.UserID != "" && viewer.UserID == s.OwnerID {
		if s.ProjectID != "" {
			current, err := projectMember(ctx, tx, s.ProjectID, viewer.UserID)
			if err != nil {
				return historyAccess{}, err
			}
			if !current {
				return historyAccess{}, missing()
			}
		}
		return historyAccess{through: s.LastSeq}, nil
	}
	if viewer.UserID != "" && s.ProjectID != "" && s.ResidentScope == "project" {
		var active bool
		err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_resident_agents a JOIN aib_cp_project_members p ON p.project_id=a.project_id
            WHERE a.id=$1 AND a.active_session_id=$2 AND p.user_id=$3)`, s.ResidentID, s.ID, viewer.UserID).Scan(&active)
		if err != nil {
			return historyAccess{}, err
		}
		if active {
			return historyAccess{through: s.LastSeq}, nil
		}
	}
	hash := ""
	if viewer.ViewToken != "" {
		hash = digest([]byte(viewer.ViewToken))
	}
	// Snapshot coverage cannot grow. Live coverage follows current lineage,
	// but remains within the owner's original project.
	var access historyAccess
	err := tx.QueryRow(ctx, `WITH RECURSIVE lineage(id) AS (
        SELECT $1::text UNION SELECT ancestor.id FROM aib_cp_sessions s JOIN lineage l ON l.id=s.id
        CROSS JOIN LATERAL (VALUES(s.parent_session_id),(s.handoff_from_session_id)) ancestor(id)
        WHERE ancestor.id IS NOT NULL AND s.project_id=$3
    ) SELECT CASE WHEN a.content_mode='snapshot' THEN least($4,c.cutoff) ELSE $4 END,a.expires_at
        FROM aib_cp_session_shares a
        LEFT JOIN aib_cp_session_share_cutoffs c ON c.share_id=a.id AND c.session_id=$1
        LEFT JOIN aib_cp_session_share_views v ON v.share_id=a.id AND v.token_hash=$6 AND v.user_id=$2
        WHERE a.revoked_at IS NULL AND (a.expires_at IS NULL OR a.expires_at>$5)
          AND (NOT $7 OR a.content_mode='live')
          AND ((a.content_mode='snapshot' AND c.session_id IS NOT NULL)
              OR (a.content_mode='live' AND a.session_id IN (SELECT id FROM lineage)))
          AND ((a.scope='public' AND v.share_id IS NOT NULL) OR
            (a.scope='project' AND a.project_id=$3 AND EXISTS(
              SELECT 1 FROM aib_cp_project_members p WHERE p.project_id=a.project_id AND p.user_id=$2)
              AND (a.audience='all' OR $2=ANY(a.member_ids))
              AND (v.share_id IS NOT NULL OR $6='' AND (a.max_views IS NULL OR a.view_count<a.max_views))))
        ORDER BY 1 DESC,a.expires_at DESC NULLS FIRST,a.id LIMIT 1`,
		s.ID, viewer.UserID, s.ProjectID, s.LastSeq, now, hash, viewer.RequireLive).Scan(&access.through, &access.expires)
	if errors.Is(err, pgx.ErrNoRows) {
		if hash != "" {
			return historyAccess{}, contract.NewProblem(410, "SHARE_EXPIRED", "The session share is unavailable.")
		}
		return historyAccess{}, missing()
	}
	return access, err
}

func (r *Repository) Events(ctx context.Context, verify VerifyViewer, id string, after int64, limit int, now time.Time) (contract.EventPage, error) {
	if !contract.EntityID(id).Valid() || after < 0 || limit < 1 || limit > 500 {
		return contract.EventPage{}, invalid("Invalid session event cursor or limit.")
	}
	var out contract.EventPage
	err := pgx.BeginTxFunc(ctx, r.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		viewer, err := verify(ctx, tx)
		if err != nil {
			return err
		}
		s, err := readSession(ctx, tx, id, false)
		if err != nil {
			return err
		}
		access, err := authorizeHistory(ctx, tx, s, viewer, now)
		if err != nil {
			return err
		}
		if after > access.through {
			return invalid("after is beyond the visible event history.")
		}
		rows, err := tx.Query(ctx, `SELECT event_json FROM aib_cp_session_events
            WHERE session_id=$1 AND sequence>$2 AND sequence<=$3 ORDER BY sequence LIMIT $4`, id, after, access.through, limit)
		if err != nil {
			return err
		}
		out.Events, err = pgx.CollectRows(rows, pgx.RowTo[contract.Event])
		if err != nil {
			return err
		}
		if out.Events == nil {
			out.Events = []contract.Event{}
		}
		out.HighWater, out.NextSequence, out.AuthorizationExpiresAt = access.through, after, access.expires
		if len(out.Events) > 0 {
			out.NextSequence = out.Events[len(out.Events)-1].Sequence
		}
		return nil
	})
	if err != nil {
		return contract.EventPage{}, err
	}
	return out, nil
}

func (r *Repository) VisibleTx(ctx context.Context, tx pgx.Tx, id string, viewer Viewer, now time.Time) error {
	s, err := readSession(ctx, tx, id, false)
	if err != nil {
		return err
	}
	_, err = authorizeHistory(ctx, tx, s, viewer, now)
	return err
}

func (r *Repository) PublicSessionID(ctx context.Context, share, token, user string, now time.Time) (string, error) {
	var id string
	err := pgutil.Executor(ctx, r.pool).QueryRow(ctx, `SELECT s.session_id FROM aib_cp_session_shares s
 JOIN aib_cp_session_share_views v ON v.share_id=s.id
 WHERE s.scope='public' AND s.token_hash=$1 AND v.token_hash=$2 AND v.user_id=$3
 AND s.revoked_at IS NULL AND (s.expires_at IS NULL OR s.expires_at>$4)`, digest([]byte(share)), digest([]byte(token)), user, now).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", contract.NewProblem(410, "SHARE_EXPIRED", "The session share is unavailable.")
	}
	return id, err
}

func (r *Repository) PublicInboxTarget(ctx context.Context, tx pgx.Tx, share, token, user string, now time.Time) (string, error) {
	var id, permission, mode, project, owner string
	err := tx.QueryRow(ctx, `SELECT a.session_id,a.permission,a.content_mode,a.project_id,a.owner_id FROM aib_cp_session_shares a
		JOIN aib_cp_session_share_views v ON v.share_id=a.id JOIN aib_cp_sessions s ON s.id=a.session_id
		WHERE a.scope='public' AND a.token_hash=$1 AND v.token_hash=$2 AND v.user_id=$3 AND a.revoked_at IS NULL
		AND (a.expires_at IS NULL OR a.expires_at>$4) AND s.project_id=a.project_id AND s.owner_id=a.owner_id
		FOR SHARE OF a,v`, digest([]byte(share)), digest([]byte(token)), user, now).Scan(&id, &permission, &mode, &project, &owner)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", contract.NewProblem(410, "SHARE_EXPIRED", "The session share is unavailable.")
	}
	if err != nil {
		return "", err
	}
	if project != "" {
		var role string
		err := tx.QueryRow(ctx, `SELECT role FROM aib_cp_project_members WHERE project_id=$1 AND user_id=$2 FOR SHARE`, project, owner).Scan(&role)
		if errors.Is(err, pgx.ErrNoRows) {
			return "", contract.NewProblem(410, "SHARE_EXPIRED", "The session share is unavailable.")
		}
		if err != nil {
			return "", err
		}
	}
	if permission != "write" || mode != "live" {
		return "", contract.NewProblem(403, "SHARE_READ_ONLY", "This share does not allow messages.")
	}
	return id, nil
}

func (r *Repository) RequireInboxAccess(ctx context.Context, tx pgx.Tx, id, user, token string, siteAdmin bool, now time.Time) error {
	_, _, err := r.InboxAccessTx(ctx, tx, id, user, token, siteAdmin, now)
	return err
}

func (r *Repository) InboxAccessTx(ctx context.Context, tx pgx.Tx, id, user, token string, siteAdmin bool, now time.Time) (Session, string, error) {
	s, err := readSession(ctx, tx, id, false)
	if err != nil {
		return s, "", err
	}
	if s.ResidentScope == "system" && !siteAdmin || s.ProjectID == "" && s.OwnerID != user {
		return s, "", missing()
	}
	if s.ProjectID == "" {
		return s, "", nil
	}
	rows, err := tx.Query(ctx, `SELECT user_id,role FROM aib_cp_project_members
		WHERE project_id=$1 AND user_id IN ($2,$3) ORDER BY user_id FOR SHARE`, s.ProjectID, user, s.OwnerID)
	if err != nil {
		return s, "", err
	}
	type member struct{ User, Role string }
	members, err := pgx.CollectRows(rows, pgx.RowToStructByPos[member])
	if err != nil {
		return s, "", err
	}
	roles := map[string]string{}
	for _, m := range members {
		roles[m.User] = m.Role
	}
	if roles[user] == "" || roles[s.OwnerID] == "" {
		return s, "", missing()
	}
	if roles[s.OwnerID] == "viewer" {
		return s, "", contract.NewProblem(403, "PROJECT_READ_ONLY", "The session owner no longer has write access to this project.")
	}
	if user == s.OwnerID {
		return s, "", nil
	}
	var share, permission string
	err = tx.QueryRow(ctx, `SELECT a.id,a.permission FROM aib_cp_session_shares a
		LEFT JOIN aib_cp_session_share_views v ON v.share_id=a.id AND v.token_hash=$4 AND v.user_id=$3
		WHERE a.session_id=$1 AND a.project_id=$2 AND a.scope='project' AND a.revoked_at IS NULL AND a.content_mode='live'
		  AND (a.expires_at IS NULL OR a.expires_at>$5) AND (a.audience='all' OR $3=ANY(a.member_ids))
		  AND ($4<>'' AND v.share_id IS NOT NULL OR $4='' AND a.max_views IS NULL)
		ORDER BY (a.permission='write') DESC,a.id LIMIT 1 FOR SHARE OF a`, id, s.ProjectID, user, shareTokenDigest(token), now).Scan(&share, &permission)
	if err != nil {
		return s, "", missingRow(err)
	}
	if permission != "write" {
		return s, "", contract.NewProblem(403, "SHARE_READ_ONLY", "This share does not allow messages.")
	}
	return s, share, nil
}

func shareTokenDigest(token string) string {
	if token == "" {
		return ""
	}
	return digest([]byte(token))
}
