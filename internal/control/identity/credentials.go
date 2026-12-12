package identity

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

type Principal struct {
	UserID string
	hash   string
	pat    bool
}

type PAT struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	Prefix        string     `json:"prefix"`
	Mode          string     `json:"mode"`
	Scopes        []string   `json:"scopes"`
	AllowDelete   bool       `json:"allowDelete"`
	AllScopes     bool       `json:"allScopes"`
	IncludeGlobal bool       `json:"includeGlobal"`
	ProjectIDs    []string   `json:"projectIds"`
	CreatedAt     time.Time  `json:"createdAt"`
	LastUsedAt    *time.Time `json:"lastUsedAt,omitempty"`
	RevokedAt     *time.Time `json:"revokedAt,omitempty"`
	ExpiresAt     *time.Time `json:"expiresAt,omitempty"`
}

func (r *Repository) Authenticate(ctx context.Context, secret, module string, now time.Time) (Principal, error) {
	if len(secret) < 24 || len(secret) > 512 {
		return Principal{}, unauthorized()
	}
	p := Principal{hash: tokenHash(secret), pat: strings.HasPrefix(secret, "amem_")}
	id, _, token, err := readCredential(ctx, r.pool, p, now, false)
	if err != nil {
		return Principal{}, err
	}
	p.UserID = id
	if err = authorizeModule(p, token, module); err != nil {
		return Principal{}, err
	}
	return p, nil
}

func readCredential(ctx context.Context, db pgutil.DB, p Principal, now time.Time, lock bool) (string, bool, PAT, error) {
	var id string
	var admin bool
	var token PAT
	var err error
	if p.pat {
		var scopes []string
		var expires *time.Time
		var tokenID string
		query := `SELECT u.id,u.is_site_admin,c.id,c.scopes,c.expires_at,c.record FROM aib_cp_pat_credentials c
            JOIN aib_cp_users u ON u.id=c.user_id WHERE c.token_hash=$1 AND c.revoked_at IS NULL
            AND (c.expires_at IS NULL OR c.expires_at>$2)`
		if lock {
			query += ` FOR SHARE OF c,u`
		}
		err = db.QueryRow(ctx, query, p.hash, now).Scan(&id, &admin, &tokenID, &scopes, &expires, &token)
		token.ID, token.Scopes, token.ExpiresAt = tokenID, scopes, expires
	} else {
		query := `SELECT u.id,u.is_site_admin FROM aib_cp_account_sessions c
            JOIN aib_cp_users u ON u.id=c.user_id WHERE c.token_hash=$1 AND c.expires_at>$2`
		if lock {
			query += ` FOR SHARE OF c,u`
		}
		err = db.QueryRow(ctx, query, p.hash, now).Scan(&id, &admin)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, PAT{}, unauthorized()
	}
	return id, admin, token, err
}

func checkModule(ctx context.Context, db pgutil.DB, p Principal, module string, now time.Time, lock bool) (string, bool, PAT, error) {
	id, admin, token, err := readCredential(ctx, db, p, now, lock)
	if err != nil {
		return "", false, PAT{}, err
	}
	if p.UserID != id {
		return "", false, PAT{}, unauthorized()
	}
	return id, admin, token, authorizeModule(p, token, module)
}

func authorizeModule(p Principal, token PAT, module string) error {
	if p.pat && (module == "" || !slices.Contains(token.Scopes, module)) {
		return contract.NewProblem(403, "FORBIDDEN", "This personal access token does not grant the requested scope.")
	}
	return nil
}

func (r *Repository) RenewCookie(ctx context.Context, p Principal, now, expires time.Time) error {
	if p.pat {
		return unauthorized()
	}
	if !expires.After(now) {
		return contract.NewProblem(400, "INVALID_REQUEST", "Cookie expiry must be in the future.")
	}
	tag, err := pgutil.Executor(ctx, r.pool).Exec(ctx, `UPDATE aib_cp_account_sessions SET expires_at=greatest(expires_at,$4),updated_at=$3
        WHERE token_hash=$1 AND user_id=$2 AND expires_at>$3`, p.hash, p.UserID, now, expires)
	if err == nil && tag.RowsAffected() == 0 {
		return unauthorized()
	}
	return err
}

func (r *Repository) RevokeCookie(ctx context.Context, p Principal) error {
	_, err := pgutil.Executor(ctx, r.pool).Exec(ctx, `DELETE FROM aib_cp_account_sessions WHERE token_hash=$1 AND user_id=$2`, p.hash, p.UserID)
	return err
}

func (r *Repository) IssuePAT(ctx context.Context, p Principal, token PAT, now time.Time) (PAT, string, error) {
	token.Name = strings.TrimSpace(token.Name)
	token.Scopes = slices.Compact(token.Scopes)
	for _, scope := range token.Scopes {
		switch scope {
		case "memory", "files", "tables", "messages", "scripts", "sessions":
		default:
			return PAT{}, "", contract.NewProblem(400, "INVALID_REQUEST", "Unknown PAT scope.")
		}
	}
	if token.Name == "" || len(token.Name) > 128 || len(token.Scopes) == 0 || token.Mode != "read" && token.Mode != "write" ||
		token.ExpiresAt != nil && !token.ExpiresAt.After(now) {
		return PAT{}, "", contract.NewProblem(400, "INVALID_REQUEST", "A PAT needs a name, scopes, mode and valid expiry.")
	}
	secret := "amem_" + randomHex(32)
	token.ID, token.Prefix, token.CreatedAt = "memtok_"+randomHex(16), secret[:13], now
	token.LastUsedAt, token.RevokedAt = nil, nil
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		user, _, _, err := checkModule(ctx, tx, p, "", now, true)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO aib_cp_pat_credentials(token_hash,id,user_id,scopes,expires_at,record)
            VALUES($1,$2,$3,$4,$5,to_jsonb($6::jsonb)-ARRAY['scopes','expiresAt','revokedAt'])`, tokenHash(secret), token.ID, user, token.Scopes, token.ExpiresAt, token)
		return err
	})
	if err != nil {
		return PAT{}, "", err
	}
	return token, secret, nil
}

func (r *Repository) RenewPAT(ctx context.Context, p Principal, id string, now, expires time.Time) error {
	if !expires.After(now) {
		return contract.NewProblem(400, "INVALID_REQUEST", "PAT expiry must be in the future.")
	}
	return pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		user, _, _, err := checkModule(ctx, tx, p, "", now, true)
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE aib_cp_pat_credentials SET expires_at=$3 WHERE id=$1 AND user_id=$2
            AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>$4)`, id, user, expires, now)
		if err == nil && tag.RowsAffected() == 0 {
			return notFound(pgx.ErrNoRows)
		}
		return err
	})
}

const patRecord = `record || jsonb_build_object('id',id,'scopes',scopes,'expiresAt',expires_at,'revokedAt',revoked_at)`

func (r *Repository) RevokePAT(ctx context.Context, p Principal, id string, now time.Time) (PAT, error) {
	var token PAT
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		user, _, _, err := checkModule(ctx, tx, p, "", now, true)
		if err != nil {
			return err
		}
		return notFound(tx.QueryRow(ctx, `UPDATE aib_cp_pat_credentials SET revoked_at=coalesce(revoked_at,$3)
            WHERE id=$1 AND user_id=$2 RETURNING `+patRecord, id, user, now).Scan(&token))
	})
	return token, err
}
