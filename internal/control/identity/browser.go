package identity

import (
	"context"
	"errors"
	"time"

	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

type BrowserCredential struct {
	UserID    string
	Key       string
	SiteAdmin bool
	ExpiresAt time.Time
}

func (r *Repository) Browser(ctx context.Context, token string, now time.Time) (BrowserCredential, error) {
	return readBrowser(ctx, r.pool, tokenHash(token), now)
}

func (r *Repository) BrowserTx(ctx context.Context, tx pgx.Tx, key string, now time.Time) (BrowserCredential, error) {
	return readBrowser(ctx, tx, key, now)
}

func readBrowser(ctx context.Context, db pgutil.DB, key string, now time.Time) (BrowserCredential, error) {
	c := BrowserCredential{Key: key}
	err := db.QueryRow(ctx, `SELECT u.id,u.is_site_admin,s.expires_at FROM aib_cp_account_sessions s
        JOIN aib_cp_users u ON u.id=s.user_id WHERE s.token_hash=$1 AND s.expires_at>$2`, key, now).
		Scan(&c.UserID, &c.SiteAdmin, &c.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return BrowserCredential{}, unauthorized()
	}
	return c, err
}

func (p Principal) CredentialID() string { return p.hash }

func (r *Repository) IssueBrowser(ctx context.Context, user string, expires time.Time) (string, error) {
	secret := "account_" + randomHex(32)
	_, err := pgutil.Executor(ctx, r.pool).Exec(ctx, `INSERT INTO aib_cp_account_sessions(token_hash,user_id,expires_at) VALUES($1,$2,$3)`,
		tokenHash(secret), user, expires)
	return secret, err
}

func (r *Repository) RequireTx(ctx context.Context, tx pgx.Tx, p Principal, module string, now time.Time) error {
	_, _, _, err := checkModule(ctx, tx, p, module, now, true)
	return err
}

func (r *Repository) Token(ctx context.Context, p Principal, module string, now time.Time) (PAT, error) {
	_, _, v, err := checkModule(ctx, pgutil.Executor(ctx, r.pool), p, module, now, false)
	return v, err
}

func (r *Repository) ListPATs(ctx context.Context, p Principal, now time.Time) ([]PAT, error) {
	db := pgutil.Executor(ctx, r.pool)
	user, _, _, err := checkModule(ctx, db, p, "", now, false)
	if err != nil {
		return nil, err
	}
	rows, err := db.Query(ctx, `SELECT record || jsonb_build_object('id',id,'scopes',scopes,'expiresAt',expires_at,'revokedAt',revoked_at)
        FROM aib_cp_pat_credentials WHERE user_id=$1 ORDER BY id`, user)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[PAT])
}
