package remote

import (
	"context"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
	"time"
)

func (r *Repository) Sessions(ctx context.Context, owner, device string, now time.Time) ([]Session, error) {
	rows, err := pgutil.Executor(ctx, r.pool).Query(ctx, `SELECT `+sessionColumns+` FROM aib_cp_remote_sessions
 WHERE owner_id=$1 AND ($2='' OR device_id=$2) AND expires_at>$3 AND deleted_at IS NULL ORDER BY updated_at DESC,id LIMIT 256`, owner, device, now)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Session, error) { s, _, err := readSession(row); return s, err })
}

func (r *Repository) Challenge(ctx context.Context, owner, device, challenge string, now time.Time) (Session, error) {
	q := `SELECT ` + sessionColumns + ` FROM aib_cp_remote_sessions WHERE owner_id=$1 AND device_id=$2 AND expires_at>$3
 AND status='failed' AND deleted_at IS NULL AND record#>>'{session,hostKeyChallenge,id}'=$4`
	s, _, err := readSession(pgutil.Executor(ctx, r.pool).QueryRow(ctx, q, owner, device, now, challenge))
	return s, err
}
