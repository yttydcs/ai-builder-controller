package identity

import (
	"context"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

type Invitation struct {
	ID            string     `json:"id"`
	ProjectID     string     `json:"projectId"`
	Role          Role       `json:"role"`
	Email         string     `json:"email,omitempty"`
	CreatedAt     time.Time  `json:"createdAt"`
	ExpiresAt     *time.Time `json:"expiresAt,omitempty"`
	Permanent     bool       `json:"permanent,omitempty"`
	MaxUses       int        `json:"maxUses,omitempty"`
	UnlimitedUses bool       `json:"unlimitedUses,omitempty"`
	UsedCount     int        `json:"usedCount"`
	UsedAt        *time.Time `json:"usedAt,omitempty"`
	RevokedAt     *time.Time `json:"revokedAt,omitempty"`
}

func (r *Repository) IssueInvitation(ctx context.Context, p Principal, i Invitation, now time.Time) (Invitation, string, error) {
	if i.Role != Viewer && i.Role != Editor && i.Role != Admin || i.MaxUses < 0 || i.MaxUses > 100000 || i.UnlimitedUses && i.MaxUses != 0 ||
		i.ExpiresAt != nil && !i.ExpiresAt.After(now) {
		return Invitation{}, "", contract.NewProblem(400, "INVALID_REQUEST", "Invalid invitation role, expiry or use limit.")
	}
	if i.Email != "" {
		email, err := normalizedEmail(i.Email)
		if err != nil {
			return Invitation{}, "", err
		}
		i.Email = email
	}
	if !i.UnlimitedUses && i.MaxUses == 0 {
		i.MaxUses = 1
	}
	i.ID, i.CreatedAt = "invitation_"+randomHex(16), now
	i.UsedAt, i.RevokedAt, i.UsedCount = nil, nil, 0
	secret := "invite_" + randomHex(32)
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		role, err := r.AuthorizeProjectWrite(ctx, tx, p, i.ProjectID, Admin, now)
		if err != nil {
			return err
		}
		if rank(i.Role) >= rank(role) {
			return contract.NewProblem(403, "FORBIDDEN", "Your project role cannot issue this invitation.")
		}
		_, err = tx.Exec(ctx, `INSERT INTO aib_cp_invitations(id,project_id,token_hash,role,email,expires_at,max_uses,record,updated_at)
            VALUES($1,$2,$3,$4,nullif($5,''),$6,nullif($7,0),
            jsonb_build_object('invitation', jsonb_build_object('createdAt',$8::timestamptz,'permanent',$9::boolean)),$8)`,
			i.ID, i.ProjectID, tokenHash(secret), i.Role, i.Email, i.ExpiresAt, i.MaxUses, now, i.Permanent)
		return err
	})
	if err != nil {
		return Invitation{}, "", err
	}
	return i, secret, nil
}

func (r *Repository) AcceptInvitation(ctx context.Context, p Principal, secret string, now time.Time) (string, error) {
	var id string
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		user, _, _, err := checkModule(ctx, tx, p, "", now, true)
		if err != nil {
			return err
		}
		var email string
		if err := tx.QueryRow(ctx, `SELECT email FROM aib_cp_users WHERE id=$1`, user).Scan(&email); err != nil {
			return err
		}
		id, err = acceptInvite(ctx, tx, user, email, tokenHash(secret), now)
		return err
	})
	return id, err
}

func (r *Repository) Invitations(ctx context.Context, user, project string) ([]Invitation, error) {
	rows, err := pgutil.Executor(ctx, r.pool).Query(ctx, `SELECT i.id,i.project_id,i.role,coalesce(i.email,''),
 (i.record#>>'{invitation,createdAt}')::timestamptz,i.expires_at,i.expires_at IS NULL,
 coalesce(i.max_uses,0),i.max_uses IS NULL,i.used_count,i.used_at,i.revoked_at
 FROM aib_cp_invitations i JOIN aib_cp_project_members m ON m.project_id=i.project_id
 WHERE i.project_id=$1 AND m.user_id=$2 AND m.role IN ('owner','admin') ORDER BY i.updated_at DESC,i.id`, project, user)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Invitation])
}

func (r *Repository) RevokeInvitation(ctx context.Context, p Principal, project, id string, now time.Time) error {
	return r.WithProjectWrite(ctx, p, project, Admin, now, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE aib_cp_invitations SET revoked_at=coalesce(revoked_at,$3),updated_at=$3
            WHERE id=$1 AND project_id=$2`, id, project, now)
		if err == nil && tag.RowsAffected() == 0 {
			return notFound(pgx.ErrNoRows)
		}
		return err
	})
}
