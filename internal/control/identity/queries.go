package identity

import (
	"context"
	"time"

	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

func (r *Repository) Projects(ctx context.Context, user string) ([]Project, error) {
	rows, err := pgutil.Executor(ctx, r.pool).Query(ctx, `SELECT p.id,p.owner_id,p.record,p.created_at,p.updated_at,m.role
        FROM aib_cp_project_members m JOIN aib_cp_projects p ON p.id=m.project_id WHERE m.user_id=$1 ORDER BY p.id`, user)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Project, error) {
		var p Project
		err := row.Scan(&p.ID, &p.OwnerID, &p.ProjectConfig, &p.CreatedAt, &p.UpdatedAt, &p.MyRole)
		return p, err
	})
}

func (r *Repository) Role(ctx context.Context, user, project string) (Role, error) {
	return roleFor(ctx, pgutil.Executor(ctx, r.pool), user, project)
}

type Member struct {
	User     User      `json:"user"`
	Role     Role      `json:"role"`
	JoinedAt time.Time `json:"joinedAt"`
}

func (r *Repository) Members(ctx context.Context, user, project string) ([]Member, error) {
	if _, err := r.Role(ctx, user, project); err != nil {
		return nil, err
	}
	rows, err := pgutil.Executor(ctx, r.pool).Query(ctx, `SELECT u.id,u.email,u.record,u.is_site_admin,p.role,p.joined_at
        FROM aib_cp_project_members p JOIN aib_cp_users u ON u.id=p.user_id
        WHERE p.project_id=$1 ORDER BY p.joined_at,p.user_id`, project)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Member, error) {
		var m Member
		var profile Profile
		err := row.Scan(&m.User.ID, &m.User.Email, &profile, &m.User.IsSiteAdmin, &m.Role, &m.JoinedAt)
		m.User.Name, m.User.Avatar = profile.Name, profile.Avatar
		return m, err
	})
}

func (r *Repository) SetAvatar(ctx context.Context, p Principal, avatar string, now time.Time) (User, error) {
	var user User
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		id, _, _, err := checkModule(ctx, tx, p, "", now, true)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE aib_cp_users SET record=record || jsonb_build_object('avatar',$2::text),updated_at=$3 WHERE id=$1`, id, avatar, now)
		if err != nil {
			return err
		}
		user, _, err = readUser(tx.QueryRow(ctx, `SELECT id,email,is_site_admin,record,password_hash FROM aib_cp_users WHERE id=$1`, id))
		return err
	})
	return user, err
}

func (r *Repository) PreviewInvitation(ctx context.Context, secret string, now time.Time) (map[string]any, error) {
	var result map[string]any
	err := r.pool.QueryRow(ctx, `SELECT jsonb_build_object('project',jsonb_build_object('id',p.id,'name',p.record->>'name'),
        'role',i.role,'email',coalesce(i.email,''),'expiresAt',i.expires_at,'permanent',i.expires_at IS NULL,
        'maxUses',coalesce(i.max_uses,0),'unlimitedUses',i.max_uses IS NULL,'usedCount',i.used_count)
        FROM aib_cp_invitations i JOIN aib_cp_projects p ON p.id=i.project_id
        WHERE i.token_hash=$1 AND i.revoked_at IS NULL AND (i.expires_at IS NULL OR i.expires_at>$2)
        AND (i.max_uses IS NULL OR i.used_count<i.max_uses)`, tokenHash(secret), now).Scan(&result)
	if err == pgx.ErrNoRows {
		return nil, invalidInvite()
	}
	return result, err
}
