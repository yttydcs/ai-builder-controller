package workspaces

import (
	"context"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
	"time"
)

func (r *Repository) List(ctx context.Context, user, project string) ([]Record, error) {
	rows, err := pgutil.Executor(ctx, r.pool).Query(ctx, `SELECT `+workspaceColumns+` FROM aib_cp_workspaces w WHERE NOT deleted
 AND ($2='' OR project_id=CASE WHEN $2='personal' THEN '' ELSE $2 END)
 AND (project_id='' AND owner_id=$1 OR EXISTS
 (SELECT 1 FROM aib_cp_project_members p WHERE p.project_id=w.project_id AND p.user_id=$1))
 ORDER BY updated_at DESC,id`, user, project)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Record, error) { return readWorkspace(row) })
}

func (r *Repository) Rename(ctx context.Context, id, name string, authorize Authorize, now time.Time) (Record, error) {
	if name == "" || len(name) > 128 {
		return Record{}, invalid("Choose a workspace name of at most 128 characters.")
	}
	var w Record
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		if err := scopeWrite(ctx, tx, id, authorize); err != nil {
			return err
		}
		var err error
		w, err = read(ctx, tx, id, true)
		if err != nil {
			return err
		}
		return tx.QueryRow(ctx, `UPDATE aib_cp_workspaces SET record=jsonb_set(record,'{workspace,name}',to_jsonb($2::text)),version=version+1,updated_at=$3 WHERE id=$1 RETURNING version`, id, name, now).Scan(&w.Version)
	})
	w.Name, w.UpdatedAt = name, now
	return w, err
}
