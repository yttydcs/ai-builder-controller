package identity

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ai-builder/controller/internal/testkit"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func casePool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	ctx := t.Context()
	pool, err := pgxpool.New(ctx, testkit.Postgres(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	files, err := filepath.Glob("../schema/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range files {
		sql, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = pool.Exec(ctx, string(sql)); err != nil {
			t.Fatal(name, err)
		}
	}
	return pool
}

func TestCaseDelegationPG(t *testing.T) {
	pool := casePool(t)
	ctx := t.Context()
	_, err := pool.Exec(ctx, `INSERT INTO aib_cp_projects(id,owner_id,record,created_at) VALUES('p','o','{"name":"Café","aliases":["工具"]}',now()),('q','o','{"name":"CAFÉ"}',now()),('hidden','o','{"name":"Café"}',now());
 INSERT INTO aib_cp_project_members VALUES('p','u','editor',now()),('q','u','viewer',now())`)
	if err != nil {
		t.Fatal(err)
	}
	r := New(pool)
	for q, want := range map[string]int{" cafe\u0301 ": 2, "工具": 1, "caf": 0, "hidden": 0} {
		ps, err := r.ListProjects(ctx, "u", q)
		if err != nil || len(ps) != want {
			t.Fatal(q, ps, err)
		}
	}
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		for _, id := range []string{"q", "hidden"} {
			if r.AuthorizeProjectWriteTx(ctx, tx, "u", id) == nil {
				t.Error(id)
			}
		}
		return r.AuthorizeProjectWriteTx(ctx, tx, "u", "p")
	})
	if err != nil {
		t.Fatal(err)
	}
}
