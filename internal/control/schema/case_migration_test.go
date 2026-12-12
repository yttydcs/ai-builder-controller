package schema

import (
	"testing"

	"github.com/ai-builder/controller/internal/testkit"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestCaseMigrationPG(t *testing.T) {
	ctx := t.Context()
	db, err := pgxpool.New(ctx, testkit.Postgres(t))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, ddl := range migrations {
		if _, err = db.Exec(ctx, ddl); err != nil {
			t.Fatal(err)
		}
	}
	_, err = db.Exec(ctx, `CREATE TABLE aib_cp_schema_migrations(version integer PRIMARY KEY);
 INSERT INTO aib_cp_schema_migrations SELECT generate_series(1,11);
 INSERT INTO aib_cp_resident_agents(id,record) VALUES('a','{"mode":{},"modeVersion":1,"name":"preserved"}');
 INSERT INTO aib_cp_sessions(id,status,meta,runtime_token_hash) VALUES('old','running','{"session":{"caseId":"case_old"}}','fixture'),('ordinary','idle','{}','ordinary');
 INSERT INTO aib_cp_commands(id,session_id,record) VALUES('cmd','old','{"runtimeCipher":"fixture"}')`)
	if err != nil {
		t.Fatal(err)
	}
	if err = Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(ctx, `INSERT INTO aib_cp_sessions(id,status,meta,runtime_token_hash) VALUES('new','running','{"session":{"caseId":"case_new"}}','new')`); err != nil {
		t.Fatal(err)
	}
	if err = Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	var ok bool
	err = db.QueryRow(ctx, `SELECT (SELECT record='{"name":"preserved"}' FROM aib_cp_resident_agents WHERE id='a')
 AND (SELECT retired AND NOT record?'runtimeCipher' FROM aib_cp_commands WHERE id='cmd')
 AND (SELECT status='interrupted' AND runtime_token_hash IS NULL FROM aib_cp_sessions WHERE id='old')
 AND (SELECT count(*)=2 FROM aib_cp_sessions WHERE runtime_token_hash IS NOT NULL)`).Scan(&ok)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
}
