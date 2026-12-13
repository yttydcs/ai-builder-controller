package sessions

import (
	"crypto/aes"
	"crypto/cipher"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ai-builder/controller/internal/contract"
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

func TestCaseAccountOpenPG(t *testing.T) {
	ctx := t.Context()
	pool := casePool(t)
	now := time.Now().UTC()
	block, err := aes.NewCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	codec, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	r := New(pool, codec)
	_, err = pool.Exec(ctx, `INSERT INTO aib_cp_machines(id,instance_id,record,token_hash) VALUES('m','i','{"machine":{"capacity":1,"os":"linux","caseExecutionVersion":1}}','token');
 INSERT INTO aib_cp_case_placement(reservation_id,machine_id,instance_id,case_id,attempt,node_id,lease_epoch,state,created_at,harness_id,purpose,account_command)
 VALUES('p','m','i','case_x',1,'work',1,'preparing',now(),'codex','default','op');
 INSERT INTO aib_cp_fleet_sync_intents(id,domain,machine_id,harness_id,purpose,resource_id,owner_id,instance_id,version,action,status,expires_at,updated_at,record)
 VALUES('op','account','m','codex','default','','owner','i',1,'push','pending',now()+interval '1 minute',now(),'{}')`)
	if err != nil {
		t.Fatal(err)
	}
	scopes := []string{"memory"}
	d := AgentDispatch{Start: Start{ID: "session_test", Target: Instance{"m", "i"}, OwnerID: "owner", MachineID: "m", HarnessID: "codex", RuntimeEndpoint: "http://localhost", OpenPayload: map[string]any{"worktree": true}, ExpectedWorktreePath: "/worktrees/session_test", Details: Details{AutomationScopes: &scopes, Worktree: true}}, Execution: CaseExecution{"case_x", 1, 1, "work"}, ReservationID: "p"}
	var binding ExecutionBinding
	open := func(tx pgx.Tx) error { var err error; binding, _, err = r.OpenTx(ctx, tx, d, now); return err }
	if err = pgx.BeginFunc(ctx, pool, open); err == nil {
		t.Fatal("opened before ACK")
	}
	_, err = pool.Exec(ctx, `UPDATE aib_cp_fleet_sync_intents SET status='succeeded';
 INSERT INTO aib_cp_account_bindings(id,machine_id,harness_id,record) VALUES('b','m','codex','{"bindingGeneration":"op"}')`)
	if err != nil {
		t.Fatal(err)
	}
	if err = pgx.BeginFunc(ctx, pool, open); err != nil {
		t.Fatal(err)
	}
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		s, err := r.ValidateCaseTx(ctx, tx, binding)
		if err != nil {
			return err
		}
		var used int
		if err = tx.QueryRow(ctx, "SELECT aib_cp_occupied('m')").Scan(&used); err != nil || used != 1 {
			t.Fatal(used, err)
		}
		batch, err := prepareEvents(Ingest{Events: []contract.IncomingEvent{{EventID: "evt", Type: "worktree_ready", Data: map[string]any{"caseExecution": d.Execution, "cwd": d.ExpectedWorktreePath, "branch": "aib/case-case_x", "baseCommit": strings.Repeat("a", 40)}}}})
		if err != nil {
			return err
		}
		if _, err = appendTx(ctx, tx, &s, batch, nil, now); err != nil {
			return err
		}
		if s.CaseBaseCommit == "" {
			t.Fatal("unbound baseline")
		}
		_, queued, err := r.RetireTx(ctx, tx, binding, now)
		if err == nil && !queued {
			t.Fatal("live session requires close")
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { _, err := r.ValidateCaseTx(ctx, tx, binding); return err }); err == nil {
		t.Fatal("accepted late report")
	}
}

func TestResidentRuntimeScopesPG(t *testing.T) {
	pool := casePool(t)
	ctx := t.Context()
	r := New(pool, nil)
	_, err := pool.Exec(ctx, `INSERT INTO aib_cp_machines(id,instance_id,record) VALUES('m','i','{"machine":{}}');
 INSERT INTO aib_cp_resident_agents(id,owner_id,epoch,active_session_id,record) VALUES('agt_one','u',2,'s','{"scope":"personal","enabled":true}')`)
	if err != nil {
		t.Fatal(err)
	}
	token := "asess_fixture"
	_, err = pool.Exec(ctx, `INSERT INTO aib_cp_sessions(id,owner_id,machine_id,instance_id,status,resident_id,resident_epoch,runtime_token_hash,meta)
 VALUES('s','u','m','i','running','agt_one',2,$1,'{"automationScopes":["project_delegate","automation_config"],"session":{"residentScope":"personal"}}')`, digest([]byte(token)))
	if err != nil {
		t.Fatal(err)
	}
	check := func(scope string) error {
		return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { _, err := r.RuntimeScopeTx(ctx, tx, token, scope, true); return err })
	}
	for _, scope := range []string{"project_delegate", "automation_config"} {
		if err := check(scope); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = pool.Exec(ctx, `UPDATE aib_cp_resident_agents SET epoch=3`); err != nil {
		t.Fatal(err)
	}
	if check("project_delegate") == nil {
		t.Fatal("prior Resident epoch authorized")
	}
	if _, err = pool.Exec(ctx, `UPDATE aib_cp_sessions SET meta=meta-'automationScopes'`); err != nil {
		t.Fatal(err)
	}
	if check("automation_config") == nil {
		t.Fatal("implicit automation grant")
	}
}
