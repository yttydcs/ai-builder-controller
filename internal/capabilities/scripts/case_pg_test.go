package scripts

import (
	"os"
	"path/filepath"
	"testing"
	"time"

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
	files, err := filepath.Glob("../../control/schema/*.sql")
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

func TestCaseScriptPG(t *testing.T) {
	pool := casePool(t)
	ctx := t.Context()
	s := &Store{pg: pool, now: time.Now, active: map[string]int{}}
	if _, err := pool.Exec(ctx, scriptDDL); err != nil {
		t.Fatal(err)
	}
	_, err := pool.Exec(ctx, `INSERT INTO aib_cp_machines(id,instance_id,record) VALUES('m','i','{"machine":{"capacity":1,"caseExecutionVersion":1}}');
 INSERT INTO aib_cp_case_placement(reservation_id,machine_id,instance_id,case_id,attempt,node_id,lease_epoch,state,created_at)
 VALUES('p','m','i','case_x',1,'probe',1,'preparing',now());
 INSERT INTO aib_scripts(id,scope,owner_id,name,runtime,exec_mode,code,authorized_by,created_at,updated_at)
 VALUES('script_probe','personal','u','test','shell','inline','echo ok','u',now(),now())`)
	if err != nil {
		t.Fatal(err)
	}
	d := ExecDispatch{ReservationID: "p", Execution: CaseExecution{"case_x", 1, 1, "probe"}, MachineID: "m", InstanceID: "i", RunOn: "fleet", RunAs: "u", Scope: "personal", ScriptID: "script_probe", ScriptVersion: 1, TimeoutSeconds: 10}
	var b ExecutionBinding
	enqueue := func(tx pgx.Tx) error { var e error; b, e = s.EnqueueTx(ctx, tx, d); return e }
	if err = pgx.BeginFunc(ctx, pool, enqueue); err == nil {
		t.Fatal("unapproved script")
	}
	_, err = pool.Exec(ctx, `UPDATE aib_scripts SET case_purpose='read_only',case_metrics='{healthy}';`+versionsDDL+`UPDATE aib_scripts SET version=3,code='changed';`)
	if err != nil {
		t.Fatal(err)
	}
	d.ScriptVersion = 2
	if err = pgx.BeginFunc(ctx, pool, enqueue); err == nil {
		t.Fatal("wrong version")
	}
	d.ScriptVersion = 1
	if err = pgx.BeginFunc(ctx, pool, enqueue); err != nil {
		t.Fatal(err)
	}
	worker := &Executor{ID: "m", Name: "fixture", Instance: "i"}
	rt := Runtime{Authorized: func(ScriptRun) bool { return true }, Pick: func(ScriptDetail, ScriptRun, bool) (*Executor, *Executor) { return worker, worker }, Touch: func(string, time.Time) {}}
	if err = s.AdvanceScripts(ctx, rt); err != nil {
		t.Fatal(err)
	}
	cmds, err := s.ScriptCommands(ctx, "m", "i")
	if err != nil || len(cmds) != 1 || cmds[0].Payload["caseExecution"] != d.Execution {
		t.Fatal(cmds, err)
	}
	if _, err = pool.Exec(ctx, `INSERT INTO aib_script_run_logs(run_id,seq,stream,chunk,created_at) VALUES($1,1,'stdout','{"healthy":1}',now())`, b.RunID); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `UPDATE aib_script_runs SET status='succeeded',exit_code=0,started_at=now(),finished_at=now(),payload_sent=true WHERE id=$1`, b.RunID); err != nil {
		t.Fatal(err)
	}
	obs, err := s.Result(ctx, b)
	if err != nil || obs.ExitCode == nil || obs.FailureReason != "" || obs.Metrics["healthy"] != 1 {
		t.Fatal(obs, err)
	}
	for _, tc := range []struct {
		truncated bool
		size      int
		reason    string
	}{
		{true, 100, "case_metrics_truncated"},
		{false, 65537, "case_metrics_too_large"},
	} {
		if _, err = pool.Exec(ctx, `UPDATE aib_script_runs SET log_truncated=$2, log_bytes=$3 WHERE id=$1`, b.RunID, tc.truncated, tc.size); err != nil {
			t.Fatal(err)
		}
		obs, err = s.Result(ctx, b)
		if err != nil || !Done(obs.Status) || obs.ExitCode == nil || *obs.ExitCode != 0 || obs.FailureReason != tc.reason || len(obs.Metrics) != 0 {
			t.Fatal(obs, err)
		}
	}
	var used int
	if err = pool.QueryRow(ctx, `SELECT aib_cp_occupied('m')`).Scan(&used); err != nil || used != 1 {
		t.Fatal(used, err)
	}
	if _, err = pool.Exec(ctx, `DELETE FROM aib_cp_case_placement WHERE reservation_id='p'`); err != nil {
		t.Fatal(err)
	}
	if err = s.ApplyScriptEvent(ctx, rt, "m", b.RunID, NodeEvent{InstanceID: "i", Seq: 1, Type: "finished"}); err != nil {
		t.Fatal(err)
	}
	b.Execution.LeaseEpoch++
	if err = s.Cancel(ctx, b); err == nil {
		t.Fatal("stale cancel")
	}
}
