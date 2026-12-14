package workspaces

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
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

func TestCaseMergePG(t *testing.T) {
	ctx := t.Context()
	pool := casePool(t)
	now := time.Now().UTC()
	_, err := pool.Exec(ctx, `INSERT INTO aib_cp_machines(id,instance_id,record) VALUES('m','i','{"machine":{"os":"linux","caseExecutionVersion":1}}');
 INSERT INTO aib_cp_workspaces(id,machine_id,owner_id,status,path,record) VALUES('w','m','u','ready','/repo','{"workspace":{"kind":"main"}}');
 INSERT INTO aib_cp_sessions(id,machine_id,instance_id,workspace_id,meta) VALUES('s','m','i','w','{"session":{"caseExecution":{"caseId":"case_p"},"worktree":true,"cwd":"/tree","worktreeBranch":"aib/case-case_p","caseBaseCommit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}')`)
	if err != nil {
		t.Fatal(err)
	}
	r := New(pool)
	x := CaseExecution{"case_p", 1, 2, "join"}
	d := GitDispatch{Target: Node{"m", "i"}, Kind: CaseMerge, Execution: x, WorktreeSessionID: "s", WorkspaceID: "w", CommandID: "cmd", ExpectedHead: strings.Repeat("a", 40), CandidateCommit: strings.Repeat("b", 40)}
	enqueue := func(tx pgx.Tx) error {
		c, err := r.EnqueueTx(ctx, tx, d, now)
		if c.SessionID != "" {
			t.Error("session-level Git command")
		}
		return err
	}
	if err = pgx.BeginFunc(ctx, pool, enqueue); err != nil {
		t.Fatal(err)
	}
	if err = pgx.BeginFunc(ctx, pool, enqueue); err == nil {
		t.Fatal("parallel merge")
	}
	g := GitObservation{Execution: x, WorkspaceID: "w", Branch: "aib/case-case_p", Head: strings.Repeat("c", 40), Before: d.ExpectedHead, Child: d.CandidateCommit, Clean: true}
	raw, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = r.Settle(ctx, d.Target, d.CommandID, Result{OK: true, Value: raw}, now); err != nil {
		t.Fatal(err)
	}
	got, err := r.Result(ctx, d.CommandID, x)
	if err != nil || got.Head != g.Head {
		t.Fatal(got, err)
	}
	x.LeaseEpoch++
	if _, err = r.Result(ctx, d.CommandID, x); err == nil {
		t.Fatal("wrong epoch")
	}
}

func TestCaseJudgePaths(t *testing.T) {
	g := GitObservation{Clean: true, Hash: strings.Repeat("a", 64), Paths: []string{"src/new.go", "tests/old.go"}}
	if g.JudgePathsUnchanged([]string{"tests/**"}) || g.JudgePathsUnchanged([]string{"src/new.go"}) || !g.JudgePathsUnchanged([]string{"test/**"}) {
		t.Fatal("invalid judge comparison")
	}
}

func TestMergeConflictCheckpoint(t *testing.T) {
	in := GitPayload{Execution: CaseExecution{"case_p", 1, 2, "merge"}, WorkspaceID: "ws", Expected: strings.Repeat("a", 40), Candidate: strings.Repeat("b", 40)}
	g := GitObservation{Execution: in.Execution, WorkspaceID: "ws", Branch: "aib/case-case_p", Head: in.Expected, Before: in.Expected, Child: in.Candidate, Clean: true, ConflictFiles: []string{"src/a.go"}}
	verify := func() error {
		data, err := json.Marshal(g)
		if err != nil {
			t.Fatal(err)
		}
		_, err = verifyGit(CaseMerge, in, data)
		return err
	}
	if err := verify(); err != nil {
		t.Fatal(err)
	}
	g.Head = strings.Repeat("c", 40)
	if verify() == nil {
		t.Fatal("conflict moved HEAD")
	}
	g.Head = in.Expected
	for _, files := range [][]string{nil, {"../escape"}, {"b", "a"}, {"a", "a"}} {
		g.ConflictFiles = files
		if verify() == nil {
			t.Fatal(files)
		}
	}
}

func TestPreparedCaseMergePG(t *testing.T) {
	ctx := t.Context()
	pool := casePool(t)
	now := time.Now().UTC()
	_, err := pool.Exec(ctx, `INSERT INTO aib_cp_machines(id,instance_id,record) VALUES('m','i','{"machine":{"os":"linux","caseExecutionVersion":1}}');
 INSERT INTO aib_cp_workspaces(id,machine_id,owner_id,status,path,record) VALUES('w','m','u','ready','/repo','{"workspace":{"kind":"main"}}')`)
	if err != nil {
		t.Fatal(err)
	}
	repo := New(pool)
	d := GitDispatch{Target: Node{"m", "i"}, Execution: CaseExecution{"case_p", 1, 1, "integrated"}, WorkspaceID: "w", CommandID: "prepare_case_p", Kind: CasePrepare}
	enqueue := func() Command {
		t.Helper()
		var cmd Command
		err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			var err error
			cmd, err = repo.EnqueueTx(ctx, tx, d, now)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return cmd
	}
	prepare := enqueue()
	base := strings.Repeat("a", 40)
	g := GitObservation{Execution: d.Execution, WorkspaceID: "w", Branch: "aib/case-case_p", Head: base, Base: base, Clean: true, WorktreePath: "/other"}
	settle := func() error {
		raw, err := json.Marshal(g)
		if err != nil {
			return err
		}
		_, err = repo.Settle(ctx, d.Target, d.CommandID, Result{OK: true, Value: raw}, now)
		return err
	}
	if settle() == nil {
		t.Fatal("accepted unrelated worktree")
	}
	g.WorktreePath = prepare.Payload["worktreePath"].(string)
	if err := settle(); err != nil {
		t.Fatal(err)
	}
	d.Kind, d.CommandID, d.ExpectedHead, d.CandidateCommit = CaseMerge, "merge_cmd", base, strings.Repeat("b", 40)
	if cmd := enqueue(); cmd.Payload["cwd"] != "/repo/.aib-worktrees/case_p" {
		t.Fatal(cmd)
	}
}
