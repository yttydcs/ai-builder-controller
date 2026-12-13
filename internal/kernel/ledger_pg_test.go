package kernel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func pgStore(t *testing.T) *Store {
	t.Helper()
	dsn := os.Getenv("AIB_TEST_POSTGRES_DSN")
	if dsn == "" {
		if os.Getenv("AIB_TEST_REQUIRE_SERVICES") == "1" {
			t.Fatal("Missing AIB_TEST_POSTGRES_DSN")
		}
		t.Skip("PostgreSQL not configured")
	}
	ctx := context.Background()
	admin, e := pgx.Connect(ctx, dsn)
	check(t, e)
	schema := newID("kernel_a_")
	_, e = admin.Exec(ctx, "create schema "+schema)
	check(t, e)
	t.Cleanup(func() {
		defer admin.Close(ctx)
		_, e := admin.Exec(ctx, "drop schema "+schema+" cascade")
		check(t, e)
		var exists bool
		check(t, admin.QueryRow(ctx, "select exists(select 1 from pg_namespace where nspname=$1)", schema).Scan(&exists))
		if exists {
			t.Fatal("Schema left behind")
		}
	})
	cfg, e := pgxpool.ParseConfig(dsn)
	check(t, e)
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, e := pgxpool.NewWithConfig(ctx, cfg)
	check(t, e)
	t.Cleanup(pool.Close)
	s := fakeStore()
	s.Pool = pool
	check(t, pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return MigrateTx(ctx, tx) }))
	return s
}

func code(e error) string {
	var p *contract.Problem
	if errors.As(e, &p) {
		return string(p.Code)
	}
	return fmt.Sprint(e)
}

func draft(t *testing.T, s *Store, v int64, ch ChangeSet) Draft {
	t.Helper()
	var d Draft
	ctx := t.Context()
	check(t, pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		var e error
		d, e = s.ApplyTx(ctx, tx, user, DraftInput{project, v, ch})
		return e
	}))
	return d
}

func approve(ctx context.Context, s *Store, d Draft) error {
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		_, e := s.DecideDraftTx(ctx, tx, user, DraftDecision{d.DraftID, d.CandidateHash, d.BaseVersion, "approve"})
		return e
	})
}

func createCase(t *testing.T, s *Store, protocol string) Case {
	t.Helper()
	ctx := t.Context()
	var c Case
	check(t, pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		var e error
		c, e = s.CreateTx(ctx, tx, CreateCase{Actor: user, Scope: project, ProtocolID: protocol, WorkspaceID: "ws", Title: "Title", Objective: "Test"})
		return e
	}))
	return c
}

func add(ctx context.Context, s *Store, cmd AppendEvent) (AppendResult, error) {
	var out AppendResult
	e := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error { var e error; out, e = s.AppendTx(ctx, tx, cmd); return e })
	return out, e
}

func TestPGPublishLedger(t *testing.T) {
	s := pgStore(t)
	ctx := t.Context()
	ch := fixture(t)
	a := draft(t, s, 0, ch)
	b := draft(t, s, 0, ch)
	errs := make(chan error, 16)
	for _, d := range []Draft{a, b} {
		go func() { errs <- approve(ctx, s, d) }()
	}
	first, second := <-errs, <-errs
	if first != nil {
		first, second = second, first
	}
	check(t, first)
	if code(second) != "CONFIG_VERSION_STALE" {
		t.Fatal(second)
	}
	c := createCase(t, s, "incident-auto/v1")
	signal := func(i int) AppendEvent {
		return system(c.ID, "signal_received", fmt.Sprintf("route:%d", i), Signal{fmt.Sprint(i), "source", "route", "root", 0, "signal"})
	}
	for i := range 12 {
		go func() { _, e := add(ctx, s, signal(i)); errs <- e }()
	}
	for range 12 {
		check(t, <-errs)
	}
	replay, e := add(ctx, s, signal(1))
	check(t, e)
	if !replay.Replayed || replay.Case.LastSeq != 13 || replay.Case.SignalCount != 12 {
		t.Fatal(replay)
	}
	conflict := signal(2)
	conflict.IdempotencyKey = "route:1"
	_, e = add(ctx, s, conflict)
	if code(e) != "IDEMPOTENCY_CONFLICT" {
		t.Fatal(e)
	}
	check(t, s.Step(ctx, c.ID))
	running, e := Load(ctx, s.Pool, c.ID, false)
	check(t, e)
	if running.Execution == nil {
		t.Fatal(running.Status)
	}
	r := *running.Execution
	r.LeaseEpoch--
	cmd := system(c.ID, "execution_finished", "stale", Finished{NodeID: r.NodeID, Result: "ok", FinishedRef: r.ExternalID})
	cmd.Execution = &r
	_, e = add(ctx, s, cmd)
	if code(e) != "CASE_LEASE_STALE" {
		t.Fatal(e)
	}
	recovered := *s
	pending, e := recovered.Pending(ctx)
	check(t, e)
	if len(pending) != 1 {
		t.Fatal(pending)
	}
	check(t, recovered.ProcessEffect(ctx, pending[0]))
	check(t, recovered.ProcessEffect(ctx, pending[0]))
	current, e := Load(ctx, s.Pool, c.ID, false)
	check(t, e)
	if current.NodeID != "diagnose" || current.LeaseEpoch != 2 {
		t.Fatal(current.State)
	}
	ev, e := s.ListEvents(ctx, c.ID, 0, 200)
	check(t, e)
	state, e := Replay(current.Snapshot, ev)
	check(t, e)
	if string(raw(state)) != string(raw(current.State)) {
		t.Fatal("replay mismatch")
	}
	ch.Protocols[1].WakeBudgetPerHour = 5
	check(t, approve(ctx, s, draft(t, s, 1, ch)))
	newer := createCase(t, s, c.ProtocolID)
	if newer.ProtocolHash == c.ProtocolHash {
		t.Fatal("unchanged snapshot")
	}
	check(t, pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error { _, e := s.RollbackTx(ctx, tx, user, RollbackInput{project, 1, 2}); return e }))
	old := createCase(t, s, c.ProtocolID)
	if old.ProtocolHash != c.ProtocolHash || old.ConfigVersion != 3 {
		t.Fatal("rollback lost pin")
	}
	check(t, pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error { return MigrateTx(ctx, tx) }))
	_, e = Load(ctx, s.Pool, c.ID, false)
	check(t, e)
}

func TestPGDryRun(t *testing.T) {
	s := pgStore(t)
	ctx := t.Context()
	ch := fixture(t)
	ch.Routes = []json.RawMessage{json.RawMessage(`{"id":"route","name":"fixture","targets":[{"targetKind":"protocol","targetId":"incident-auto/v1","targetConfig":{"activeKey":{"fields":["sourceId"]},"coalesceSeconds":1,"cooldownSeconds":10}}]}`)}
	counts := func() string {
		var b strings.Builder
		for _, table := range strings.Fields("agent_profiles protocols automation_releases automation_heads automation_drafts cases case_dependencies case_events case_effects case_resource_slots case_inbox") {
			var n int
			check(t, s.Pool.QueryRow(ctx, "select count(*) from aib_"+table).Scan(&n))
			fmt.Fprintf(&b, "%d,", n)
		}
		return b.String()
	}
	before := counts()
	in := DryRunInput{Scope: project, Changes: ch, History: &History{"source", at, at.Add(time.Hour)}}
	v, e := s.DryRun(ctx, user, project, in)
	check(t, e)
	if v.Created != 1 || len(v.Stops) != 1 || v.Stops[0].NodeID != "snapshot" {
		t.Fatal(v)
	}
	in.History = nil
	in.Simulation = &SimEvents{[]Trigger{{"1", "event", at, "source", "", "", ""}, {"2", "event", at, "source", "", "", ""}}}
	in.Outcomes = []Outcome{{"snapshot", 1, "exec", raw(SimExec{})}, {"diagnose", 1, "agent", raw(Claim{Summary: "ok"})}, {"probe", 1, "exec", raw(SimExec{Metrics: map[string]float64{"healthy": 1}})}}
	v, e = s.DryRun(ctx, user, project, in)
	check(t, e)
	if v.Created != 1 || v.Merged != 1 || len(v.Stops) != 0 || v.Trace[len(v.Trace)-1].Kind != "timer_fired" {
		t.Fatal(v)
	}
	if counts() != before {
		t.Fatal("dry run wrote data")
	}
}

func TestPGResourceRace(t *testing.T) {
	s := pgStore(t)
	ctx := t.Context()
	ch := fixture(t)
	n := ch.Protocols[1].Nodes["snapshot"]
	n.ResourceKey = "serial"
	ch.Protocols[1].Nodes["snapshot"] = n
	check(t, approve(ctx, s, draft(t, s, 0, ch)))
	a := createCase(t, s, "incident-auto/v1")
	b := createCase(t, s, a.ProtocolID)
	errs := make(chan error, 2)
	for _, c := range []Case{a, b} {
		go func() { errs <- s.Step(ctx, c.ID) }()
	}
	check(t, <-errs)
	check(t, <-errs)
	var slots, busy int
	check(t, s.Pool.QueryRow(ctx, "select count(*) from aib_case_resource_slots").Scan(&slots))
	check(t, s.Pool.QueryRow(ctx, "select count(*) from aib_cases where projection->>'queueReason'='resource_busy'").Scan(&busy))
	if slots != 1 || busy != 1 {
		t.Fatal(slots, busy)
	}
}

func TestPGTreeDecisions(t *testing.T) {
	t.Run("automatic", func(t *testing.T) { testTreeDecisions(t, 1) })
	t.Run("exhausted", func(t *testing.T) { testTreeDecisions(t, 0) })
}
func testTreeDecisions(t *testing.T, budget int) {
	ctx := t.Context()
	s := pgStore(t)
	ch := fixture(t)
	ch.Protocols[0].MaxLoops = budget
	delete(ch.Protocols[0].Nodes["review"].Next, "retry")
	check(t, approve(ctx, s, draft(t, s, 0, ch)))
	load := func(id string) Case { c, e := Load(ctx, s.Pool, id, false); check(t, e); return c }
	emit := func(c Case, kind string, x any) Case {
		t.Helper()
		cmd := system(c.ID, kind, fmt.Sprintf("node:%s:%d", kind, c.LastSeq), x)
		cmd.Execution = c.Execution
		out, e := add(ctx, s, cmd)
		check(t, e)
		return out.Case
	}
	g := newTreeFixture(t)
	s.Git = g
	s.Sessions = g
	base := g.base
	parent := createCase(t, s, "supervisor-refactor/v1")
	check(t, s.Step(ctx, parent.ID))
	parent = load(parent.ID)
	parent = emit(parent, "base_pinned", Base{"repo", "ws", base, "main"})
	g.git(g.repo, "worktree", "add", "-b", parent.IntegrationBranch, g.root, base)
	s.Scripts = verifiedTree{git: g, parent: parent.ID}
	parent = emit(parent, "integration_ready", IntegrationReady{"repo", parent.IntegrationBranch, base, 0})
	spawn := func(key string, deps ...string) (Case, error) {
		var c Case
		e := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
			var e error
			c, e = s.CreateTx(ctx, tx, CreateCase{Actor: user, Scope: project, ParentCaseID: parent.ID, ChildKey: key, Title: "child", Objective: "change", ProtocolID: "code-change/v1", DependsOn: deps})
			return e
		})
		return c, e
	}
	child, e := spawn("first")
	check(t, e)
	again, e := spawn("first")
	check(t, e)
	if again.ID != child.ID {
		t.Fatal("duplicate child")
	}
	if _, e = spawn("bad", "future"); code(e) != "INVALID_PROTOCOL" {
		t.Fatal(e)
	}
	parallel, e := spawn("parallel")
	check(t, e)
	dependent, e := spawn("second", child.ID, parallel.ID)
	check(t, e)
	if dependent.Status != "waiting_dependencies" {
		t.Fatal(dependent.Status)
	}
	finish := func(c Case) Case {
		c = emit(c, "claim_recorded", Claim{Summary: "done"})
		return emit(c, "execution_finished", Finished{NodeID: c.NodeID, Result: "reported", FinishedRef: c.Execution.ExternalID})
	}
	parent = finish(load(parent.ID))
	if parent.QueueReason != "children" {
		t.Fatal(parent.Status)
	}
	if _, e = spawn("late"); code(e) != "FORBIDDEN" {
		t.Fatal(e)
	}
	effect := func(kind string) {
		t.Helper()
		list, e := s.Pending(ctx)
		check(t, e)
		for _, x := range list {
			if x.Kind == kind {
				check(t, s.ProcessEffect(ctx, x))
				return
			}
		}
		t.Fatal("missing effect", kind, list)
	}
	check(t, s.Step(ctx, child.ID))
	check(t, s.Step(ctx, parallel.ID))
	if load(child.ID).Execution == nil || load(parallel.ID).Execution == nil {
		t.Fatal("siblings did not overlap")
	}
	decision := func(c Case, option string) error {
		return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
			_, err := s.RecordDecisionTx(ctx, tx, user, c.ID, DecisionInput{c.Packet.ID, c.Packet.ExpectedSeq, option, ""}, c.Packet.ID)
			return err
		})
	}
	var stale Case
	for i, item := range []Case{child, parallel, parallel, dependent} {
		check(t, s.Step(ctx, item.ID))
		c := load(item.ID)
		if c.Execution == nil {
			t.Fatal("not dispatched", c.Status, c.QueueReason)
		}
		if i < 2 && c.BaseCommit != base || i >= 2 && c.BaseCommit != load(parent.ID).IntegrationHead {
			t.Fatal("wrong worktree base")
		}
		if i == 2 && (g.agent.CaseID != c.ID || g.agent.StartCommit != c.BaseCommit || !strings.Contains(g.agent.Objective, stale.Candidate) || !strings.Contains(g.agent.Objective, "first") || !strings.Contains(g.agent.Objective, c.BaseCommit)) {
			t.Fatal("missing conflict dispatch", g.agent)
		}
		file := []string{"first", "first", "second", "third"}[i]
		candidateHead := g.change(c, file)
		c = emit(c, "fact_recorded", Fact{"git_diff", c.NodeID, *c.Execution, candidateHead, raw(GitDiff{c.BaseCommit, candidateHead, digest(nil), []string{file}, true, true})})
		c = emit(c, "candidate_pinned", Candidate{candidateHead, c.LastSeq})
		c = finish(c)
		check(t, s.Step(ctx, c.ID))
		effect("script")
		check(t, s.Step(ctx, c.ID))
		c = load(c.ID)
		if c.Status != "waiting_human" || c.Packet == nil {
			t.Fatal(c.Status, c.NodeID)
		}
		packet := c.Packet
		c = emit(c, "signal_received", Signal{"event", "source", "route", "root", 0, "update"})
		decide := func(via, option string) (AppendResult, error) {
			var out AppendResult
			a := user
			a.Via = via
			e := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
				var e error
				out, e = s.RecordDecisionTx(ctx, tx, a, c.ID, DecisionInput{packet.ID, packet.ExpectedSeq, option, ""}, via)
				return e
			})
			return out, e
		}
		if i == 2 {
			if c.Facts["script_exit:verify"].Seq <= stale.LastSeq || c.Facts["git"].Seq <= stale.LastSeq || !c.Verified {
				t.Fatal("missing fresh acceptance")
			}
			if stale.Packet.ID == c.Packet.ID {
				t.Fatal("approval reused after conflict")
			}
			err := decision(stale, "approve")
			if err != nil && code(err) != "DECISION_ALREADY_RECORDED" {
				t.Fatal(err)
			}
			if load(c.ID).Status != "waiting_human" {
				t.Fatal("stale approval released new head")
			}
		}
		first, e := decide("feishu", "approve")
		check(t, e)
		again, e := decide("dashboard", "approve")
		check(t, e)
		if !again.Replayed || again.Event.Seq != first.Event.Seq {
			t.Fatal("duplicate decision")
		}
		if _, e = decide("dashboard", "reject"); code(e) != "DECISION_ALREADY_RECORDED" {
			t.Fatal(e)
		}
		effect("settle")
		effect("merge")
		effect("merge")
		if i == 1 {
			stale = c
			p := load(parent.ID)
			retry := load(c.ID)
			if budget == 0 {
				if p.Packet == nil || p.Packet.Reason != "merge_conflict" || p.Packet.Conflict == nil || p.Packet.Conflict.ChildID != c.ID || strings.Join(p.Packet.Conflict.Files, ",") != "first" || retry.Status != "blocked" {
					t.Fatal("missing conflict packet", p.Packet, retry.Status)
				}
				check(t, decision(p, "retry"))
				retry = load(c.ID)
			} else if p.Packet != nil || p.QueueReason != "children" || p.Children[c.ID].Status != "queued" {
				t.Fatal("unexpected intervention", p.State)
			}
			if retry.Attempt != 2 || retry.Loops != budget || retry.Candidate != "" || retry.Approved || retry.Verified || len(retry.Facts) != 0 || retry.BaseCommit != p.IntegrationHead || retry.Status != "queued" {
				t.Fatal("bad retry", retry.State)
			}
			continue
		}
		effect("settle")
		if load(item.ID).Status != "succeeded" {
			t.Fatal("not integrated")
		}
		if i == 2 {
			effect("dependencies")
			s.Clock = func() time.Time { return at.Add(2 * time.Second) }
			check(t, s.Step(ctx, dependent.ID))
		}
	}
	parent = load(parent.ID)
	if !parent.allChildren() || parent.IntegrationHead != g.git(g.root, "rev-parse", "HEAD") || Evaluate(parent.Snapshot, parent.State).Outcome != "pass" {
		t.Fatal(parent.State)
	}
	check(t, s.Step(ctx, parent.ID))
	if load(parent.ID).NodeID != "verify" {
		t.Fatal("parent skipped verification")
	}
	check(t, s.Step(ctx, parent.ID))
	effect("script")
	check(t, s.Step(ctx, parent.ID))
	parent = load(parent.ID)
	if parent.Packet == nil || parent.Candidate != parent.IntegrationHead || !parent.Verified {
		t.Fatal("missing final verification", parent.Status, parent.QueueReason)
	}
	check(t, decision(parent, "approve"))
	done := load(parent.ID)
	if done.Status != "succeeded" || done.CompletionReason != "completed" || done.QueueReason != "" || done.Candidate != parent.IntegrationHead || done.IntegrationBranch != parent.IntegrationBranch {
		t.Fatal("root completion", done.State)
	}
	for _, c := range []Case{done, load(parallel.ID)} {
		ev, err := s.ListEvents(ctx, c.ID, 0, 200)
		check(t, err)
		state, err := Replay(c.Snapshot, ev)
		check(t, err)
		if hash(state) != hash(c.State) {
			t.Fatal("merge replay mismatch", c.ID)
		}
	}
}

func TestPGExpiredLeaseRetainsSlot(t *testing.T) {
	ctx := t.Context()
	s := pgStore(t)
	ch := fixture(t)
	n := ch.Protocols[1].Nodes["snapshot"]
	n.ResourceKey = "slot"
	n.TimeoutSeconds = 300
	ch.Protocols[1].Nodes["snapshot"] = n
	check(t, approve(ctx, s, draft(t, s, 0, ch)))
	c := createCase(t, s, "incident-auto/v1")
	check(t, s.Step(ctx, c.ID))
	c, e := Load(ctx, s.Pool, c.ID, false)
	check(t, e)
	s.Clock = func() time.Time { return at.Add(91 * time.Second) }
	cmd := system(c.ID, "lease_renewed", "late", Renew{at.Add(120 * time.Second)})
	cmd.Execution = c.Execution
	if _, e = add(ctx, s, cmd); code(e) != "CASE_LEASE_STALE" {
		t.Fatal(e)
	}
	check(t, s.Step(ctx, c.ID))
	lost, e := Load(ctx, s.Pool, c.ID, false)
	check(t, e)
	if lost.Attempt != 2 || lost.LeaseEpoch != 2 || lost.Execution != nil || lost.NextDueAt != nil {
		t.Fatal(lost)
	}
	count := func() int {
		var n int
		check(t, s.Pool.QueryRow(ctx, "select count(*) from aib_case_resource_slots").Scan(&n))
		return n
	}
	if count() != 1 {
		t.Fatal("slot released before stop confirmation")
	}
	list, e := s.Pending(ctx)
	check(t, e)
	if len(list) != 1 || list[0].Kind != "stop" {
		t.Fatal(list)
	}
	check(t, s.ProcessEffect(ctx, list[0]))
	if count() != 0 {
		t.Fatal("slot retained after stop")
	}
}

type projects struct{}

func (projects) ListProjects(context.Context, PersonalPrincipal, string) ([]VisibleProject, error) {
	return []VisibleProject{{"p", "project", true, nil}}, nil
}

func (projects) AuthorizeProjectWriteTx(_ context.Context, _ pgx.Tx, _ PersonalPrincipal, id string) error {
	if id != "p" {
		return missing()
	}
	return nil
}

func (projects) ProjectCaseInputTx(_ context.Context, _ pgx.Tx, _ PersonalPrincipal, in DelegateInput) (CreateCase, error) {
	return CreateCase{Scope: project, ProtocolID: in.ProtocolID}, nil
}

func TestPGDelegation(t *testing.T) {
	ctx := t.Context()
	s := pgStore(t)
	s.Delegation = projects{}
	check(t, approve(ctx, s, draft(t, s, 0, fixture(t))))
	principal := PersonalPrincipal{user, "origin"}
	var id string
	for range 2 {
		check(t, pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
			out, e := s.DelegateTx(ctx, tx, principal, DelegateInput{"p", "incident-auto/v1", "title", "objective", ""})
			if e != nil {
				return e
			}
			got := out.(object)["caseId"].(string)
			if id != "" && id != got {
				t.Fatal("duplicate case")
			}
			id = got
			return nil
		}))
	}
	_, e := add(ctx, s, system(id, "signal_received", "signal", Signal{"event", "source", "target", "root", 0, "signal"}))
	check(t, e)
	for _, seq := range []int64{2, 1} {
		check(t, pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error { return s.ReadInboxTx(ctx, tx, user, id, seq) }))
	}
	value, e := s.Query(ctx, user, Query{Kind: "inbox", Limit: 50})
	check(t, e)
	b := string(raw(value))
	if !strings.Contains(b, `"readSeq":2`) || strings.Contains(b, "objective") {
		t.Fatal(b)
	}
}

func TestPGNonCodeCompletion(t *testing.T) {
	s := pgStore(t)
	ctx := t.Context()
	profile := fixture(t).Profiles[1]
	profile.Defaults.Preferences[0].AccountPoolID = ""
	agent := Node{Kind: "agent", Profile: &Ref{profile.ID, 1}, TimeoutSeconds: 60, Next: map[string]string{"reported": "review", "error": "$failed"}}
	human := Node{Kind: "gate", Mode: "human", Prompt: "Approve?", Next: map[string]string{"approve": "$succeeded", "reject": "$failed"}}
	exec := Node{Kind: "exec", RunOn: "fleet", Script: &Ref{"load", 1}, TimeoutSeconds: 60, Next: map[string]string{"ok": "$succeeded", "error": "$failed"}}
	review := Protocol{SchemaVersion: 1, ID: "review/v1", Entry: "agent", Autonomy: "L0", WakeBudgetPerHour: 2, JudgePaths: []string{}, Observe: Observe{OnRegression: "fail"}, Nodes: map[string]Node{"agent": agent, "review": human}}
	write := review
	write.ID, write.Entry, write.Autonomy = "write/v1", "review", "L1"
	human.Next = map[string]string{"approve": "exec", "reject": "$failed"}
	write.Nodes = map[string]Node{"review": human, "exec": exec}
	changes := ChangeSet{Profiles: []AgentProfile{profile}, Protocols: []Protocol{review, write}}
	validation, e := s.Validate(ctx, user, project, changes)
	check(t, e)
	if !validation.Valid {
		t.Fatal(validation.Issues)
	}
	check(t, approve(ctx, s, draft(t, s, 0, changes)))
	for _, p := range changes.Protocols {
		c := createCase(t, s, p.ID)
		load := func() Case { v, e := Load(ctx, s.Pool, c.ID, false); check(t, e); return v }
		if p.Entry == "agent" {
			check(t, s.Step(ctx, c.ID))
			c = load()
			for _, cmd := range []AppendEvent{
				system(c.ID, "claim_recorded", "report", Claim{Summary: "ok"}),
				system(c.ID, "execution_finished", "complete", Finished{NodeID: c.NodeID, Result: "reported", FinishedRef: c.Execution.ExternalID}),
			} {
				cmd.Execution = c.Execution
				_, e := add(ctx, s, cmd)
				check(t, e)
			}
			c = load()
		}
		if c.Packet == nil {
			t.Fatal(c.State)
		}
		check(t, pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
			_, err := s.RecordDecisionTx(ctx, tx, user, c.ID, DecisionInput{c.Packet.ID, c.Packet.ExpectedSeq, "approve", ""}, c.Packet.ID)
			return err
		}))
		if p.Entry == "review" {
			check(t, s.Step(ctx, c.ID))
			pending, e := s.Pending(ctx)
			check(t, e)
			for _, x := range pending {
				check(t, s.ProcessEffect(ctx, x))
			}
		}
		if v := load(); v.Status != "succeeded" {
			t.Fatal(v.State)
		}
	}
}
