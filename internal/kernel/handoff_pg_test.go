package kernel

import (
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestPGPreplannedMilestones(t *testing.T) {
	ctx := t.Context()
	s := pgStore(t)
	changes := fixture(t)
	var parent Protocol
	for _, p := range fixture(t).Protocols {
		if p.ID == "supervisor-refactor/v1" {
			parent = p
		}
	}
	parent.ID = "preplanned/v1"
	parent.Entry = "integrated"
	delete(parent.Nodes, "plan")
	changes.Protocols = append(changes.Protocols, parent)
	check(t, approve(ctx, s, draft(t, s, 0, changes)))
	leaf := HandoffChildPlan{Key: "leaf", Title: "Code", Objective: "Implement", ProtocolID: "code-change/v1"}
	first := HandoffChildPlan{Key: "one", Title: "Phase one", Objective: "Integrate", ProtocolID: parent.ID, Children: []HandoffChildPlan{leaf}}
	second := first
	second.Key = "two"
	second.DependsOn = []string{first.Key}
	var root Case
	var tree []object
	check(t, pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		cfg, err := loadConfig(ctx, tx, project, 1)
		if err != nil {
			return err
		}
		cmd := CreateCase{Actor: user, Scope: project, WorkspaceID: "ws", Title: "Root", Objective: "Deliver", ProtocolID: "supervisor-refactor/v1"}
		plan, count, err := s.planTree(ctx, tx, cfg, HandoffSource{Base: Base{WorkspaceID: "ws", Repo: "repo"}}, cmd, []HandoffChildPlan{second, first})
		if err != nil {
			return err
		}
		if count != 5 {
			t.Fatalf("got %d nodes", count)
		}
		root, tree, err = s.CreateTreeTx(ctx, tx, plan, 1, Case{})
		return err
	}))
	if root.NodeID != "integrated" || root.Visits["plan"] != 0 || root.ChildCount != 2 || root.Execution != nil {
		t.Fatal(root.State)
	}
	load := func(id string) Case { c, e := Load(ctx, s.Pool, id, false); check(t, e); return c }
	one, two := tree[0]["id"].(string), tree[1]["id"].(string)
	if c := load(two); len(c.DependsOn) != 1 || c.DependsOn[0] != one {
		t.Fatal(c.State)
	}
	// Poll dependencies before the root has a HEAD. No child may prepare early.
	run := func(id, kind string) {
		t.Helper()
		effects, err := s.Pending(ctx)
		check(t, err)
		for _, e := range effects {
			if e.CaseID == id && e.Kind == kind {
				check(t, s.ProcessEffect(ctx, e))
				return
			}
		}
		t.Fatal("missing effect", id, kind)
	}
	run(one, "dependencies")
	run(root.ID, "case_prepare")
	run(root.ID, "case_prepare")
	run(one, "dependencies")
	run(one, "case_prepare")
	run(one, "case_prepare")
	a, b := load(one), load(two)
	if a.BaseCommit != merged || a.IntegrationHead != merged || b.BaseCommit != "" || b.QueueReason != "dependencies" {
		t.Fatal(a.State, b.State)
	}
	for id := range a.Children {
		run(id, "dependencies")
		s.Clock = func() time.Time { return at.Add(2 * time.Second) }
		check(t, s.Step(ctx, id))
		check(t, s.Step(ctx, id))
		if c := load(id); c.BaseCommit != merged || c.Execution == nil {
			t.Fatal(c.State)
		}
	}
	for id := range b.Children {
		run(id, "dependencies")
		if c := load(id); c.BaseCommit != "" || c.QueueReason != "dependencies" {
			t.Fatal(c.State)
		}
	}
	for _, id := range []string{root.ID, one, two} {
		c := load(id)
		events, err := s.ListEvents(ctx, id, 0, 200)
		check(t, err)
		replay, err := Replay(c.Snapshot, events)
		check(t, err)
		if hash(replay) != hash(c.State) {
			t.Fatal("replay mismatch", id)
		}
	}
}

func TestMilestonePlanLimits(t *testing.T) {
	s := fakeStore()
	root := CreateCase{Actor: user, Scope: project, Title: "Milestone", Objective: "Coordinate", ProtocolID: "milestone/v1"}
	gate := Node{Kind: "gate", Mode: "rule", Checks: []Check{{Kind: "childrenIntegrated"}}, Next: map[string]string{"pass": "$succeeded", "fail": "$failed"}}
	review := Node{Kind: "gate", Mode: "human", Next: map[string]string{"approve": "$succeeded", "reject": "$failed"}}
	cfg := candidate{Scope: project, Protocols: map[string]Protocol{
		root.ProtocolID: {ID: root.ProtocolID, Entry: "integrated", Nodes: map[string]Node{"integrated": gate}},
		"review/v1":     {ID: "review/v1", Entry: "review", Nodes: map[string]Node{"review": review}},
	}}
	leaf := HandoffChildPlan{Key: "step", ProtocolID: "review/v1", Title: "Check", Objective: "Review"}
	plan := func(children []HandoffChildPlan) error {
		node, _, err := s.planTree(t.Context(), nil, cfg, HandoffSource{}, root, children)
		if err == nil && node.snapshot.Code {
			t.Fatal("non-code milestone required a worktree")
		}
		return err
	}
	invalid := func(children ...HandoffChildPlan) {
		t.Helper()
		if err := plan(children); code(err) != "INVALID_ARGUMENT" {
			t.Fatal("expected invalid argument", err)
		}
	}
	invalid(leaf, leaf)
	invalid(HandoffChildPlan{Key: " "})
	many := make([]HandoffChildPlan, 32)
	for i := range many {
		many[i] = leaf
		many[i].Key = strconv.Itoa(i)
	}
	check(t, plan(many[:31]))
	invalid(many...)
	nest := func(child HandoffChildPlan) HandoffChildPlan {
		return HandoffChildPlan{Key: "step", ProtocolID: root.ProtocolID, Title: "Group", Objective: "Coordinate", Children: []HandoffChildPlan{child}}
	}
	check(t, plan([]HandoffChildPlan{nest(nest(leaf))}))
	invalid(nest(nest(nest(leaf))))
	result := Evaluate(ProtocolSnapshot{Protocol: cfg.Protocols[root.ProtocolID]}, State{CaseCard: CaseCard{NodeID: "integrated"}, Children: map[string]ChildSettled{"one": {Status: "succeeded"}}})
	if result.Outcome != "pass" {
		t.Fatal("non-code milestone failed", result)
	}
}
