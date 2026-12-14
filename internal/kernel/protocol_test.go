package kernel

import (
	_ "embed"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestSchemaAndGraph(t *testing.T) {
	for _, p := range append(Templates(), fixture(t).Protocols...) {
		check(t, ValidateProtocol(p))
	}
	for _, mut := range []func(Protocol) Protocol{
		func(p Protocol) Protocol { p.MaxLoops = 0; return p },
		func(p Protocol) Protocol { p.Entry = "missing"; return p },
		func(p Protocol) Protocol { p.JudgePaths = []string{"../test"}; return p },
		func(p Protocol) Protocol { p.Nodes["implement"].Next["reported"] = "review"; return p },
		func(p Protocol) Protocol { p.Nodes["implement"].Next["error"] = "accept"; return p },
		func(p Protocol) Protocol { p.WakeBudgetPerHour = 61; return p },
		func(p Protocol) Protocol {
			p.Nodes["verify"].Next["ok"] = "verify"
			p.Nodes["verify"].Next["error"] = "verify"
			return p
		},
	} {
		if ValidateProtocol(mut(Templates()[0])) == nil {
			t.Fatal("invalid graph accepted")
		}
	}
	var c Claim
	for _, b := range []string{`{"summary":"a","exitCode":0}`, `{"summary":"a","Summary":"b"}`, `{"summary":"a","summary":"b"}`, `{"summary":null}`, `{"summary":"\ud800"}`} {
		if Decode([]byte(b), &c) == nil {
			t.Fatal(b)
		}
	}
	b, e := CanonicalJSON([]byte(`{"\ue000":2,"😀":-0,"x":"<>&","y":1e-7}`))
	check(t, e)
	if string(b) != `{"x":"<>&","y":1e-7,"😀":0,"":2}` {
		t.Fatal(string(b))
	}
	v := fixture(t).Profiles[0].Defaults
	f := false
	y := true
	if _, e = ResolveSettings(v, &Override{CanWriteCode: &f}, &Override{CanWriteCode: &y}); e == nil {
		t.Fatal("permission restored")
	}
}

func TestRank(t *testing.T) {
	m, _ := fake{}.Candidates(t.Context(), PlacementQuery{})
	a := m[0]
	b := a
	b.MachineID = "b"
	b.Used = 6
	old := b
	old.CaseExecutionVersion = 0
	v, _ := Rank(PlacementQuery{Kind: "exec", Affinity: "b"}, []MachineCandidate{a, b, old})
	if len(v) != 2 || v[0].MachineID != b.MachineID {
		t.Fatal(v)
	}
}

func TestReduceGolden(t *testing.T) {
	ch := fixture(t)
	s := fakeStore()
	cfg, _, e := s.build(t.Context(), nil, user, DraftInput{project, 0, ChangeSet{}})
	check(t, e)
	for _, v := range ch.Profiles {
		cfg.Profiles[v.ID] = v
		cfg.Manifest.Profiles[v.ID] = 1
	}
	for _, p := range ch.Protocols {
		cfg.Protocols[p.ID] = p
		t.Run(p.ID, func(t *testing.T) {
			snap, e := s.compile(t.Context(), nil, user, cfg, p.ID, nil)
			check(t, e)
			snap.Repo = "repo"
			snap.WorkspaceID = "ws"
			var state State
			var events []Event
			trace := []string{}
			emit := func(kind string, payload any) {
				t.Helper()
				v := Event{CaseID: "case_1", Seq: state.LastSeq + 1, Attempt: max(1, state.Attempt), Type: "case." + kind, RecordedAt: at, Payload: raw(payload)}
				if state.Status == "observing" {
					v.RecordedAt = *state.ObserveUntil
				}
				epoch := state.LeaseEpoch
				if kind == "lease_granted" {
					epoch++
				}
				if state.Execution != nil || kind == "lease_granted" {
					v.LeaseEpoch = &epoch
				}
				v.PayloadHash = eventHash(v)
				before := string(raw(state))
				next, err := Reduce(snap, state, v)
				check(t, err)
				if before != string(raw(state)) {
					t.Fatal("mutated previous state")
				}
				state = next
				events = append(events, v)
				trace = append(trace, kind)
			}
			emit("created", Created{"title", "objective", "owner", Origin{Kind: "direct"}, hash(snap), project, "", []string{}, "aib/case-case_1"})
			if snap.Code {
				emit("base_pinned", Base{"repo", "ws", base, "branch"})
			}
			for i := 0; i < 20 && !state.terminal(); i++ {
				n := p.Nodes[state.NodeID]
				id := state.NodeID
				if snap.Scripts[id].Purpose == "scoped_write" && !state.Approved {
					t.Fatal("scoped write lost input approval")
				}
				fact := func(k string, x any) { emit("fact_recorded", Fact{k, id, *state.Execution, state.Candidate, raw(x)}) }
				switch {
				case state.Status == "observing":
					emit("timer_fired", Timer{"observe", *state.ObserveUntil})
				case state.QueueReason == "children":
					emit("fact_recorded", Fact{"integration", id, ExecutionRef{CaseID: state.ID, NodeID: id, Attempt: 1, LeaseEpoch: state.LeaseEpoch}, "", raw(Integration{"child", candidateHead, base, merged, true})})
					emit("child_settled", ChildSettled{nil, "child", 3, "succeeded", candidateHead, merged})
				case n.Mode == "human":
					d := state.packet(snap)
					emit("decision_requested", d)
					emit("decision_recorded", Decision{d.ID, "approve", "", "dashboard"})
				case n.Mode == "rule":
					g := Evaluate(snap, state)
					if g.Outcome != "pass" {
						t.Fatal(g)
					}
					emit("gate_evaluated", g)
				default:
					emit("lease_granted", Grant{id, n.Kind, "m", "i", id, at.Add(time.Minute), MachineReservation{}, "ws"})
					if n.Kind == "agent" {
						emit("agent_dispatched", Dispatched{id, id, "command"})
						emit("claim_recorded", Claim{Summary: "done"})
						if id == "plan" {
							emit("integration_ready", IntegrationReady{"repo", state.IntegrationBranch, base, 0})
							emit("child_created", ChildCreated{"child"})
							emit("child_settled", ChildSettled{nil, "child", 2, "waiting_dependencies", candidateHead, ""})
						}
					}
					if id == "implement" || id == "verify" && state.Candidate == "" {
						head := candidateHead
						if id == "verify" {
							head = merged
						}
						emit("fact_recorded", Fact{"git_diff", id, *state.Execution, head, raw(GitDiff{base, head, digest(nil), []string{"src/a"}, true, true})})
						emit("candidate_pinned", Candidate{head, state.LastSeq})
					}
					if n.Kind == "agent" {
						emit("execution_finished", Finished{NodeID: id, Result: "reported", FinishedRef: id})
					} else {
						fact("script_exit", ScriptExit{n.Script.ID, 1, id, 0})
						if id == "probe" {
							fact("metric", Metric{"healthy", 1, id})
						}
						if id == "extract" {
							fact("metric", Metric{"errors", 0, id})
						}
						if id == "extract" || id == "load" {
							name := "staged"
							if id == "load" {
								name = "receipt"
							}
							fact("artifact", Artifact{name, "asset", 1, digest(nil), 10, id})
						}
						emit("execution_finished", Finished{NodeID: id, Result: "ok", FinishedRef: id})
					}
				}
			}
			if state.Status != "succeeded" || state.CompletionReason != "completed" || snap.Code && (state.Candidate == "" || state.IntegrationBranch != "aib/case-case_1") {
				t.Fatal(state.Status)
			}
			var want map[string][]string
			check(t, json.Unmarshal(golden, &want))
			if !slices.Equal(want[p.ID], trace) {
				t.Fatal(strings.Join(trace, " "))
			}
			replay, err := Replay(snap, events)
			check(t, err)
			if string(raw(replay)) != string(raw(state)) {
				t.Fatal("projection mismatch")
			}
		})
	}
}

//go:embed protocol/golden.json
var golden []byte

func TestFactsAndAttemptIsolation(t *testing.T) {
	p := Templates()[0]
	snap := ProtocolSnapshot{Protocol: p, Code: true}
	r := ExecutionRef{CaseID: "case", NodeID: "verify", MachineID: "m", InstanceID: "i", ExternalID: "verify", Attempt: 2, LeaseEpoch: 3}
	state := State{CaseCard: CaseCard{ID: r.CaseID, NodeID: "verify", Attempt: 2, LastSeq: 10}, Execution: &r, LeaseEpoch: 3, BaseCommit: base, Candidate: candidateHead, Facts: map[string]Evidence{}}
	f := Fact{"script_exit", "verify", r, candidateHead, raw(ScriptExit{"slot-verify", 1, "verify", 0})}
	for _, mut := range []func(*Fact){func(x *Fact) { x.ExecutionRef.Attempt-- }, func(x *Fact) { x.ExecutionRef.CaseID = "other" }, func(x *Fact) { x.SubjectCommit = base }, func(x *Fact) { x.ExecutionRef.LeaseEpoch-- }} {
		x := f
		mut(&x)
		if state.record(snap, x) == nil {
			t.Fatal("accepted stale evidence")
		}
	}
	check(t, state.record(snap, f))
	state.LastSeq++
	check(t, state.record(snap, Fact{"git_diff", "verify", r, candidateHead, raw(GitDiff{base, candidateHead, digest(nil), []string{"tests/accept"}, true, true})}))
	state.NodeID = "accept"
	if Evaluate(snap, state).Outcome != "fail" {
		t.Fatal("accepted changed judge paths")
	}
	state.LastClaimSeq = 5
	state.reset()
	if len(state.Facts) != 0 || state.LastClaimSeq != 0 || state.Candidate != "" || Evaluate(snap, state).Outcome != "fail" {
		t.Fatal("attempt leaked evidence")
	}
}

func TestScopeAndProjects(t *testing.T) {
	visible := []VisibleProject{{"a", "Café", true, []string{"app"}}, {"b", "Beta", false, []string{"app"}}}
	for _, tc := range []struct {
		query string
		byID  bool
		want  string
	}{{"  CAFE\u0301 ", false, "<nil>"}, {"app", false, "PROJECT_CONFIRMATION_REQUIRED"}, {"b", true, "PROJECT_WRITE_REQUIRED"}, {"hidden", true, "NOT_FOUND"}} {
		_, e := ResolveProject(visible, tc.query, tc.byID)
		if code(e) != tc.want {
			t.Fatal(tc, e)
		}
	}
	a := Actor{UserID: "owner", Runtime: true, Scope: project, AutomationConfig: true}
	if code(fakeStore().AuthorizeTx(t.Context(), nil, a, project, "publish")) != "FORBIDDEN" {
		t.Fatal("runtime publication")
	}
}

func TestReviewInvalidation(t *testing.T) {
	p := Templates()[0]
	snap := ProtocolSnapshot{Protocol: p, Code: true}
	state := State{CaseCard: CaseCard{ID: "case", Status: "waiting_human", NodeID: "review", Attempt: 1, LastSeq: 12}, LeaseEpoch: 4, BaseCommit: base, Candidate: candidateHead, Facts: map[string]Evidence{}, Packet: &DecisionPacket{ID: "case:12", ExpectedSeq: 12}, Visits: map[string]int{"implement": 1}, AttemptVisits: map[string]bool{"implement": true}, AcceptedSeq: 11, Verified: true}
	r := ExecutionRef{CaseID: "case", NodeID: "review", Attempt: 1, LeaseEpoch: 4, ExternalID: "recheck"}
	f := Fact{"git_diff", "review", r, merged, raw(GitDiff{base, merged, digest(nil), []string{}, true, true})}
	ev := Event{CaseID: "case", Seq: 13, Attempt: 1, RecordedAt: at, Actor: ActorRef{"git", "adapter"}, Type: "case.fact_recorded", Payload: raw(f)}
	next, e := Reduce(snap, state, ev)
	check(t, e)
	if next.Attempt != 2 || next.Packet != nil || next.AcceptedSeq != 0 || next.Verified || next.NodeID != "implement" {
		t.Fatal(next)
	}
	ev.Type = "case.decision_recorded"
	ev.Seq++
	ev.Attempt++
	ev.Payload = raw(Decision{"case:12", "approve", "", "dashboard"})
	if _, e = Reduce(snap, next, ev); e == nil {
		t.Fatal("old packet accepted")
	}
}

func TestRepoAndSchemaTargets(t *testing.T) {
	for _, p := range []string{".ai-builder/protocols/a/b.json", ".ai-builder/protocols/../a.json", "/etc/config.json"} {
		if importPath.MatchString(p) {
			t.Fatal(p)
		}
	}
	for _, v := range []string{`{"targetKind":"protocol","targetId":"ok/v1","targetConfig":{"activeKey":{"fields":["originRef","originRef"]},"cooldownSeconds":0,"coalesceSeconds":0}}`, `{"targetKind":"protocol","targetId":"ok/v1","targetConfig":{"activeKey":{"fields":["sourceId"]},"cooldownSeconds":86401,"coalesceSeconds":0}}`} {
		if ValidateSchema("triggerTarget", []byte(v)) == nil {
			t.Fatal(v)
		}
	}
}

func TestCodeObservationCompletesRoot(t *testing.T) {
	p := Templates()[0]
	p.Observe.Seconds = 60
	snap := ProtocolSnapshot{Protocol: p, Code: true}
	s := State{CaseCard: CaseCard{ID: "case_root", Attempt: 1, LastSeq: 9, UpdatedAt: at, IntegrationBranch: "aib/case-case_root"}, Candidate: candidateHead, Verified: true, Approved: true}
	s.enter(snap, "$succeeded", false)
	if s.Status != "observing" {
		t.Fatal(s.Status)
	}
	end := *s.ObserveUntil
	done, err := Reduce(snap, s, Event{CaseID: s.ID, Seq: 10, Attempt: 1, RecordedAt: end, Type: "case.timer_fired", Payload: raw(Timer{"observe", end})})
	check(t, err)
	if done.Status != "succeeded" || done.CompletionReason != "completed" || done.Candidate != candidateHead || done.IntegrationBranch != s.IntegrationBranch || done.NextDueAt != nil {
		t.Fatal(done)
	}
}

func TestCaseGraphBoundaries(t *testing.T) {
	p := Templates()[0]
	delete(p.Nodes, "verify")
	p.Nodes["implement"].Next["reported"] = "accept"
	accept := p.Nodes["accept"]
	accept.Checks = accept.Checks[1:]
	p.Nodes["accept"] = accept
	check(t, graph(ProtocolSnapshot{Protocol: p, Code: true}))
	p.Nodes["review"].Next["reject"] = "$succeeded"
	if graph(ProtocolSnapshot{Protocol: p, Code: true}) == nil {
		t.Fatal("reject succeeded")
	}
	p.Nodes["review"].Next["reject"] = "$failed"
	p.Nodes["accept"].Next["pass"] = "$succeeded"
	delete(p.Nodes, "review")
	if graph(ProtocolSnapshot{Protocol: p, Code: true}) == nil {
		t.Fatal("missing approval")
	}
	n := Templates()[0].Nodes["verify"]
	n.Next["ok"] = "$succeeded"
	p.Nodes = map[string]Node{"verify": n}
	p.Entry = "verify"
	if ValidateProtocol(p) == nil {
		t.Fatal("workspace without worktree")
	}
	n.RunOn = "fleet"
	n.MachineLabels = []string{"os:linux"}
	p.Nodes["verify"] = n
	if graph(ProtocolSnapshot{Protocol: p, Scripts: map[string]ScriptInfo{"verify": {Purpose: "scoped_write"}}}) == nil {
		t.Fatal("unapproved scoped write")
	}
	c := Case{Snapshot: ProtocolSnapshot{Protocol: p, Code: true, Scripts: map[string]ScriptInfo{"verify": {MachineID: "fixed"}}}}
	c.NodeID, c.Affinity, c.WorkspaceID = "verify", "worktree", "ws"
	q := Placement(c)
	if q.Pinned || q.Affinity != "" || q.MachineID != "fixed" || q.WorkspaceID != "" || !slices.Equal(q.Labels, n.MachineLabels) {
		t.Fatal(q)
	}
}

func TestCaseMergedBackReducer(t *testing.T) {
	p := Templates()[0]
	snap := ProtocolSnapshot{Protocol: p, Code: true}
	succeeded := State{
		CaseCard: CaseCard{
			ID:                "case_root",
			Status:            "succeeded",
			NodeID:            "review",
			Attempt:           1,
			LastSeq:           10,
			UpdatedAt:         at,
			IntegrationBranch: "aib/case-case_root",
			CandidateCommit:   candidateHead,
		},
		WorkspaceID: "ws_1",
		BaseCommit:  base,
		Candidate:   candidateHead,
		Verified:    true,
		Approved:    true,
	}
	payload := MergedBack{
		WorkspaceID:     "ws_1",
		Branch:          "aib/case-case_root",
		TargetBranch:    "main",
		BeforeHead:      base,
		HeadCommit:      merged,
		CandidateCommit: candidateHead,
		Strategy:        "ff",
	}
	ev := Event{
		CaseID:     succeeded.ID,
		Seq:        11,
		Attempt:    1,
		RecordedAt: at.Add(time.Second),
		Actor:      ActorRef{Kind: "user", ID: "user_1"},
		Type:       "case.merged_back",
		Payload:    raw(payload),
	}
	next, err := Reduce(snap, succeeded, ev)
	check(t, err)
	if next.Status != "succeeded" || next.MergedBackCommit != merged || next.MergedBackBranch != "main" || next.CandidateCommit != candidateHead || next.IntegrationBranch != "aib/case-case_root" {
		t.Fatalf("unexpected reduced state: %+v", next)
	}

	// Duplicate merge-back must be rejected once MergedBackCommit is recorded.
	dup := ev
	dup.Seq = 12
	dup.RecordedAt = at.Add(2 * time.Second)
	if _, err := Reduce(snap, next, dup); err == nil {
		t.Fatal("expected duplicate case.merged_back to fail")
	}

	// Non-succeeded case must be rejected.
	running := succeeded
	running.Status = "running"
	if _, err := Reduce(snap, running, ev); err == nil {
		t.Fatal("expected non-succeeded case to reject case.merged_back")
	}

	// Child case must be rejected.
	child := succeeded
	child.ParentCaseID = "case_parent"
	if _, err := Reduce(snap, child, ev); err == nil {
		t.Fatal("expected child case to reject case.merged_back")
	}

	// Non-code case must be rejected.
	if _, err := Reduce(ProtocolSnapshot{Protocol: p, Code: false}, succeeded, ev); err == nil {
		t.Fatal("expected non-code case to reject case.merged_back")
	}

	// Mismatched candidateCommit or invalid headCommit must be rejected.
	badCand := payload
	badCand.CandidateCommit = base
	badEv := ev
	badEv.Payload = raw(badCand)
	if _, err := Reduce(snap, succeeded, badEv); err == nil {
		t.Fatal("expected mismatched candidateCommit to fail")
	}
	badHead := payload
	badHead.HeadCommit = "not-a-sha"
	badEv.Payload = raw(badHead)
	if _, err := Reduce(snap, succeeded, badEv); err == nil {
		t.Fatal("expected invalid headCommit to fail")
	}
}
