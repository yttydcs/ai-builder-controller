package kernel

import (
	"testing"
	"time"
)

func TestFiniteAutoRetryAndUserRetryRecovery(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	profile := AgentProfile{
		SchemaVersion: 1,
		ID:            "dev",
		Name:          "Dev",
		Scope:         ScopeRef{Scope: "personal", ID: "owner"},
		Defaults: Settings{
			SystemPrompt:  "implement",
			Preferences:   []Preference{{HarnessID: "codex", ModelID: "gpt-5"}},
			Skills:        []Ref{},
			MCP:           []Ref{},
			AllowedScripts: []Ref{},
			Capabilities:  map[string]string{},
			MachineLabels: []string{},
			CanWriteCode:  false,
		},
	}
	proto := Protocol{
		SchemaVersion:     1,
		ID:                "auto-retry/v1",
		Entry:             "implement",
		MaxLoops:          2,
		WakeBudgetPerHour: 6,
		JudgePaths:        []string{},
		Observe:           Observe{Seconds: 0, OnRegression: "fail"},
		Autonomy:          "L0",
		Nodes: map[string]Node{
			"implement": {
				Kind:           "agent",
				Profile:        &Ref{ID: "dev", Version: 1},
				TimeoutSeconds: 600,
				Next:           map[string]string{"reported": "$succeeded", "error": "implement"},
			},
		},
	}
	snap := ProtocolSnapshot{
		Protocol: proto,
		Profiles: map[string]Settings{"implement": profile.Defaults},
		Scripts:  map[string]ScriptInfo{},
		Resources: map[string]string{},
	}
	if err := ValidateProtocol(proto); err != nil {
		t.Fatalf("self-loop error retry protocol must be valid, got err: %v", err)
	}

	step := func(prev State, typ string, actor ActorRef, payload any, leaseEpoch *int64) State {
		t.Helper()
		now = now.Add(time.Second)
		att := max(int64(1), prev.Attempt)
		ev := Event{
			CaseID:     "case_retry_1",
			Seq:        prev.LastSeq + 1,
			Type:       typ,
			Attempt:    att,
			LeaseEpoch: leaseEpoch,
			Actor:      actor,
			Payload:    raw(payload),
			RecordedAt: now,
		}
		next, err := Reduce(snap, prev, ev)
		if err != nil {
			t.Fatalf("Reduce(%s) from status=%s failed: %v", typ, prev.Status, err)
		}
		return next
	}

	state := step(State{}, "case.created", ActorRef{Kind: "user", ID: "owner"}, Created{
		Scope:        ScopeRef{Scope: "personal", ID: "owner"},
		Origin:       Origin{Kind: "manual"},
		Title:        "Auto Retry",
		Objective:    "Test finite retry",
		RunAs:        "owner",
		ProtocolHash: hash(snap),
		DependsOn:    []string{},
	}, nil)

	// Run 3 failures: attempts 1 and 2 auto-retry (loops 1 and 2 <= MaxLoops=2);
	// 3rd failure exceeds MaxLoops and stops cleanly in failed(loop_limit).
	for i := int64(1); i <= 3; i++ {
		epoch := state.LeaseEpoch + 1
		ext := "session_case_retry_1_" + string(rune('0'+i))
		state = step(state, "case.lease_granted", ActorRef{Kind: "kernel"}, Grant{
			NodeID:      "implement",
			Kind:        "agent",
			MachineID:   "m1",
			InstanceID:  "i1",
			ExternalID:  ext,
			LeaseUntil:  now.Add(time.Minute),
			Reservation: MachineReservation{ID: "res_" + ext, MachineID: "m1", InstanceID: "i1", Generation: epoch},
		}, &epoch)
		state = step(state, "case.execution_finished", ActorRef{Kind: "node", ID: "m1"}, Finished{
			NodeID:      "implement",
			Result:      "error",
			FinishedRef: ext,
			Reason:      "no_report",
		}, &epoch)
		if i < 3 {
			if state.Status != "queued" || state.Attempt != i+1 || state.Loops != int(i) {
				t.Fatalf("after error %d expected queued attempt=%d loops=%d, got status=%s attempt=%d loops=%d", i, i+1, i, state.Status, state.Attempt, state.Loops)
			}
		} else {
			if state.Status != "failed" || state.CompletionReason != "no_report" || state.Loops != 3 {
				t.Fatalf("after error 3 expected failed(no_report) at loops=3, got status=%s reason=%s loops=%d", state.Status, state.CompletionReason, state.Loops)
			}
		}
	}

	// Non-user retry on failed must remain rejected; user retry resets loops and re-queues.
	if _, err := Reduce(snap, state, Event{
		CaseID:     state.ID,
		Seq:        state.LastSeq + 1,
		Type:       "case.retry_requested",
		Attempt:    state.Attempt,
		Actor:      ActorRef{Kind: "kernel"},
		Payload:    raw(Reason{Reason: "auto"}),
		RecordedAt: now.Add(time.Second),
	}); err == nil {
		t.Fatal("kernel retry on failed case should be rejected")
	}

	state = step(state, "case.retry_requested", ActorRef{Kind: "user", ID: "owner"}, Reason{Reason: "manual retry"}, nil)
	if state.Status != "queued" || state.Loops != 1 || state.Attempt != 4 {
		t.Fatalf("expected user retry to reset loops (1 after enter) and queue attempt=4, got status=%s loops=%d attempt=%d", state.Status, state.Loops, state.Attempt)
	}

	// Parent in waiting_human(child_failed) recovers to waiting_dependencies(children) when child retries back to queued.
	parentSnap := ProtocolSnapshot{
		Protocol: Protocol{
			SchemaVersion:     1,
			ID:                "parent/v1",
			Entry:             "integrated",
			MaxLoops:          2,
			WakeBudgetPerHour: 6,
			JudgePaths:        []string{},
			Observe:           Observe{Seconds: 0, OnRegression: "fail"},
			Autonomy:          "L0",
			Nodes: map[string]Node{
				"integrated": {
					Kind:   "gate",
					Mode:   "rule",
					Checks: []Check{{Kind: "childrenIntegrated"}},
					Next:   map[string]string{"pass": "$succeeded", "fail": "$failed"},
				},
			},
		},
		Coordinator: true,
		SeedCount:   1,
	}
	parent := State{
		CaseCard: CaseCard{
			ID:          "case_parent",
			Status:      "waiting_human",
			QueueReason: "child_failed",
			NodeID:      "integrated",
			Attempt:     1,
			LastSeq:     5,
			UpdatedAt:   now,
		},
		Frozen:   true,
		Packet:   &DecisionPacket{ID: "case_parent:5", ExpectedSeq: 5, Reason: "child_failed"},
		Children: map[string]ChildSettled{"case_child": {ChildID: "case_child", ChildSeq: 4, Status: "failed"}},
	}
	recovered, err := Reduce(parentSnap, parent, Event{
		CaseID:     parent.ID,
		Seq:        parent.LastSeq + 1,
		Type:       "case.child_settled",
		Attempt:    1,
		Actor:      ActorRef{Kind: "kernel"},
		Payload:    raw(ChildSettled{ChildID: "case_child", ChildSeq: 6, Status: "queued"}),
		RecordedAt: now.Add(time.Second),
	})
	if err != nil {
		t.Fatalf("parent recovery failed: %v", err)
	}
	if recovered.Status != "waiting_dependencies" || recovered.QueueReason != "children" || recovered.Packet != nil {
		t.Fatalf("expected parent recovered to waiting_dependencies(children) without packet, got status=%s reason=%s packet=%v", recovered.Status, recovered.QueueReason, recovered.Packet)
	}
}
