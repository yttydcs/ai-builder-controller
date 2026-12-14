package kernel

import (
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"
)

func (s State) terminal() bool {
	return s.Status == "failed" || s.Status == "succeeded" || s.Status == "canceled"
}

func (s *State) closeLease() {
	if s.Execution != nil {
		s.LeaseEpoch++
	}
	s.Execution = nil
	s.Reservation = nil
	s.LeaseUntil = nil
	s.Deadline = nil
	s.Dispatched = false
}

func (s *State) stop(status, reason string) {
	s.closeLease()
	s.Status = status
	s.QueueReason = ""
	s.Packet = nil
	s.NextDueAt = nil
	s.ObserveUntil = nil
	s.CompletionReason = reason
	if status == "blocked" {
		s.QueueReason = reason
	}
}

func (s *State) queue(reason string, at time.Time) {
	s.Status = "queued"
	s.QueueReason = reason
	s.NextDueAt = &at
}

func (s *State) reset() {
	s.Attempt++
	s.AttemptVisits = map[string]bool{}
	s.LastClaimSeq = 0
	s.AcceptedSeq = 0
	s.Candidate = ""
	s.Facts = map[string]Evidence{}
	s.Packet = nil
	s.Approved = false
	s.Verified = false
	s.ObserveUntil = nil
	s.CompletionReason = ""
}

func (s *State) restartMerge(p ProtocolSnapshot) {
	s.reset()
	s.BaseCommit = s.MergeConflict.IntegrationHead
	s.IntegrationHead = ""
	s.enter(p, p.Protocol.Entry, false)
}

func (s *State) settle(p ProtocolSnapshot) {
	s.ObserveUntil = nil
	if !p.Code {
		s.stop("succeeded", "completed")
		return
	}
	if s.Candidate == "" || !s.Verified || p.Protocol.Autonomy == "L1" && !s.Approved {
		s.stop("blocked", "missing_acceptance")
		return
	}
	if s.ParentCaseID != "" {
		s.Status = "waiting_dependencies"
		s.QueueReason = "awaiting_parent_merge"
		s.NextDueAt = nil
		return
	}
	s.stop("succeeded", "completed")
}

func (s *State) enter(p ProtocolSnapshot, id string, retry bool) {
	s.closeLease()
	s.Packet = nil
	s.NextDueAt = nil
	s.QueueReason = ""
	if id == "$failed" {
		s.stop("failed", "protocol_failed")
		return
	}
	if id == "$succeeded" {
		if sec := p.Protocol.Observe.Seconds; sec > 0 {
			t := s.UpdatedAt.Add(time.Duration(sec) * time.Second)
			s.Status = "observing"
			s.ObserveUntil = &t
			s.NextDueAt = &t
		} else {
			s.settle(p)
		}
		return
	}
	// A conflict retry pays for one full verification pass.
	if retry || s.AttemptVisits[id] || s.MergeConflict == nil && s.Visits[id] > 0 {
		s.Loops++
		if s.Loops > p.Protocol.MaxLoops {
			s.stop("failed", "loop_limit")
			return
		}
	}
	if retry || s.AttemptVisits[id] {
		s.reset()
	}
	s.NodeID = id
	s.Visits[id]++
	s.AttemptVisits[id] = true
	s.QueuedAt = s.UpdatedAt
	s.queue("", s.UpdatedAt)
	n := p.Protocol.Nodes[id]
	if n.Kind != "gate" {
		s.Verified = false
		// A scoped write consumes its input approval when execution finishes.
		if p.Scripts[id].Purpose != "scoped_write" {
			s.Approved = false
		}
	}
	for _, c := range n.Checks {
		if c.Kind == "childrenIntegrated" {
			s.Frozen = true
			if !s.allChildren() {
				s.Status = "waiting_dependencies"
				s.NextDueAt = nil
				s.QueueReason = "children"
				if len(s.Children) == 0 && p.SeedCount == 0 {
					s.QueueReason = "no_children"
				}
				for _, child := range s.Children {
					if child.Status == "failed" || child.Status == "canceled" || child.Status == "blocked" {
						s.QueueReason = "child_failed"
					}
				}
			}
		}
	}
}

func (s State) packet(p ProtocolSnapshot) DecisionPacket {
	n := p.Protocol.Nodes[s.NodeID]
	seq := s.LastSeq + 1
	d := DecisionPacket{ID: fmt.Sprintf("%s:%d", s.ID, seq), CaseID: s.ID, Attempt: s.Attempt, NodeID: s.NodeID, ExpectedSeq: seq, Reason: n.Prompt, Facts: s.evidence(), Status: "pending"}
	if s.Status == "queued" && n.Mode == "human" {
		d.Options = append(d.Options, Option{"approve", "批准", "批准当前证据对应的候选或输入"})
	} else {
		d.Reason = s.QueueReason
		if s.QueueReason == "merge_conflict" {
			for _, id := range sorted(s.Children) {
				if child := s.Children[id]; child.Status == "conflict" {
					d.Conflict = child.Conflict
					break
				}
			}
		}
	}
	d.Options = append(d.Options, Option{"reject", "拒绝", "拒绝本次请求"})
	if n.Next["retry"] != "" || n.Mode != "human" {
		d.Options = append(d.Options, Option{"retry", "重试", "重新执行并核验"})
	}
	return d
}

func (s State) needsPacket(p ProtocolSnapshot) bool {
	return s.Status == "queued" && s.QueueReason == "" && p.Protocol.Nodes[s.NodeID].Mode == "human" || s.Status == "waiting_dependencies" && slices.Contains([]string{"no_children", "child_failed", "merge_conflict"}, s.QueueReason)
}

func (s State) budget(p ProtocolSnapshot, now time.Time) *time.Time {
	a := []time.Time{}
	for _, t := range s.Wakes {
		if t.After(now.Add(-time.Hour)) {
			a = append(a, t)
		}
	}
	if len(a) >= p.Protocol.WakeBudgetPerHour {
		t := a[0].Add(time.Hour)
		return &t
	}
	return nil
}

func Reduce(p ProtocolSnapshot, prev State, e Event) (State, error) {
	s := prev
	if e.LeaseEpoch != nil && e.Type != "case.lease_granted" && *e.LeaseEpoch != s.LeaseEpoch {
		return prev, stale()
	}
	allowTerminal := e.Type == "case.merged_back" || (s.Status == "failed" && e.Type == "case.retry_requested" && e.Actor.Kind == "user")
	if p.Protocol.SchemaVersion != 1 || e.CaseID == "" || e.Seq != s.LastSeq+1 || e.Attempt != max(1, s.Attempt) || e.RecordedAt.Before(s.UpdatedAt) || e.RecordedAt.IsZero() || s.terminal() && !allowTerminal || s.LastSeq == 0 != (e.Type == "case.created") || s.LastSeq > 0 && e.CaseID != s.ID {
		return prev, conflict("Invalid event sequence, attempt or state")
	}
	s.Visits = maps.Clone(prev.Visits)
	s.AttemptVisits = maps.Clone(prev.AttemptVisits)
	s.Facts = maps.Clone(prev.Facts)
	s.Children = maps.Clone(prev.Children)
	s.LastSeq = e.Seq
	s.UpdatedAt = e.RecordedAt
	s.Wakes = []time.Time{}
	for _, w := range prev.Wakes {
		if w.After(e.RecordedAt.Add(-time.Hour)) {
			s.Wakes = append(s.Wakes, w)
		}
	}
	n := p.Protocol.Nodes[s.NodeID]
	now := e.RecordedAt
	active := s.Execution != nil && now.Before(*s.LeaseUntil) && e.LeaseEpoch != nil && *e.LeaseEpoch == s.LeaseEpoch

	illegal := conflict("Illegal transition: " + e.Type + " from " + s.Status)
	read := func(v any) error { return Decode(e.Payload, v) }
	switch e.Type {
	case "case.created":
		var x Created
		if err := read(&x); err != nil {
			return prev, err
		}
		if x.ParentCaseID == e.CaseID || x.ParentCaseID == "" && len(x.DependsOn) > 0 || x.Origin.Kind == "route" && x.Origin.RouteTargetID == "" || p.Code && x.IntegrationBranch != "aib/case-"+e.CaseID {
			return prev, illegal
		}
		if x.ProtocolHash != hash(p) || x.RunAs == "" || strings.TrimSpace(x.Title) == "" || strings.TrimSpace(x.Objective) == "" {
			return prev, illegal
		}
		s.ID = e.CaseID
		s.ProtocolNodes = p.Protocol.summary()
		s.Title = x.Title
		s.Objective = x.Objective
		s.Origin = x.Origin
		s.SourceSessionID = x.Origin.SessionID
		s.Scope = x.Scope
		s.ProtocolHash = x.ProtocolHash
		s.RunAs = x.RunAs
		s.WorkspaceID = p.WorkspaceID
		s.ParentCaseID = x.ParentCaseID
		s.IntegrationBranch = x.IntegrationBranch
		s.DependsOn = x.DependsOn
		s.Visits = map[string]int{}
		s.Children = map[string]ChildSettled{}
		s.reset()
		entry := p.Protocol.Entry
		if p.SeedCount > 0 {
			entry = p.Protocol.integrationGate()
			// Preparation and merges need an execution epoch even without an agent lease.
			if p.Code {
				s.LeaseEpoch = 1
			}
		}
		s.enter(p, entry, false)
		if len(x.DependsOn) > 0 || p.WaitParent {
			s.Status = "waiting_dependencies"
			s.QueueReason = "dependencies"
			s.NextDueAt = nil
		} else if x.Origin.Kind == "route" {
			s.QueueReason = "route"
			s.NextDueAt = nil
		}
	case "case.signal_received":
		var x Signal
		if err := read(&x); err != nil {
			return prev, err
		}
		if x.EventID == "" || x.SourceID == "" || x.HopCount < 0 || x.RouteTargetID == "" || s.Origin.RouteTargetID != "" && x.RouteTargetID != s.Origin.RouteTargetID {
			return prev, illegal
		}
		s.SignalCount++
		s.LastSignal = &x
		if s.Status == "observing" {
			if !now.Before(*s.ObserveUntil) {
				return prev, illegal
			}
			if p.Protocol.Observe.OnRegression == "fail" {
				s.stop("failed", "regression")
			} else {
				s.enter(p, p.Protocol.Entry, true)
				if !s.terminal() {
					s.QueueReason = "route"
					s.NextDueAt = nil
				}
			}
		}
	case "case.route_woken":
		var x Wake
		if err := read(&x); err != nil {
			return prev, err
		}
		if x.DueAt.IsZero() || x.Generation < 0 || x.DueAt.After(now) || s.LastSignal == nil || x.RouteTargetID != s.LastSignal.RouteTargetID {
			return prev, illegal
		}
		if s.QueueReason == "route" {
			s.queue("", now)
		}
	case "case.queued":
		var x Queued
		if err := read(&x); err != nil {
			return prev, err
		}
		if s.Status != "queued" && !(s.Status == "waiting_dependencies" && s.QueueReason == "dependencies") || s.QueueReason == "route" || x.NextDueAt.Before(now) {
			return prev, illegal
		}
		if s.QueueReason == "dependencies" && p.SeedCount > 0 {
			s.QueueReason = "children"
		} else {
			s.queue(x.Reason, x.NextDueAt)
		}
	case "case.lease_granted":
		var x Grant
		if err := read(&x); err != nil {
			return prev, err
		}
		deadline := now.Add(time.Duration(n.TimeoutSeconds) * time.Second)
		if s.Status != "queued" || s.QueueReason != "" || s.NextDueAt == nil || s.NextDueAt.After(now) || x.NodeID != s.NodeID || x.Kind != n.Kind || x.ExternalID == "" || x.MachineID == "" || x.InstanceID == "" || !x.LeaseUntil.After(now) || x.LeaseUntil.After(deadline) || x.LeaseUntil.After(now.Add(90*time.Second)) || e.LeaseEpoch == nil || *e.LeaseEpoch != s.LeaseEpoch+1 {
			return prev, illegal
		}
		s.LeaseEpoch++
		if n.Kind == "agent" {
			s.LastClaimSeq = 0
		}
		s.Status = "running"
		s.QueueReason = ""
		s.LeaseUntil = &x.LeaseUntil
		s.NextDueAt = s.LeaseUntil
		s.Deadline = &deadline
		s.Reservation = &x.Reservation
		if p.Code && n.RunOn != "fleet" {
			s.Affinity = x.MachineID
		}
		s.Execution = &ExecutionRef{s.ID, s.NodeID, x.MachineID, x.InstanceID, x.ExternalID, s.Attempt, s.LeaseEpoch}
	case "case.lease_renewed":
		var x Renew
		if err := read(&x); err != nil {
			return prev, err
		}
		if !active || !x.LeaseUntil.After(*s.LeaseUntil) || x.LeaseUntil.After(*s.Deadline) || x.LeaseUntil.After(now.Add(90*time.Second)) {
			return prev, stale()
		}
		s.LeaseUntil = &x.LeaseUntil
		s.NextDueAt = s.LeaseUntil
	case "case.agent_dispatched":
		var x Dispatched
		if err := read(&x); err != nil {
			return prev, err
		}
		if !active {
			return prev, stale()
		}
		if n.Kind != "agent" || s.Dispatched || x.NodeID != s.NodeID || x.SessionID != s.Execution.ExternalID || x.CommandID == "" || s.budget(p, now) != nil {
			return prev, illegal
		}
		s.Dispatched = true
		s.Wakes = append(s.Wakes, now)
	case "case.claim_recorded":
		var x Claim
		if err := read(&x); err != nil {
			return prev, err
		}
		if !active || !s.Dispatched {
			return prev, stale()
		}
		if strings.TrimSpace(x.Summary) == "" || len(x.Summary) > 16384 || x.CandidateCommit != "" && !commit.MatchString(x.CandidateCommit) || len(x.Findings) > 100 {
			return prev, invalid("Invalid Claim")
		}
		for _, v := range x.Findings {
			if !validPath(v.Path) || v.Line < 0 || v.Message == "" {
				return prev, invalid("Invalid finding")
			}
		}
		s.LastClaimSeq = e.Seq
	case "case.fact_recorded":
		var x Fact
		if err := read(&x); err != nil {
			return prev, err
		}
		review := x.Kind == "git_diff" && e.Actor.Kind == "git" && s.Packet != nil && s.Candidate != ""
		if !review && x.Kind != "integration" && !active {
			return prev, stale()
		}
		if err := s.record(p, x); err != nil {
			return prev, err
		}
		if review {
			var diff GitDiff
			if err := Decode(s.Facts["git"].Value, &diff); err != nil {
				return prev, err
			}
			if diff.HeadCommit != s.Candidate || !diff.Clean || !diff.JudgePathsUnchanged {
				s.enter(p, p.Protocol.Entry, true)
			}
		}
	case "case.execution_finished":
		var x Finished
		if err := read(&x); err != nil {
			return prev, err
		}
		if !active || x.NodeID != s.NodeID || x.FinishedRef != s.Execution.ExternalID {
			return prev, stale()
		}
		if x.Result == "ok" {
			exit := s.Facts["script_exit:"+s.NodeID]
			var v ScriptExit
			if exit.Seq == 0 || Decode(exit.Value, &v) != nil || v.ExitCode != 0 {
				return prev, illegal
			}
		}
		if n.Next[x.Result] == "" || x.Result == "reported" && s.LastClaimSeq == 0 {
			return prev, illegal
		}
		s.Approved = false
		s.enter(p, n.Next[x.Result], false)
		if x.Result == "error" && x.Reason != "" && s.Status == "failed" {
			s.CompletionReason = x.Reason
		}
	case "case.lease_lost":
		var x Lost
		if err := read(&x); err != nil {
			return prev, err
		}
		if s.Execution == nil || x.NodeID != s.NodeID || x.Reason == "" {
			return prev, illegal
		}
		if !now.Before(*s.Deadline) {
			s.enter(p, n.Next["error"], false)
		} else {
			s.closeLease()
			s.reset()
			s.AttemptVisits[s.NodeID] = true
			s.queue("stopping", now)
			s.NextDueAt = nil
		}
	case "case.gate_evaluated":
		var x GateResult
		if err := read(&x); err != nil {
			return prev, err
		}
		if s.Status != "queued" || s.QueueReason != "" || n.Mode != "rule" || !reflect.DeepEqual(x, Evaluate(p, s)) {
			return prev, illegal
		}
		s.Verified = x.Outcome == "pass"
		if s.Verified {
			if p.Coordinator && s.NodeID == p.Protocol.integrationGate() {
				s.Candidate = s.IntegrationHead
			}
			s.AcceptedSeq = e.Seq
		}
		s.enter(p, n.Next[x.Outcome], false)
	case "case.decision_requested":
		var x DecisionPacket
		if err := read(&x); err != nil {
			return prev, err
		}
		if !prev.needsPacket(p) || hash(x) != hash(prev.packet(p)) {
			return prev, illegal
		}
		s.Packet = &x
		s.Status = "waiting_human"
		s.NextDueAt = nil
	case "case.decision_recorded":
		var x Decision
		if err := read(&x); err != nil {
			return prev, err
		}
		if s.Status != "waiting_human" || s.Packet == nil || s.Packet.ID != x.PacketID || !slices.ContainsFunc(s.Packet.Options, func(o Option) bool { return x.OptionID == o.ID }) {
			return prev, illegal
		}
		if n.Mode == "human" {
			s.Approved = x.OptionID == "approve"
			s.enter(p, n.Next[x.OptionID], x.OptionID == "retry")
		} else if x.OptionID == "retry" && s.QueueReason == "merge_conflict" {
			s.Packet = nil
			s.Status = "waiting_dependencies"
			s.QueueReason = "children"
			for id, child := range s.Children {
				if child.Status == "conflict" {
					child.Status = "queued"
					child.Head = ""
					child.Conflict = nil
					s.Children[id] = child
				}
			}
		} else if x.OptionID == "retry" {
			s.Frozen = false
			s.enter(p, p.Protocol.Entry, true)
		} else {
			s.stop("failed", "rejected")
		}
	case "case.child_created":
		var x ChildCreated
		if err := read(&x); err != nil {
			return prev, err
		}
		seeding := e.Actor.Kind == "kernel" && len(s.Children) < p.SeedCount && s.Status == "waiting_dependencies"
		if !seeding && (!s.Dispatched || !p.Profiles[s.NodeID].CanSpawnChild || s.Frozen) || s.Children[x.ChildID].ChildID != "" || x.ChildID == s.ID || x.ChildID == "" {
			return prev, illegal
		}
		s.Children[x.ChildID] = ChildSettled{ChildID: x.ChildID, Status: "queued"}
		s.ChildCount = len(s.Children)
	case "case.child_settled":
		var x ChildSettled
		if err := read(&x); err != nil {
			return prev, err
		}
		old, ok := s.Children[x.ChildID]
		if !ok || old.ChildSeq >= x.ChildSeq {
			return prev, illegal
		}
		s.Children[x.ChildID] = x
		if s.Frozen && (s.Status == "waiting_dependencies" || s.Status == "waiting_human" && s.QueueReason == "child_failed") {
			if s.allChildren() && (!p.Code || s.IntegrationHead != "") {
				s.Packet = nil
				s.queue("", now)
			} else if x.Status == "failed" || x.Status == "blocked" || x.Status == "canceled" {
				s.QueueReason = "child_failed"
			} else if x.Status == "conflict" {
				s.QueueReason = "merge_conflict"
			} else if x.Status == "queued" {
				hasBad := false
				hasConflict := false
				for _, ch := range s.Children {
					if ch.Status == "failed" || ch.Status == "blocked" || ch.Status == "canceled" {
						hasBad = true
					} else if ch.Status == "conflict" {
						hasConflict = true
					}
				}
				if !hasBad && !hasConflict {
					s.Packet = nil
					s.Status = "waiting_dependencies"
					s.QueueReason = "children"
					s.NextDueAt = nil
				}
			}
		}
	case "case.base_pinned":
		var x Base
		if err := read(&x); err != nil {
			return prev, err
		}
		startingChild := s.ParentCaseID != "" && active && !s.Dispatched && s.IntegrationHead == "" && s.Candidate == "" && e.Actor.Kind == "kernel"
		if x.Repo != p.Repo || x.WorkspaceID != s.WorkspaceID || !commit.MatchString(x.BaseCommit) || s.BaseCommit != "" && !startingChild {
			return prev, illegal
		}
		s.BaseCommit = x.BaseCommit
	case "case.candidate_pinned":
		var x Candidate
		if err := read(&x); err != nil {
			return prev, err
		}
		f := s.Facts["git"]
		var v GitDiff
		if f.Seq == 0 || f.Seq != x.GitFactSeq || Decode(f.Value, &v) != nil || v.HeadCommit != x.HeadCommit || !v.Clean || s.Frozen && s.IntegrationHead != x.HeadCommit {
			return prev, illegal
		}
		if !active || s.Facts["git"].Seq <= s.AcceptedSeq {
			return prev, stale()
		}
		if s.Candidate != "" && s.Candidate != x.HeadCommit {
			s.enter(p, p.Protocol.Entry, true)
			break
		}
		s.Candidate = x.HeadCommit
	case "case.integration_ready":
		var x IntegrationReady
		if err := read(&x); err != nil {
			return prev, err
		}
		if !p.Code || x.Repo != p.Repo || x.Branch != s.IntegrationBranch || !commit.MatchString(x.HeadCommit) || s.IntegrationHead != "" || x.HeadCommit != s.BaseCommit {
			return prev, illegal
		}
		s.IntegrationHead = x.HeadCommit
		if s.QueueReason == "children" && s.allChildren() {
			s.queue("", now)
		}
	case "case.merge_conflicted":
		var x MergeConflict
		if err := read(&x); err != nil {
			return prev, err
		}
		if e.Actor.Kind != "kernel" || s.QueueReason != "awaiting_parent_merge" || x.ChildID != s.ID || x.Candidate != s.Candidate || !commit.MatchString(x.IntegrationHead) || x.Reason == "" {
			return prev, illegal
		}
		s.MergeConflict = &x
		if x.Reason != "merge_conflict" || s.Loops >= p.Protocol.MaxLoops || !p.Profiles[p.Protocol.Entry].CanWriteCode || s.Frozen {
			s.stop("blocked", "merge_conflict")
			break
		}
		s.Loops++
		s.restartMerge(p)
	case "case.child_integrated":
		var x ChildIntegrated
		if err := read(&x); err != nil {
			return prev, err
		}
		if s.Status != "waiting_dependencies" || s.QueueReason != "awaiting_parent_merge" || x.ParentID != s.ParentCaseID || x.ChildHead != s.Candidate || !commit.MatchString(x.IntegratedHead) || x.ParentSeq <= 0 {
			return prev, illegal
		}
		s.MergeConflict = nil
		s.IntegratedHead = x.IntegratedHead
		s.stop("succeeded", "integrated")
	case "case.merged_back":
		var x MergedBack
		if err := read(&x); err != nil {
			return prev, err
		}
		if s.Status != "succeeded" || !p.Code || s.ParentCaseID != "" || s.Candidate == "" || s.MergedBackCommit != "" || x.CandidateCommit != s.Candidate || !commit.MatchString(x.HeadCommit) {
			return prev, illegal
		}
		s.MergedBackCommit = x.HeadCommit
		s.MergedBackBranch = x.TargetBranch
	case "case.timer_fired":
		var x Timer
		if err := read(&x); err != nil {
			return prev, err
		}
		if s.NextDueAt == nil || !x.DueAt.Equal(*s.NextDueAt) || now.Before(x.DueAt) {
			return prev, illegal
		}
		if s.Status == "observing" && x.Kind == "observe" {
			s.settle(p)
		} else if s.Status == "queued" && x.Kind == "queue" {
			s.queue("", now)
		} else {
			return prev, illegal
		}
	case "case.retry_requested", "case.blocked", "case.canceled":
		var x Reason
		if err := read(&x); err != nil {
			return prev, err
		}
		if x.Reason == "" {
			return prev, illegal
		}
		switch e.Type {
		case "case.canceled":
			s.stop("canceled", x.Reason)
		case "case.blocked":
			s.stop("blocked", x.Reason)
		default:
			if s.Status != "blocked" && !(s.Status == "failed" && e.Actor.Kind == "user") {
				return prev, illegal
			}
			if s.QueueReason == "merge_conflict" {
				if e.Actor.Kind != "kernel" || s.MergeConflict == nil {
					return prev, illegal
				}
				s.restartMerge(p)
				break
			}
			if e.Actor.Kind == "user" {
				s.Loops = 0
				if s.ParentCaseID != "" {
					s.IntegrationHead = ""
				}
			}
			s.enter(p, p.Protocol.Entry, true)
		}
	default:
		return prev, invalid("Unknown event type")
	}
	s.CandidateCommit = s.Candidate
	return s, nil
}
