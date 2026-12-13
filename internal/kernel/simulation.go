package kernel

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type History struct {
	SourceID string    `json:"sourceId"`
	From     time.Time `json:"from"`
	To       time.Time `json:"to"`
}
type Trigger struct {
	EventID    string    `json:"eventId"`
	EventType  string    `json:"eventType"`
	RecordedAt time.Time `json:"recordedAt"`
	SourceID   string    `json:"sourceId"`
	SubjectID  string    `json:"subjectId,omitempty"`
	OriginRef  string    `json:"originRef,omitempty"`
	Severity   string    `json:"severity"`
}
type SimEvents struct {
	Events []Trigger `json:"events"`
}
type Outcome struct {
	NodeID string          `json:"nodeId"`
	Visit  int             `json:"visit"`
	Kind   string          `json:"kind"`
	Value  json.RawMessage `json:"value"`
}
type DryRunInput struct {
	Scope       ScopeRef   `json:"scope"`
	BaseVersion int64      `json:"baseVersion"`
	Changes     ChangeSet  `json:"changes"`
	History     *History   `json:"history,omitempty"`
	Simulation  *SimEvents `json:"simulation,omitempty"`
	Outcomes    []Outcome  `json:"outcomes,omitempty"`
}
type Simulation struct {
	Summary       SummaryCard `json:"summary"`
	CandidateHash string      `json:"candidateHash"`
	Matched       int         `json:"matched"`
	Created       int         `json:"created"`
	Merged        int         `json:"merged"`
	Trace         []Trace     `json:"trace"`
	Stops         []Trace     `json:"stops"`
	Simulated     bool        `json:"simulated"`
}
type Trace struct {
	CaseID     string    `json:"caseId"`
	NodeID     string    `json:"nodeId"`
	Kind       string    `json:"kind"`
	Provenance string    `json:"provenance"`
	RecordedAt time.Time `json:"recordedAt"`
}
type Match struct {
	TargetID, ProtocolID, ActiveKey  string
	CoalesceSeconds, CooldownSeconds int
}
type virtualCase struct {
	State
	p         ProtocolSnapshot
	due, last time.Time
	m         Match
}

func (s *Store) DryRun(ctx context.Context, a Actor, r ScopeRef, in DryRunInput) (Simulation, error) {
	out := Simulation{Simulated: true, Trace: []Trace{}, Stops: []Trace{}}
	err := s.read(ctx, func(tx pgx.Tx) error {
		if a.Runtime && !a.AutomationConfig {
			return forbidden()
		}
		if e := s.AuthorizeTx(ctx, tx, a, r, "read"); e != nil {
			return e
		}
		v, e := head(ctx, tx, r, false)
		if e != nil {
			return e
		}
		if in.BaseVersion != v {
			return configStale()
		}
		c, summary, e := s.build(ctx, tx, a, DraftInput{r, v, in.Changes})
		if e != nil {
			return e
		}
		out.CandidateHash = hash(c)
		out.Summary = summary
		if (in.History == nil) == (in.Simulation == nil) {
			return bad("Choose history or simulation")
		}
		var events []Trigger
		source := "simulation"
		if h := in.History; h != nil {
			if h.SourceID == "" || !h.To.After(h.From) || h.To.Sub(h.From) > 7*24*time.Hour {
				return bad("Narrow history to seven days")
			}
			events, e = s.Routes.HistoryTx(ctx, tx, a, r, *h, 1001)
			if e != nil {
				return e
			}
			source = "history"
		} else {
			events = slices.Clone(in.Simulation.Events)
		}
		if len(events) > 1000 {
			return bad("Narrow the simulation to 1000 events")
		}
		slices.SortFunc(events, func(a, b Trigger) int {
			if a.RecordedAt.Equal(b.RecordedAt) {
				return strings.Compare(a.EventID, b.EventID)
			}
			return a.RecordedAt.Compare(b.RecordedAt)
		})
		seen := map[string]bool{}
		for _, o := range in.Outcomes {
			k := fmt.Sprintf("%s:%d:%s", o.NodeID, o.Visit, o.Kind)
			if seen[k] || o.Visit < 1 || !slices.Contains([]string{"agent", "exec", "decision", "git_diff", "integration"}, o.Kind) {
				return bad("Duplicate or invalid outcome " + k)
			}
			seen[k] = true
		}
		deliveries := map[string]bool{}
		active := map[string]*virtualCase{}
		for _, ev := range events {
			if ev.EventID == "" || ev.SourceID == "" || ev.EventType == "" || ev.RecordedAt.IsZero() {
				return invalid("Invalid trigger")
			}
			for _, id := range sorted(c.Manifest.Routes) {
				matches, e := s.Routes.Match(c.Manifest.Routes[id], ev)
				if e != nil {
					return e
				}
				for _, m := range matches {
					delivery := hash([]string{m.TargetID, ev.EventID})
					if deliveries[delivery] {
						continue
					}
					deliveries[delivery] = true
					out.Matched++
					key := m.TargetID + ":" + m.ActiveKey
					cur := active[key]
					now := ev.RecordedAt.UTC()
					if cur != nil {
						if e = cur.advance(&out, in.Outcomes, now); e != nil {
							return e
						}
					}
					if cur == nil || cur.terminal() {
						out.Created++
						p, e := s.compile(ctx, tx, a, c, m.ProtocolID, nil)
						if e != nil {
							return e
						}
						var last time.Time
						if cur != nil {
							last = cur.last
						}
						cur = &virtualCase{p: p, m: m, last: last}
						active[key] = cur
						cur.ID = fmt.Sprintf("sim_%d", out.Created)
						branch := ""
						if p.Code {
							branch = "aib/case-" + cur.ID
						}
						x := Created{"simulation", "simulation", a.UserID, Origin{Kind: "route", RouteTargetID: m.TargetID}, hash(p), r, "", []string{}, branch}
						if e = cur.emit(&out, now, "created", x, source); e != nil {
							return e
						}
					} else {
						out.Merged++
					}
					if e = cur.emit(&out, now, "signal_received", Signal{ev.EventID, ev.SourceID, m.TargetID, ev.EventID, 0, ev.EventType}, source); e != nil {
						return e
					}
					if cur.due.IsZero() {
						cur.due = now.Add(time.Duration(m.CoalesceSeconds) * time.Second)
						if t := cur.last.Add(time.Duration(m.CooldownSeconds) * time.Second); t.After(cur.due) {
							cur.due = t
						}
					}
				}
			}
		}
		for _, k := range sorted(active) {
			cur := active[k]
			if e = cur.advance(&out, in.Outcomes, time.Time{}); e != nil {
				return e
			}
			if !cur.terminal() {
				out.Stops = append(out.Stops, Trace{cur.ID, cur.NodeID, cur.Status, "missing_outcome", cur.UpdatedAt})
			}
		}
		return nil
	})
	return out, err
}

func sorted[T any](m map[string]T) []string {
	a := make([]string, 0, len(m))
	for k := range m {
		a = append(a, k)
	}
	slices.Sort(a)
	return a
}

func (c *virtualCase) emit(out *Simulation, t time.Time, kind string, x any, source string) error {
	e := Event{CaseID: c.ID, Seq: c.LastSeq + 1, Attempt: max(1, c.Attempt), Type: "case." + kind, Payload: raw(x), RecordedAt: t}
	epoch := c.LeaseEpoch
	if kind == "lease_granted" {
		epoch++
	}
	if c.Execution != nil || kind == "lease_granted" {
		e.LeaseEpoch = &epoch
	}
	next, err := Reduce(c.p, c.State, e)
	if err != nil {
		return err
	}
	out.Trace = append(out.Trace, Trace{c.ID, c.NodeID, kind, source, t})
	c.State = next
	return nil
}

type SimExec struct {
	ExitCode  int                `json:"exitCode"`
	Metrics   map[string]float64 `json:"metrics,omitempty"`
	Artifacts []Artifact         `json:"artifacts,omitempty"`
}

func (c *virtualCase) advance(out *Simulation, values []Outcome, until time.Time) error {
	if !c.due.IsZero() && (until.IsZero() || !c.due.After(until)) {
		if e := c.emit(out, c.due, "route_woken", Wake{c.m.TargetID, 1, c.due}, "rule"); e != nil {
			return e
		}
		c.last = c.due
		c.due = time.Time{}
	}
	for !c.terminal() {
		t := c.UpdatedAt
		n := c.p.Protocol.Nodes[c.NodeID]
		emit := func(k string, x any) error { return c.emit(out, t, k, x, "outcome") }
		if c.Status == "observing" && c.ObserveUntil.Before(t) {
			return conflict("Simulation clock passed observation cutoff")
		}
		if c.Status == "observing" {
			if !until.IsZero() && until.Before(*c.ObserveUntil) {
				return nil
			}
			if e := c.emit(out, *c.ObserveUntil, "timer_fired", Timer{"observe", *c.ObserveUntil}, "rule"); e != nil {
				return e
			}
			continue
		}
		if c.QueueReason == "route" {
			return nil
		}
		if c.needsPacket(c.p) {
			if e := c.emit(out, t, "decision_requested", c.packet(c.p), "rule"); e != nil {
				return e
			}
			continue
		}
		if n.Mode == "rule" && c.Status == "queued" {
			if e := c.emit(out, t, "gate_evaluated", Evaluate(c.p, c.State), "rule"); e != nil {
				return e
			}
			continue
		}
		find := func(kind string) json.RawMessage {
			for _, x := range values {
				if x.Kind == kind && x.NodeID == c.NodeID && x.Visit == c.Visits[c.NodeID] {
					return x.Value
				}
			}
			return nil
		}
		if c.QueueReason == "children" {
			v := find("integration")
			if v == nil {
				return nil
			}
			var x Integration
			if e := Decode(v, &x); e != nil {
				return e
			}
			if e := emit("child_settled", ChildSettled{nil, x.ChildID, 2, "waiting_dependencies", x.ChildHead, ""}); e != nil {
				return e
			}
			ref := ExecutionRef{CaseID: c.ID, NodeID: c.NodeID, Attempt: c.Attempt, LeaseEpoch: c.LeaseEpoch, ExternalID: "sim_merge"}
			if e := emit("fact_recorded", Fact{"integration", c.NodeID, ref, "", v}); e != nil {
				return e
			}
			if e := emit("child_settled", ChildSettled{nil, x.ChildID, 3, "succeeded", x.ChildHead, x.IntegratedHead}); e != nil {
				return e
			}
			continue
		}
		if c.Status == "running" && c.Execution != nil {
			return nil
		}
		if c.Packet != nil {
			v := find("decision")
			if v == nil {
				return nil
			}
			var option string
			if e := Decode(v, &option); e != nil {
				return e
			}
			if e := emit("decision_recorded", Decision{c.Packet.ID, option, "", "simulation"}); e != nil {
				return e
			}
			continue
		}
		if c.Status != "queued" {
			return nil
		}
		value := find(n.Kind)
		if value == nil {
			return nil
		}
		if n.Kind == "agent" && c.budget(c.p, t) != nil {
			return nil
		}
		run := fmt.Sprintf("sim_%d", c.LastSeq)
		if e := emit("lease_granted", Grant{c.NodeID, n.Kind, "sim", "sim", run, t.Add(time.Second), MachineReservation{}, ""}); e != nil {
			return e
		}
		fact := func(k string, x any) error {
			return emit("fact_recorded", Fact{k, c.NodeID, *c.Execution, c.Candidate, raw(x)})
		}
		result := "reported"
		if n.Kind == "agent" {
			if e := emit("agent_dispatched", Dispatched{c.NodeID, run, run}); e != nil {
				return e
			}
			if e := emit("claim_recorded", value); e != nil {
				return e
			}
			if c.p.Profiles[c.NodeID].CanSpawnChild {
				target := n.Next["reported"]
				var input json.RawMessage
				for _, o := range values {
					if o.Kind == "integration" && o.NodeID == target && o.Visit == c.Visits[target]+1 {
						input = o.Value
					}
				}
				if input == nil {
					return nil
				}
				var x Integration
				if e := Decode(input, &x); e != nil {
					return e
				}
				if e := emit("base_pinned", Base{c.p.Repo, c.WorkspaceID, x.BeforeHead, "simulation"}); e != nil {
					return e
				}
				if e := emit("integration_ready", IntegrationReady{c.p.Repo, c.IntegrationBranch, x.BeforeHead, 0}); e != nil {
					return e
				}
				if e := emit("child_created", ChildCreated{x.ChildID}); e != nil {
					return e
				}
			} else if c.p.Profiles[c.NodeID].CanWriteCode {
				v := find("git_diff")
				if v == nil {
					return nil
				}
				var g GitDiff
				if e := Decode(v, &g); e != nil {
					return e
				}
				if c.BaseCommit == "" {
					if e := emit("base_pinned", Base{c.p.Repo, c.WorkspaceID, g.BaseCommit, "simulation"}); e != nil {
						return e
					}
				}
				if e := emit("fact_recorded", Fact{"git_diff", c.NodeID, *c.Execution, g.HeadCommit, v}); e != nil {
					return e
				}
				if e := emit("candidate_pinned", Candidate{g.HeadCommit, c.LastSeq}); e != nil {
					return e
				}
			}
		} else {
			if c.p.Code && c.Candidate == "" {
				diff := find("git_diff")
				if diff == nil {
					return nil
				}
				var g GitDiff
				if e := Decode(diff, &g); e != nil {
					return e
				}
				if c.BaseCommit == "" {
					if e := emit("base_pinned", Base{c.p.Repo, c.WorkspaceID, g.BaseCommit, "simulation"}); e != nil {
						return e
					}
				}
				if e := emit("fact_recorded", Fact{"git_diff", c.NodeID, *c.Execution, g.HeadCommit, diff}); e != nil {
					return e
				}
				if e := emit("candidate_pinned", Candidate{g.HeadCommit, c.LastSeq}); e != nil {
					return e
				}
			}
			var v SimExec
			if e := Decode(value, &v); e != nil {
				return e
			}
			if e := fact("script_exit", ScriptExit{n.Script.ID, n.Script.Version, run, v.ExitCode}); e != nil {
				return e
			}
			for _, name := range sorted(v.Metrics) {
				if e := fact("metric", Metric{name, v.Metrics[name], run}); e != nil {
					return e
				}
			}
			for _, a := range v.Artifacts {
				a.RunID = run
				if e := fact("artifact", a); e != nil {
					return e
				}
			}
			result = "ok"
			if v.ExitCode != 0 {
				result = "error"
			}
		}
		if e := emit("execution_finished", Finished{NodeID: c.NodeID, Result: result, FinishedRef: run}); e != nil {
			return e
		}
	}
	return nil
}
