package kernel

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

var ErrUnavailable = errors.New("candidate no longer available")

func Placement(c Case) PlacementQuery {
	p := c.Snapshot
	n := p.Protocol.Nodes[c.NodeID]
	v := p.Profiles[c.NodeID]
	q := PlacementQuery{Scope: c.Scope, RunAs: c.RunAs, WorkspaceID: c.WorkspaceID, Repo: p.Repo, Kind: n.Kind,
		MachineID: p.Scripts[c.NodeID].MachineID, Labels: v.MachineLabels}
	if p.Code && n.RunOn != "fleet" {
		q.Affinity = c.Affinity
		q.Pinned = c.Affinity != ""
	}
	for _, pref := range v.Preferences {
		q.Harnesses = append(q.Harnesses, pref.HarnessID)
	}
	if n.Kind == "exec" {
		q.Labels = n.MachineLabels
	}
	if n.RunOn == "fleet" {
		q.WorkspaceID = ""
		q.Repo = ""
	}
	return q
}

func Rank(q PlacementQuery, all []MachineCandidate) ([]MachineCandidate, string) {
	out := []MachineCandidate{}
	reason := "no_eligible_machine"
	if q.Scope.Scope == "project" && len(all) == 0 {
		reason = "no_matching_project_location_or_machine"
	}
	for _, m := range all {
		if q.MachineID != "" && q.MachineID != m.MachineID || !m.Online || m.CaseExecutionVersion < 1 || m.InstanceID == "" || !subset(q.Labels, m.Labels) || q.WorkspaceID != "" && !m.Workspace || q.Pinned && q.Affinity != m.MachineID || q.Kind == "exec" && !m.Runner || q.Kind == "agent" && !slices.ContainsFunc(q.Harnesses, func(h string) bool { return slices.Contains(m.Harnesses, h) }) {
			continue
		}
		if m.Capacity <= m.Used {
			reason = "no_capacity"
			continue
		}
		out = append(out, m)
	}
	slices.SortFunc(out, func(a, b MachineCandidate) int {
		if a.MachineID == q.Affinity && b.MachineID != q.Affinity {
			return -1
		}
		if b.MachineID == q.Affinity && a.MachineID != q.Affinity {
			return 1
		}
		if d := a.Used*b.Capacity - b.Used*a.Capacity; d != 0 {
			return d
		}
		if a.Used != b.Used {
			return a.Used - b.Used
		}
		return strings.Compare(a.MachineID, b.MachineID)
	})
	return out, reason
}

func (s *Store) Step(ctx context.Context, id string) error {
	c, e := Load(ctx, s.Pool, id, false)
	if e != nil {
		return e
	}
	var machines []MachineCandidate
	if c.Status == "queued" && c.Snapshot.Protocol.Nodes[c.NodeID].Kind != "gate" {
		machines, e = s.Fleet.Candidates(ctx, Placement(c))
		if e != nil {
			return e
		}
	}
	return pgutil.WithTransaction(ctx, s.Pool, func(ctx context.Context, tx pgx.Tx) error { return s.StepTx(ctx, tx, c, machines) })
}

func (s *Store) StepTx(ctx context.Context, tx pgx.Tx, snapshot Case, machines []MachineCandidate) error {
	a := Actor{UserID: snapshot.RunAs}
	auth := s.AuthorizeTx(ctx, tx, a, snapshot.Scope, "write")
	c, e := Load(ctx, tx, snapshot.ID, true)
	if e != nil {
		return e
	}
	now := s.now()
	if c.LastSeq != snapshot.LastSeq || c.NextDueAt == nil || c.NextDueAt.After(now) {
		return nil
	}
	send := func(typ string, x any) error {
		_, e := s.append(ctx, tx, c, system(c.ID, typ, fmt.Sprintf("effect:%d:%s", c.LastSeq, typ), x))
		return e
	}
	if auth != nil {
		return blockError(auth, send)
	}
	if c.Status == "observing" {
		return send("timer_fired", Timer{"observe", *c.NextDueAt})
	}
	if c.Execution != nil {
		return send("lease_lost", Lost{c.NodeID, "expired"})
	}
	if c.Status != "queued" {
		return nil
	}
	var stopping bool
	if err := tx.QueryRow(ctx, "select exists(select from aib_case_effects where case_id=$1 and kind='stop' and status='pending')", c.ID).Scan(&stopping); err != nil || stopping {
		return err
	}
	if c.QueueReason != "" {
		return send("timer_fired", Timer{"queue", *c.NextDueAt})
	}
	p := c.Snapshot
	n := p.Protocol.Nodes[c.NodeID]
	if n.Mode == "rule" {
		return send("gate_evaluated", Evaluate(p, c.State))
	}
	if n.Kind == "exec" && n.RunOn == "workspace" && p.Code && p.Scripts[c.NodeID].Purpose == "read_only" && executionCommit(c) == "" {
		return send("blocked", Reason{"missing_candidate"})
	}
	if n.Kind == "agent" {
		if due := c.budget(p, now); due != nil {
			return send("queued", Queued{"wake_budget", *due})
		}
		if err := s.Assets.CheckProfileTx(ctx, tx, a, c.Scope, p.Profiles[c.NodeID]); err != nil {
			return blockError(err, send)
		}
	} else {
		info, err := s.Assets.ScriptTx(ctx, tx, a, c.Scope, *n.Script, n.MachineLabels)
		if err != nil {
			return blockError(err, send)
		}
		if info.Purpose != p.Scripts[c.NodeID].Purpose {
			return send("blocked", Reason{"PINNED_ASSET_UNAVAILABLE"})
		}
	}
	options, reason := Rank(Placement(c), machines)
	for _, m := range options {
		reason = "no_capacity"
		err := pgx.BeginFunc(ctx, tx, func(t pgx.Tx) error {
			prefix := "session_"
			if n.Kind == "exec" {
				prefix = "srun_"
			}
			r := ExecutionRef{c.ID, c.NodeID, m.MachineID, m.InstanceID, fmt.Sprintf("%s%s_%d", prefix, c.ID, c.LeaseEpoch+1), c.Attempt, c.LeaseEpoch + 1}
			res, err := s.Fleet.ReserveTx(ctx, t, m.CandidateIdentity, r)
			if err != nil {
				return err
			}
			var bind BindingRef
			if n.Kind == "agent" {
				reason = "no_eligible_account"
				prefs := []Preference{}
				for _, v := range p.Profiles[c.NodeID].Preferences {
					if slices.Contains(m.Harnesses, v.HarnessID) {
						prefs = append(prefs, v)
					}
				}
				sel, err := s.Accounts.SelectTx(ctx, t, res, prefs)
				if err != nil {
					return err
				}
				bind, err = s.Accounts.BindTx(ctx, t, sel, r)
				if err != nil {
					return err
				}
			}
			if resource := p.Resources[c.NodeID]; resource != "" {
				reason = "resource_busy"
				tag, err := t.Exec(ctx, `insert into aib_case_resource_slots select $1,$2,$3,$4 where not exists(select 1 from aib_cases where status='queued' and projection->>'queueReason'='resource_busy' and protocol_snapshot->'resources'->>node_id=$1 and ((projection->>'queuedAt')::timestamptz,id)<($5,$2)) on conflict do nothing`, resource, c.ID, r.LeaseEpoch, now, c.QueuedAt)
				if err != nil {
					return err
				}
				if tag.RowsAffected() == 0 {
					return ErrUnavailable
				}
			}
			until := now.Add(time.Duration(min(90, n.TimeoutSeconds)) * time.Second)
			grant := Grant{c.NodeID, n.Kind, r.MachineID, r.InstanceID, r.ExternalID, until, res, c.WorkspaceID}
			out, err := s.append(ctx, t, c, system(c.ID, "lease_granted", "run:"+r.ExternalID+":grant", grant))
			if err != nil {
				return err
			}
			cur := out.Case
			if n.Kind == "agent" {
				if !bind.Ready {
					return addEffect(ctx, t, cur, "binding", bind)
				}
				return s.open(ctx, t, cur, bind)
			}
			binding, err := s.Scripts.EnqueueTx(ctx, t, ExecDispatch{r, res, c.Scope, *n.Script, c.RunAs, c.WorkspaceID, p.Repo, executionCommit(c), p.Scripts[c.NodeID].Purpose, c.evidence()})
			if err != nil {
				return err
			}
			if binding.ExecutionRef != r {
				return stale()
			}
			return addEffect(ctx, t, cur, "script", binding)
		})
		if !errors.Is(err, ErrUnavailable) {
			if err != nil {
				return blockError(err, send)
			}
			return nil
		}
		if reason == "resource_busy" {
			break
		}
	}
	return send("queued", Queued{reason, now.Add(15 * time.Second)})
}

func (s *Store) open(ctx context.Context, tx pgx.Tx, c Case, b BindingRef) error {
	r := *c.Execution
	start := c.BaseCommit
	if c.ParentCaseID != "" && c.Snapshot.Code && c.Candidate == "" && c.IntegrationHead == "" {
		parent, err := Load(ctx, tx, c.ParentCaseID, false)
		if err != nil {
			return err
		}
		if parent.terminal() || parent.IntegrationHead == "" {
			return conflict("Parent integration branch is not available")
		}
		start = parent.IntegrationHead
		if c.BaseCommit != start {
			cmd := system(c.ID, "base_pinned", "parent-base:"+r.ExternalID, Base{c.Snapshot.Repo, c.WorkspaceID, start, c.IntegrationBranch})
			cmd.Execution = &r
			result, err := s.append(ctx, tx, c, cmd)
			if err != nil {
				return err
			}
			c = result.Case
		}
	}
	d := AgentDispatch{ExecutionRef: r, Reservation: *c.Reservation, Binding: b, Settings: c.Snapshot.Profiles[c.NodeID], Scope: c.Scope, RunAs: c.RunAs, WorkspaceID: c.WorkspaceID, Repo: c.Snapshot.Repo, Base: c.BaseCommit, Branch: c.IntegrationBranch, Objective: c.Objective, StartCommit: start, Candidate: c.Candidate}
	if c.MergeConflict != nil && c.NodeID == c.Snapshot.Protocol.Entry && c.Candidate == "" {
		detail := *c.MergeConflict
		detail.IntegrationHead = start
		d.ConflictHead = detail.Candidate
		d.Objective += "\nResolve the merge conflict in this isolated worktree. Reapply the candidate changes onto the checked-out integration HEAD and commit the resolution. Conflict data: " + string(raw(detail))
	}
	x, e := s.Sessions.OpenTx(ctx, tx, d)
	if e != nil {
		return e
	}
	if x.ExecutionRef != r {
		return stale()
	}
	cmd := system(c.ID, "agent_dispatched", "run:"+r.ExternalID+":open", Dispatched{r.NodeID, r.ExternalID, x.CommandID})
	cmd.Execution = &r
	_, e = s.append(ctx, tx, c, cmd)
	return e
}

func (s *Store) BindingReadyTx(ctx context.Context, tx pgx.Tx, r ExecutionRef, b BindingRef) error {
	c, e := Load(ctx, tx, r.CaseID, true)
	if e != nil {
		return e
	}
	if c.Execution == nil || *c.Execution != r || !s.now().Before(*c.LeaseUntil) {
		return stale()
	}
	tag, e := tx.Exec(ctx, `update aib_case_effects set status='done' where case_id=$1 and kind='binding' and status='pending' and input->>'ID'=$2 and input->>'Generation'=$3`, c.ID, b.ID, fmt.Sprint(b.Generation))
	if e != nil {
		return e
	}
	if tag.RowsAffected() != 1 {
		return stale()
	}
	if !b.Ready {
		_, e = s.append(ctx, tx, c, system(c.ID, "lease_lost", "run:"+r.ExternalID+":bind", Lost{c.NodeID, "account_failed"}))
		return e
	}
	if e = s.AuthorizeTx(ctx, tx, Actor{UserID: c.RunAs}, c.Scope, "write"); e != nil {
		return e
	}
	return s.open(ctx, tx, c, b)
}

func executionCommit(c Case) string {
	if c.Frozen && c.IntegrationHead != "" {
		return c.IntegrationHead
	}
	return c.Candidate
}
