package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/ai-builder/controller/internal/capabilities/resources"
	"github.com/ai-builder/controller/internal/capabilities/scripts"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control/fleet"
	"github.com/ai-builder/controller/internal/control/sessions"
	"github.com/ai-builder/controller/internal/control/workspaces"
	"github.com/ai-builder/controller/internal/kernel"
	"github.com/ai-builder/controller/internal/pgutil"

	"github.com/jackc/pgx/v5"
)

func placementQuery(q kernel.PlacementQuery) fleet.PlacementQuery {
	return fleet.PlacementQuery{Scope: q.Scope.Scope, RunAs: q.RunAs, ProjectID: projectID(q.Scope), WorkspaceID: q.WorkspaceID, Kind: q.Kind, Affinity: q.Affinity, Labels: q.Labels, Harnesses: q.Harnesses, RequireAffinity: q.Pinned}
}
func (p *casePorts) Candidates(ctx context.Context, q kernel.PlacementQuery) ([]kernel.MachineCandidate, error) {
	rows, e := p.app.control.Fleet.Candidates(ctx, placementQuery(q), p.cfg.Now())
	var out []kernel.MachineCandidate
	for _, m := range rows {
		v := kernel.MachineCandidate{CandidateIdentity: kernel.CandidateIdentity{MachineID: m.ID, InstanceID: m.InstanceID, Revision: m.MetadataVersion}, Online: m.Online, Workspace: true, Runner: m.ScriptExecution, CaseExecutionVersion: m.CaseExecutionVersion, Capacity: m.Capacity, Used: m.Used, Labels: m.CaseLabels}
		for _, h := range m.Harnesses {
			if h.Available {
				v.Harnesses = append(v.Harnesses, h.ID)
			}
		}
		out = append(out, v)
	}
	return out, e
}
func unavailableCandidate(err error) error {
	var prob *contract.Problem
	if errors.As(err, &prob) {
		switch prob.Code {
		case "NO_CAPACITY", "INSTANCE_CHANGED", "NO_ELIGIBLE_ACCOUNT", "ACCOUNT_BUSY":
			return kernel.ErrUnavailable
		}
	}
	return err
}
func (p *casePorts) ReserveTx(ctx context.Context, tx pgx.Tx, i kernel.CandidateIdentity, r kernel.ExecutionRef) (kernel.MachineReservation, error) {
	c, e := kernel.Load(ctx, tx, r.CaseID, false)
	if e != nil {
		return kernel.MachineReservation{}, e
	}
	n := c.Snapshot.Protocol.Nodes[c.NodeID]
	v := c.Snapshot.Profiles[c.NodeID]
	q := fleet.PlacementQuery{Scope: c.Scope.Scope, RunAs: c.RunAs, ProjectID: projectID(c.Scope), WorkspaceID: c.WorkspaceID, Kind: n.Kind, Affinity: c.Affinity, Labels: v.MachineLabels, RequireAffinity: c.Snapshot.Code && c.Affinity != ""}
	if n.RunOn == "fleet" {
		q.WorkspaceID = ""
	}
	for _, pref := range v.Preferences {
		q.Harnesses = append(q.Harnesses, pref.HarnessID)
	}
	b, e := p.app.control.Fleet.ReserveTx(ctx, tx, q, fleet.Instance{MachineID: i.MachineID, InstanceID: i.InstanceID}, fleet.ExecutionRef{CaseID: r.CaseID, NodeID: r.NodeID, Attempt: r.Attempt, LeaseEpoch: r.LeaseEpoch}, p.cfg.Now())
	return kernel.MachineReservation{ID: b.ReservationID, MachineID: b.MachineID, InstanceID: b.InstanceID, Generation: r.LeaseEpoch}, unavailableCandidate(e)
}
func placement(ctx context.Context, tx pgx.Tx, m kernel.MachineReservation) (fleet.MachineReservation, error) {
	b := fleet.MachineReservation{ReservationID: m.ID, Instance: fleet.Instance{MachineID: m.MachineID, InstanceID: m.InstanceID}}
	e := tx.QueryRow(ctx, "select case_id,node_id,attempt,lease_epoch from aib_cp_case_placement where reservation_id=$1 and machine_id=$2 and instance_id=$3 and lease_epoch=$4", m.ID, m.MachineID, m.InstanceID, m.Generation).Scan(&b.CaseID, &b.NodeID, &b.Attempt, &b.LeaseEpoch)
	return b, e
}
func (p *casePorts) ReleaseTx(ctx context.Context, tx pgx.Tx, m kernel.MachineReservation) error {
	b, e := placement(ctx, tx, m)
	if e != nil {
		return e
	}
	return p.app.control.Fleet.ReleaseTx(ctx, tx, b)
}
func (p *casePorts) publish(ctx context.Context, c contract.CommittedChanges) {
	pgutil.AfterCommit(ctx, func() { p.app.control.Publish(c) })
}

// Consume credentials in this transaction. Only the encrypted operation ID crosses the port.
func (p *casePorts) SelectTx(ctx context.Context, tx pgx.Tx, m kernel.MachineReservation, prefs []kernel.Preference) (kernel.AccountSelection, error) {
	var out kernel.AccountSelection
	b, e := placement(ctx, tx, m)
	if e != nil {
		return out, e
	}
	c, e := kernel.Load(ctx, tx, b.CaseID, false)
	if e != nil {
		return out, e
	}
	var machine fleet.Machine
	if e = tx.QueryRow(ctx, "select record->'machine' from aib_cp_machines where id=$1", m.MachineID).Scan(&machine); e != nil {
		return out, e
	}
	var list []resources.Preference
	for _, v := range prefs {
		list = append(list, resources.Preference(v))
	}
	f := p.app.control.Fleet
	sel, e := p.app.resources.SelectTx(ctx, tx, c.RunAs, list, func(ctx context.Context, tx pgx.Tx, v resources.Preference) (string, error) {
		_, g, e := f.CaseChoicesTx(ctx, tx, b.Instance, v.HarnessID, v.ModelID, v.Effort)
		if e != nil || g == 0 {
			return "", e
		}
		return fleet.AccountVendor(machine, v.HarnessID), nil
	}, p.cfg.Now())
	if e != nil {
		return out, unavailableCandidate(e)
	}
	id, changes, e := f.BindTx(ctx, tx, b, fleet.AccountRequest{HarnessID: sel.HarnessID, PoolID: sel.AccountPoolID, Purpose: "default", ExpiresAt: p.cfg.Now().Add(time.Minute), Selection: fleet.AccountSelection{AccountID: sel.AccountID, AccountVersion: sel.AccountVersion, Vendor: sel.Vendor, PayloadHash: sel.PayloadHash, Secret: sel.Secret}}, p.cfg.Now())
	if e != nil {
		return out, unavailableCandidate(e)
	}
	p.publish(ctx, changes)
	return kernel.AccountSelection{ID: id, Generation: int64(indexPreference(prefs, kernel.Preference(sel.Preference))), Preference: kernel.Preference(sel.Preference)}, nil
}
func indexPreference(list []kernel.Preference, v kernel.Preference) int {
	for i, x := range list {
		if x == v {
			return i + 1
		}
	}
	return 0
}
func (p *casePorts) BindTx(ctx context.Context, tx pgx.Tx, s kernel.AccountSelection, r kernel.ExecutionRef) (kernel.BindingRef, error) {
	c, e := kernel.Load(ctx, tx, r.CaseID, false)
	if e != nil {
		return kernel.BindingRef{}, e
	}
	idx := indexPreference(c.Snapshot.Profiles[r.NodeID].Preferences, s.Preference)
	if idx == 0 {
		return kernel.BindingRef{}, pinnedAsset()
	}
	return kernel.BindingRef{ID: s.ID, Generation: int64(idx)}, nil
}
func sessionRef(r kernel.ExecutionRef) sessions.CaseExecution {
	return sessions.CaseExecution{CaseID: r.CaseID, NodeID: r.NodeID, Attempt: r.Attempt, LeaseEpoch: r.LeaseEpoch}
}
func (p *casePorts) OpenTx(ctx context.Context, tx pgx.Tx, d kernel.AgentDispatch) (kernel.ExecutionBinding, error) {
	var out kernel.ExecutionBinding
	b, e := placement(ctx, tx, d.Reservation)
	if e != nil {
		return out, e
	}
	if d.Binding.Generation < 1 || int(d.Binding.Generation) > len(d.Settings.Preferences) {
		return out, pinnedAsset()
	}
	v := d.Settings.Preferences[d.Binding.Generation-1]
	opts, g, e := p.app.control.Fleet.CaseChoicesTx(ctx, tx, b.Instance, v.HarnessID, v.ModelID, v.Effort)
	if e != nil {
		return out, e
	}
	if g == 0 {
		return out, kernel.ErrUnavailable
	}
	var m fleet.Machine
	if e = tx.QueryRow(ctx, "select record->'machine' from aib_cp_machines where id=$1", d.MachineID).Scan(&m); e != nil {
		return out, e
	}
	var cwd string
	if d.WorkspaceID != "" {
		e = tx.QueryRow(ctx, "select path from aib_cp_workspaces where id=$1 and not deleted and status='ready'", d.WorkspaceID).Scan(&cwd)
		if e != nil {
			return out, e
		}
	} else if len(m.Roots) > 0 {
		cwd = m.Roots[0]
	}
	if cwd == "" {
		return out, pinnedAsset()
	}
	endpoint := m.ControllerURL
	if endpoint == "" {
		endpoint = p.cfg.PublicOrigin
	}
	scopes := []string{}
	for k, name := range map[string]string{"knowledge": "memory", "storage": "files", "messaging": "messages", "tables": "tables"} {
		if d.Settings.Capabilities[k] == "write" || d.Settings.Capabilities[k] == "read" {
			scopes = append(scopes, name)
		}
	}
	s := sessions.Start{InitialInbox: &sessions.InboxEntry{Kind: "message", Text: d.Settings.SystemPrompt + "\n" + d.Objective, SenderUserID: d.RunAs}, ID: d.ExternalID, OwnerID: d.RunAs, ProjectID: projectID(d.Scope), MachineID: d.MachineID, HarnessID: v.HarnessID, WorkspaceID: d.WorkspaceID, Target: sessions.Instance{MachineID: d.MachineID, InstanceID: d.InstanceID}, RuntimeEndpoint: endpoint, Details: sessions.Details{Title: d.CaseID, Cwd: cwd, ModelID: opts.ModelID, ConfigOptions: opts.ConfigOptions, AutomationScopes: &scopes, Worktree: d.Repo != "", CaseBaseCommit: d.StartCommit}, OpenPayload: map[string]any{"cwd": cwd, "title": d.CaseID}}
	if s.Details.Worktree {
		s.ExpectedWorktreePath = m.WorktreePath(cwd, s.ID, false)
		s.OpenPayload["locationMode"] = "attached"
		if d.ConflictHead != "" {
			s.OpenPayload["caseConflictHead"] = d.ConflictHead
		} else if d.Candidate != "" {
			s.OpenPayload["caseCandidate"] = d.Candidate
		}
	}
	x, changes, e := p.app.control.Sessions.OpenTx(ctx, tx, sessions.AgentDispatch{Start: s, Execution: sessionRef(d.ExecutionRef), ReservationID: d.Reservation.ID, CatalogGeneration: g}, p.cfg.Now())
	if e != nil {
		return out, e
	}
	p.publish(ctx, changes)
	return kernel.ExecutionBinding{ExecutionRef: d.ExecutionRef, CommandID: x.CommandID}, nil
}
func (p *casePorts) Retire(ctx context.Context, r kernel.ExecutionRef) error {
	var stopped bool
	err := pgutil.WithTransaction(ctx, p.app.state, func(ctx context.Context, tx pgx.Tx) error {
		var state string
		e := tx.QueryRow(ctx, "select state from aib_cp_case_placement where case_id=$1 and lease_epoch=$2 and instance_id=$3 for update", r.CaseID, r.LeaseEpoch, r.InstanceID).Scan(&state)
		if e != nil {
			return e
		}
		if state == "preparing" {
			stopped = true
			return nil
		}
		if state == "stopping" {
			return tx.QueryRow(ctx, `select exists(select 1 from aib_cp_commands where session_id=$1 and instance_id=$2 and kind='close' and result->>'ok'='true' and not retired)`, r.ExternalID, r.InstanceID).Scan(&stopped)
		}
		changes, e := p.app.control.Sessions.RetireTx(ctx, tx, sessions.ExecutionBinding{SessionID: r.ExternalID, Instance: sessions.Instance{MachineID: r.MachineID, InstanceID: r.InstanceID}, CaseExecution: sessionRef(r)}, p.cfg.Now())
		if e == nil {
			p.publish(ctx, changes)
		}
		return e
	})
	if err == nil && !stopped {
		return kernel.ErrUnavailable
	}
	return err
}
func worktree(ctx context.Context, tx pgx.Tx, id string, attempt int64) (string, workspaces.Node, error) {
	var s string
	var n workspaces.Node
	e := tx.QueryRow(ctx, `select id,coalesce(worker_machine_id,machine_id),instance_id from aib_cp_sessions where meta#>>'{session,caseExecution,caseId}'=$1 and meta#>>'{session,worktreeBranch}'='aib/case-'||$1 and meta#>>'{session,caseExecution,attempt}'=$2 order by updated_at desc limit 1`, id, fmt.Sprint(attempt)).Scan(&s, &n.MachineID, &n.InstanceID)
	return s, n, e
}
func (p *casePorts) EnqueueTx(ctx context.Context, tx pgx.Tx, d kernel.ExecDispatch) (kernel.ExecutionBinding, error) {
	var out kernel.ExecutionBinding
	c, e := kernel.Load(ctx, tx, d.CaseID, false)
	if e != nil {
		return out, e
	}
	n := c.Snapshot.Protocol.Nodes[d.NodeID]
	input, e := json.Marshal(map[string]any{"evidence": d.Input})
	if e != nil {
		return out, e
	}
	x := scripts.ExecDispatch{RunID: d.ExternalID, Execution: scripts.CaseExecution(sessionRef(d.ExecutionRef)), ScriptID: d.Script.ID, ScriptVersion: d.Script.Version, Scope: d.Scope.Scope, ProjectID: projectID(d.Scope), RunAs: d.RunAs, ReservationID: d.Reservation.ID, MachineID: d.MachineID, InstanceID: d.InstanceID, RunOn: n.RunOn, WorkspaceID: d.WorkspaceID, TimeoutSeconds: n.TimeoutSeconds, ApprovedInput: c.Approved, Input: input}
	if n.RunOn == "workspace" {
		x.CandidateCommit = d.Commit
		x.WorktreeSessionID, _, e = worktree(ctx, tx, d.CaseID, d.Attempt)
		if e != nil {
			return out, e
		}
	}
	b, e := p.scripts.EnqueueTx(ctx, tx, x)
	if e != nil {
		return out, e
	}
	pgutil.AfterCommit(ctx, p.scripts.Signal)
	return kernel.ExecutionBinding{ExecutionRef: d.ExecutionRef, CommandID: b.RunID}, nil
}
func scriptBinding(r kernel.ExecutionRef) scripts.ExecutionBinding {
	return scripts.ExecutionBinding{RunID: r.ExternalID, Execution: scripts.CaseExecution(sessionRef(r))}
}
func (p *casePorts) Result(ctx context.Context, b kernel.ExecutionBinding) (kernel.ScriptObservation, error) {
	var out kernel.ScriptObservation
	x, e := p.scripts.Result(ctx, scriptBinding(b.ExecutionRef))
	if e == nil && x.ExitCode == nil && scripts.Done(x.Status) {
		out.Done = true
	}
	if e != nil || x.ExitCode == nil {
		return out, e
	}
	if x.Commit != "" {
		diff, e := p.verifyCommit(ctx, b.ExecutionRef, x.Commit)
		if e != nil || diff == nil {
			return out, e
		}
		out.Diff = diff
	}
	out.Done = true
	out.Exit = &kernel.ScriptExit{ScriptID: x.ScriptID, ScriptVersion: x.Version, RunID: x.RunID, ExitCode: *x.ExitCode}
	for k, v := range x.Metrics {
		out.Metrics = append(out.Metrics, kernel.Metric{Name: k, Value: v, RunID: x.RunID})
	}
	sort.Slice(out.Metrics, func(i, j int) bool { return out.Metrics[i].Name < out.Metrics[j].Name })
	return out, nil
}
func (p *casePorts) Cancel(ctx context.Context, r kernel.ExecutionRef) error {
	b := scriptBinding(r)
	stopped, e := p.scripts.Stopped(ctx, b)
	if e != nil {
		return e
	}
	if stopped {
		return nil
	}
	if e = p.scripts.Cancel(ctx, b); e != nil {
		return e
	}
	return kernel.ErrUnavailable
}

type caseGit struct{ *casePorts }

func (g caseGit) EnqueueTx(ctx context.Context, tx pgx.Tx, d kernel.GitDispatch) (kernel.ExecutionBinding, error) {
	var out kernel.ExecutionBinding
	s, n, e := worktree(ctx, tx, d.CaseID, d.Attempt)
	if e != nil {
		return out, e
	}
	cmd, e := g.app.control.Workspaces.EnqueueTx(ctx, tx, workspaces.GitDispatch{Kind: workspaces.CaseMerge, Target: n, CommandID: d.ExternalID, WorkspaceID: d.WorkspaceID, WorktreeSessionID: s, ExpectedHead: d.ExpectedHead, CandidateCommit: d.Candidate, Execution: workspaces.CaseExecution(sessionRef(d.ExecutionRef))}, g.cfg.Now())
	if e != nil {
		return out, e
	}
	g.publish(ctx, contract.CommittedChanges{{Kind: "operation", ID: contract.EntityID(cmd.ID), MachineID: contract.EntityID(n.MachineID)}})
	return kernel.ExecutionBinding{ExecutionRef: d.ExecutionRef, CommandID: cmd.ID}, nil
}
func (g caseGit) Result(ctx context.Context, b kernel.ExecutionBinding) (kernel.GitObservation, error) {
	x, e := g.app.control.Workspaces.Result(ctx, b.CommandID, workspaces.CaseExecution(sessionRef(b.ExecutionRef)))
	var problem *contract.Problem
	if errors.As(e, &problem) {
		if problem.Code == "WORKSPACE_OPERATION_PENDING" {
			return kernel.GitObservation{}, nil
		}
		if problem.Code == "CASE_GIT_FAILED" {
			return kernel.GitObservation{Done: true, Failure: "case_git_failed"}, nil
		}
	}
	return kernel.GitObservation{Done: e == nil, Head: x.Head, ConflictFiles: x.ConflictFiles}, e
}
