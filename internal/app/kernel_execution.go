package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"
	"unicode/utf8"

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
	return fleet.PlacementQuery{Scope: q.Scope.Scope, RunAs: q.RunAs, ProjectID: projectID(q.Scope), WorkspaceID: q.WorkspaceID, Kind: q.Kind, Affinity: q.Affinity, Labels: q.Labels, Harnesses: q.Harnesses, MachineID: q.MachineID, RequireAffinity: q.Pinned}
}
func (p *casePorts) Candidates(ctx context.Context, q kernel.PlacementQuery) ([]kernel.MachineCandidate, error) {
	rows, e := p.app.control.Fleet.Candidates(ctx, placementQuery(q), p.cfg.Now())
	var out []kernel.MachineCandidate
	for _, m := range rows {
		v := kernel.MachineCandidate{CandidateIdentity: kernel.CandidateIdentity{MachineID: m.ID, InstanceID: m.InstanceID, Revision: m.MetadataVersion}, Online: m.Online, Workspace: true, Runner: m.ScriptExecution, CaseExecutionVersion: m.CaseExecutionVersion, Capacity: m.Capacity, Used: m.Used, Labels: m.PlacementLabels()}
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
		case "SCRIPT_MACHINE_UNAVAILABLE", "NO_CAPACITY", "INSTANCE_CHANGED", "NO_ELIGIBLE_ACCOUNT", "ACCOUNT_BUSY":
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
	q := placementQuery(kernel.Placement(c))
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
	machine, e := caseMachine(ctx, tx, b.Instance)
	if e != nil {
		return out, e
	}
	// Reject an unauthorized directory before sending any account credentials.
	if _, e = caseCwd(ctx, tx, c, machine); e != nil {
		return out, e
	}
	f := p.app.control.Fleet
	var list []resources.Preference
	for _, v := range prefs {
		// A pool switch can replace the catalog. Only filter known local mismatches here.
		if v.AccountPoolID == "" && len(prefs) > 1 {
			_, _, err := f.CaseChoicesTx(ctx, tx, b.Instance, v.HarnessID, v.ModelID, v.Effort)
			var prob *contract.Problem
			if errors.As(err, &prob) && prob.Code == "MODEL_UNAVAILABLE" {
				continue
			}
			if err != nil {
				return out, err
			}
		}
		list = append(list, resources.Preference(v))
	}
	if len(list) == 0 {
		return out, contract.NewProblem(422, "MODEL_UNAVAILABLE", "No requested model or effort is in the current catalog.")
	}
	sel, e := p.app.resources.SelectTx(ctx, tx, c.RunAs, projectID(c.Scope), m.MachineID, list, func(ctx context.Context, tx pgx.Tx, v resources.Preference) (string, error) {
		if v.AccountPoolID == "" {
			return "local", nil
		}
		if !machine.AccountSync {
			return "", nil
		}
		return fleet.AccountVendor(machine, v.HarnessID), nil
	}, p.cfg.Now())
	if e != nil {
		return out, unavailableCandidate(e)
	}
	if sel.AccountPoolID == "" {
		tag, err := tx.Exec(ctx, `UPDATE aib_cp_case_placement SET harness_id=$2,purpose='default' WHERE reservation_id=$1
 AND NOT EXISTS(SELECT FROM aib_cp_fleet_sync_intents WHERE machine_id=$3 AND harness_id=$2 AND domain='account' AND purpose='default' AND status='pending' AND expires_at>$4)`, m.ID, sel.HarnessID, m.MachineID, p.cfg.Now())
		if err != nil {
			return out, err
		}
		if tag.RowsAffected() == 0 {
			return out, kernel.ErrUnavailable
		}
		return kernel.AccountSelection{ID: m.ID, Preference: kernel.Preference(sel.Preference)}, nil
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
func caseMachine(ctx context.Context, tx pgx.Tx, i fleet.Instance) (fleet.Machine, error) {
	var m fleet.Machine
	var cluster string
	err := tx.QueryRow(ctx, `SELECT record->'machine',coalesce(cluster_id,'') FROM aib_cp_machines WHERE id=$1 AND instance_id=$2 AND NOT revoked FOR UPDATE`, i.MachineID, i.InstanceID).Scan(&m, &cluster)
	m.ID, m.InstanceID, m.ClusterID = i.MachineID, i.InstanceID, cluster
	return m, err
}
func caseCwd(ctx context.Context, tx pgx.Tx, c kernel.Case, m fleet.Machine) (string, error) {
	var cwd string
	var err error
	switch {
	case c.WorkspaceID != "":
		err = tx.QueryRow(ctx, `SELECT path FROM aib_cp_workspaces WHERE id=$1 AND machine_id IN ($2,NULLIF($3,'')) AND project_id=$4 AND ($4<>'' OR owner_id=$5)
 AND NOT deleted AND NOT needs_rebuild AND status='ready' AND pending_command_id IS NULL
 AND (worker_machine_id IS NULL OR (worker_machine_id=$2 AND worker_instance_id=$6)) FOR SHARE`, c.WorkspaceID, m.ID, m.ClusterID, projectID(c.Scope), c.RunAs, m.InstanceID).Scan(&cwd)
	case c.Scope.Scope == "project":
		err = tx.QueryRow(ctx, `SELECT record->>'cwd' FROM aib_cp_locations WHERE project_id=$1 AND machine_id IN ($2,NULLIF($3,'')) AND record->>'cwd'<>''
 ORDER BY machine_id=$2 DESC,id LIMIT 1 FOR SHARE`, c.Scope.ID, m.ID, m.ClusterID).Scan(&cwd)
	case len(m.Roots) > 0:
		cwd = m.Roots[0]
	}
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	for _, root := range m.Roots {
		if contract.MachinePathWithin(cwd, root, m.OS == "windows") {
			return cwd, nil
		}
	}
	return "", contract.NewProblem(422, "no_authorized_cwd", "No authorized workspace, project location or machine root.")
}
func reportInstruction(r kernel.ExecutionRef, code bool) string {
	cmd := `aib case report --summary "<简明结论>"`
	if code {
		cmd += " --commit <sha>"
	}
	text := fmt.Sprintf("caseId=%s nodeId=%s。", r.CaseID, r.NodeID)
	if code {
		text += "请先提交候选 commit。"
	}
	return text + "任务完成后必须执行 " + cmd + " 向平台提交结构化报告，再结束回合。"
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
	if opts.ModelID == "" {
		return out, kernel.ErrUnavailable
	}
	c, e := kernel.Load(ctx, tx, d.CaseID, false)
	if e != nil {
		return out, e
	}
	m, e := caseMachine(ctx, tx, b.Instance)
	if e != nil {
		return out, e
	}
	cwd, e := caseCwd(ctx, tx, c, m)
	if e != nil {
		return out, e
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
	title := c.Title
	if title == "" {
		title = c.ID
	}
	title = d.NodeID + " · " + title
	if len(title) > 256 {
		end := 256 - len("…")
		for !utf8.RuneStart(title[end]) {
			end--
		}
		title = title[:end] + "…"
	}
	s := sessions.Start{InitialInbox: &sessions.InboxEntry{Kind: "message", Text: d.Settings.SystemPrompt + "\n" + d.Objective + "\n\n" + reportInstruction(d.ExecutionRef, c.Snapshot.Code), SenderUserID: d.RunAs}, ID: d.ExternalID, OwnerID: d.RunAs, ProjectID: projectID(d.Scope), MachineID: d.MachineID, HarnessID: v.HarnessID, WorkspaceID: d.WorkspaceID, Target: sessions.Instance{MachineID: d.MachineID, InstanceID: d.InstanceID}, RuntimeEndpoint: endpoint, Details: sessions.Details{Title: title, CaseID: c.ID, CaseRole: d.NodeID, CaseAttempt: int(d.Attempt), Cwd: cwd, ModelID: opts.ModelID, ConfigOptions: opts.ConfigOptions, AutomationScopes: &scopes, Worktree: c.Snapshot.Code, CaseBaseCommit: d.StartCommit}, OpenPayload: map[string]any{"cwd": cwd, "title": title}}
	s.Details.AutoApprove = true
	s.OpenPayload["autoApprove"] = s.Details.AutoApprove
	if s.ProjectID != "" {
		s.OpenPayload["projectId"], s.OpenPayload["scopeCwd"] = s.ProjectID, cwd
	}
	if s.Details.Worktree {
		s.ExpectedWorktreePath = m.WorktreePath(cwd, s.ID, false)
		s.OpenPayload["locationMode"] = "attached"
		if d.ConflictHead != "" {
			s.OpenPayload["caseConflictHead"] = d.ConflictHead
		} else if d.Candidate != "" {
			s.OpenPayload["caseCandidate"] = d.Candidate
		}
	}
	x, changes, e := p.app.control.Sessions.OpenTx(ctx, tx, sessions.AgentDispatch{Start: s, Execution: sessionRef(d.ExecutionRef), ReservationID: d.Reservation.ID, LocalAccount: v.AccountPoolID == "", CatalogGeneration: g}, p.cfg.Now())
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
			return tx.QueryRow(ctx, `select not exists(
                select 1 from aib_cp_commands c join aib_cp_sessions s on s.id=c.session_id and s.execution_epoch=c.session_epoch
                join aib_cp_machines m on m.id=c.machine_id and m.instance_id=c.instance_id and not m.revoked
                where c.session_id=$1 and c.instance_id=$2 and c.kind='close' and not c.retired and c.result->>'ok' is distinct from 'true')`, r.ExternalID, r.InstanceID).Scan(&stopped)
		}
		changes, queued, e := p.app.control.Sessions.RetireTx(ctx, tx, sessions.ExecutionBinding{SessionID: r.ExternalID, Instance: sessions.Instance{MachineID: r.MachineID, InstanceID: r.InstanceID}, CaseExecution: sessionRef(r)}, p.cfg.Now())
		if e == nil {
			stopped = !queued
			p.publish(ctx, changes)
		}
		return e
	})
	if err == nil && !stopped {
		return kernel.ErrUnavailable
	}
	return err
}
func worktree(ctx context.Context, tx pgx.Tx, workspace, id string, attempt int64) (string, workspaces.PreparedWorktree, error) {
	var s string
	var n workspaces.Node
	e := tx.QueryRow(ctx, `select id,coalesce(worker_machine_id,machine_id),instance_id from aib_cp_sessions where meta#>>'{session,caseExecution,caseId}'=$1 and meta#>>'{session,worktreeBranch}'='aib/case-'||$1 and meta#>>'{session,caseExecution,attempt}'=$2 order by updated_at desc limit 1`, id, fmt.Sprint(attempt)).Scan(&s, &n.MachineID, &n.InstanceID)
	if errors.Is(e, pgx.ErrNoRows) {
		tree, err := workspaces.PreparedWorktreeTx(ctx, tx, workspace, id, attempt)
		return "", tree, err
	}
	return s, workspaces.PreparedWorktree{Node: n}, e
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
		var tree workspaces.PreparedWorktree
		x.WorktreeSessionID, tree, e = worktree(ctx, tx, d.WorkspaceID, d.CaseID, d.Attempt)
		if e == nil && (tree.Node.MachineID != d.MachineID || tree.Node.InstanceID != d.InstanceID) {
			return out, kernel.ErrUnavailable
		}
		x.PreparedCwd = tree.Path
		if errors.Is(e, pgx.ErrNoRows) {
			return out, contract.NewProblem(422, "missing_worktree", "No Case worktree exists for this attempt.")
		}
		if e != nil {
			return out, e
		}
	}
	b, e := p.scripts.EnqueueTx(ctx, tx, x)
	if e != nil {
		return out, unavailableCandidate(e)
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
	if e != nil {
		return out, e
	}
	if x.FailureReason != "" || x.ExitCode == nil {
		return kernel.ScriptObservation{Done: scripts.Done(x.Status), FailureReason: x.FailureReason}, nil
	}
	// Fleet scripts do not check out the candidate. Obtain Git evidence on
	// the prepared workspace independently of the script runner.
	if x.Commit == "" {
		c, err := kernel.Load(ctx, p.app.state, b.CaseID, false)
		if err != nil {
			return out, err
		}
		if c.Snapshot.SeedCount > 0 && c.Snapshot.Code && c.Snapshot.Protocol.Nodes[b.NodeID].RunOn == "fleet" {
			x.Commit = c.IntegrationHead
		}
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
	var s string
	var n workspaces.Node
	var e error
	kind := workspaces.CaseMerge
	if d.Prepare {
		kind = workspaces.CasePrepare
		e = tx.QueryRow(ctx, `select m.id,m.instance_id from aib_cp_workspaces w join aib_cp_machines m on m.id=coalesce(w.worker_machine_id,w.machine_id)
 where w.id=$1 and not w.deleted and not m.revoked`, d.WorkspaceID).Scan(&n.MachineID, &n.InstanceID)
	} else {
		var tree workspaces.PreparedWorktree
		s, tree, e = worktree(ctx, tx, d.WorkspaceID, d.CaseID, d.Attempt)
		n = tree.Node
	}
	if e != nil {
		return out, e
	}
	cmd, e := g.app.control.Workspaces.EnqueueTx(ctx, tx, workspaces.GitDispatch{Kind: kind, Target: n, CommandID: d.ExternalID, WorkspaceID: d.WorkspaceID, WorktreeSessionID: s, ExpectedHead: d.ExpectedHead, CandidateCommit: d.Candidate, Execution: workspaces.CaseExecution(sessionRef(d.ExecutionRef))}, g.cfg.Now())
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
