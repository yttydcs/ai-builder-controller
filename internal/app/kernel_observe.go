package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control/fleet"
	"github.com/ai-builder/controller/internal/control/sessions"
	"github.com/ai-builder/controller/internal/control/workspaces"
	"github.com/ai-builder/controller/internal/kernel"
	"github.com/ai-builder/controller/internal/pgutil"

	"github.com/jackc/pgx/v5"
)

// Bindings are durable effects. A restart can resume after an account ACK
// without sending credentials again or charging another agent wake.
func (p *casePorts) observe(ctx context.Context) error {
	rows, e := p.app.state.Query(ctx, `select c.id from aib_cases c join aib_cp_case_placement p on p.case_id=c.id and p.lease_epoch=c.lease_epoch join aib_cp_machines m on m.id=p.machine_id and m.instance_id=p.instance_id where c.status='running' and c.lease_until>$1 and not m.revoked and m.last_seen>$2 order by c.lease_until`, p.cfg.Now(), p.cfg.Now().Add(-30*time.Second))
	if e != nil {
		return e
	}
	ids, e := pgx.CollectRows(rows, pgx.RowTo[string])
	if e != nil {
		return e
	}
	var errs []error
	for _, id := range ids {
		e = pgutil.WithTransaction(ctx, p.app.state, func(ctx context.Context, tx pgx.Tx) error {
			c, e := kernel.Load(ctx, tx, id, false)
			if e != nil {
				return e
			}
			if c.Execution == nil {
				return nil
			}
			if e = p.store.AuthorizeTx(ctx, tx, kernel.Actor{UserID: c.RunAs}, c.Scope, "write"); e != nil {
				return e
			}
			c, e = kernel.Load(ctx, tx, id, true)
			if e != nil {
				return e
			}
			if c.Execution == nil || !p.cfg.Now().Before(*c.LeaseUntil) {
				return nil
			}
			now := p.cfg.Now()
			if c.LeaseUntil.Sub(now) <= 40*time.Second && c.Deadline.After(*c.LeaseUntil) {
				until := now.Add(85 * time.Second)
				if until.After(*c.Deadline) {
					until = *c.Deadline
				}
				out, err := p.store.AppendTx(ctx, tx, kernel.AppendEvent{CaseID: id, Actor: kernel.ActorRef{Kind: "node", ID: c.Execution.MachineID}, Type: "case.lease_renewed", IdempotencyKey: fmt.Sprintf("renew:%d", c.LastSeq), Execution: c.Execution, Payload: kernel.Renew{LeaseUntil: until}})
				if err != nil {
					return err
				}
				c = out.Case
			}
			if c.Snapshot.Protocol.Nodes[c.NodeID].Kind != "agent" {
				return nil
			}
			if !c.Dispatched {
				return p.bindReady(ctx, tx, c)
			}
			return p.observeAgent(ctx, tx, &c)
		})
		if e != nil {
			errs = append(errs, e)
		}
	}
	return errors.Join(errs...)
}
func (p *casePorts) bindReady(ctx context.Context, tx pgx.Tx, c kernel.Case) error {
	var ref kernel.BindingRef
	var probe string
	e := tx.QueryRow(ctx, `select input,coalesce(external_id,'') from aib_case_effects where case_id=$1 and kind='binding' and status='pending'`, c.ID).Scan(&ref, &probe)
	if e != nil {
		return e
	}
	block := func(reason string) error {
		_, err := p.store.AppendTx(ctx, tx, kernel.AppendEvent{CaseID: c.ID, Actor: kernel.ActorRef{Kind: "node", ID: c.Execution.MachineID}, Type: "case.blocked", IdempotencyKey: c.Execution.ExternalID + ":prepare", Execution: c.Execution, Payload: kernel.Reason{Reason: reason}})
		return err
	}
	problem := func(err error) error {
		var prob *contract.Problem
		if errors.As(err, &prob) && prob.Status < 500 {
			return block(string(prob.Code))
		}
		return err
	}
	prefs := c.Snapshot.Profiles[c.NodeID].Preferences
	if ref.Generation < 1 || ref.Generation > int64(len(prefs)) {
		return block("invalid_preference")
	}
	v := prefs[ref.Generation-1]
	b, e := placement(ctx, tx, *c.Reservation)
	if e != nil {
		return e
	}
	m, e := caseMachine(ctx, tx, b.Instance)
	if e != nil {
		return e
	}
	cwd, e := caseCwd(ctx, tx, c, m)
	if e != nil {
		return problem(e)
	}
	now := p.cfg.Now()
	f := p.app.control.Fleet
	if v.AccountPoolID != "" {
		status, e := f.CaseAccountStatusTx(ctx, tx, b, now)
		if e != nil || status == "pending" {
			return e
		}
		if status != "succeeded" {
			return block("account_" + status)
		}
	}
	opts, _, e := f.CaseChoicesTx(ctx, tx, b.Instance, v.HarnessID, v.ModelID, v.Effort)
	if e != nil {
		return problem(e)
	}
	if opts.ModelID != "" {
		ref.Ready = true
		return p.store.BindingReadyTx(ctx, tx, *c.Execution, ref)
	}
	var pending bool
	if e = tx.QueryRow(ctx, `select exists(select from aib_cp_operations where machine_id=$1 and instance_id=$2 and harness_id=$3 and kind='catalog' and model_id='' and status='pending' and expires_at>$4)`, b.MachineID, b.InstanceID, v.HarnessID, now).Scan(&pending); e != nil || pending {
		return e
	}
	if probe != "" {
		return block("catalog_refresh_failed")
	}
	op, _, changes, e := f.QueueCaseCatalogTx(ctx, tx, c.RunAs, fleet.InspectionRequest{MachineID: b.MachineID, HarnessID: v.HarnessID, ProjectID: projectID(c.Scope), Cwd: cwd, ExpiresAt: now.Add(2 * time.Minute)}, now)
	if e != nil {
		return problem(e)
	}
	if _, e = tx.Exec(ctx, `update aib_case_effects set external_id=$2 where case_id=$1 and kind='binding' and status='pending'`, c.ID, op.ID); e != nil {
		return e
	}
	p.publish(ctx, changes)
	return nil
}
func (p *casePorts) observeAgent(ctx context.Context, tx pgx.Tx, c *kernel.Case) error {
	r := *c.Execution
	var status, base, branch string
	e := tx.QueryRow(ctx, `select status,coalesce(meta#>>'{session,caseBaseCommit}',''),coalesce(meta#>>'{session,worktreeBranch}','') from aib_cp_sessions where id=$1 and instance_id=$2 and meta#>>'{session,caseExecution,caseId}'=$3 for share`, r.ExternalID, r.InstanceID, c.ID).Scan(&status, &base, &branch)
	if e != nil {
		return e
	}
	emit := func(kind string, value any) error {
		out, e := p.store.AppendTx(ctx, tx, kernel.AppendEvent{CaseID: c.ID, Actor: kernel.ActorRef{Kind: "node", ID: r.MachineID}, Type: "case." + kind, IdempotencyKey: r.ExternalID + ":" + kind, Execution: &r, Payload: value})
		if e == nil {
			*c = out.Case
		}
		return e
	}
	finish := func(result, reason string) error {
		if status == "idle" {
			// An idle Node session still occupies capacity after placement is released.
			// Closing stops the harness process without deleting its Git worktree, so
			// subsequent verify/merge commands can still read the recorded worktree path.
			_, _, changes, e := p.app.control.Sessions.RequestCommand(ctx, c.RunAs, r.ExternalID, "close", nil, p.cfg.Now())
			if e != nil {
				var prob *contract.Problem
				if !errors.As(e, &prob) || prob.Code != "SESSION_CLOSED" {
					return e
				}
			} else {
				p.publish(ctx, changes)
			}
		}
		return emit("execution_finished", kernel.Finished{NodeID: r.NodeID, Result: result, FinishedRef: r.ExternalID, Reason: reason})
	}
	if status == "error" || status == "interrupted" || status == "closed" {
		return finish("error", "session_"+status)
	}
	if c.LastClaimSeq == 0 && status == "idle" {
		const receipt = "case_report_reminder"
		var pending, sent bool
		if e = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM aib_cp_session_inbox WHERE session_id=$1),
 EXISTS(SELECT FROM aib_cp_session_receipts WHERE session_id=$1 AND kind='inbox' AND receipt_id=$2)`, r.ExternalID, receipt).Scan(&pending, &sent); e != nil || pending {
			return e
		}
		if sent {
			return finish("error", "no_report")
		}
		_, changes, e := p.app.control.Sessions.EnqueueInboxTx(ctx, tx, r.ExternalID, receipt, sessions.InboxEntry{Kind: "message", Text: reportInstruction(r, c.Snapshot.Code), SenderUserID: c.RunAs}, p.cfg.Now())
		if e == nil {
			p.publish(ctx, changes)
		}
		return e
	}
	if c.Snapshot.Code {
		if base == "" || branch != c.IntegrationBranch {
			return nil
		}
		if c.BaseCommit == "" {
			if e = emit("base_pinned", kernel.Base{Repo: c.Snapshot.Repo, WorkspaceID: c.WorkspaceID, Branch: branch, BaseCommit: base}); e != nil {
				return e
			}
		}
		if c.IntegrationHead == "" {
			if e = emit("integration_ready", kernel.IntegrationReady{Repo: c.Snapshot.Repo, Branch: branch, HeadCommit: c.BaseCommit}); e != nil {
				return e
			}
		}
	}
	if c.LastClaimSeq == 0 || status != "idle" {
		return nil
	}
	if c.Snapshot.Code {
		var claim kernel.Claim
		if e = tx.QueryRow(ctx, "select payload from aib_case_events where case_id=$1 and seq=$2 and type='case.claim_recorded' and lease_epoch=$3", c.ID, c.LastClaimSeq, r.LeaseEpoch).Scan(&claim); e != nil {
			return e
		}
		x := workspaces.CaseExecution(sessionRef(r))
		id := "diff_" + r.ExternalID
		var exists bool
		if e = tx.QueryRow(ctx, "select exists(select from aib_cp_commands where id=$1)", id).Scan(&exists); e != nil {
			return e
		}
		if !exists {
			_, e = p.app.control.Workspaces.EnqueueTx(ctx, tx, workspaces.GitDispatch{Kind: workspaces.CaseDiff, Target: workspaces.Node{MachineID: r.MachineID, InstanceID: r.InstanceID}, CommandID: id, WorkspaceID: c.WorkspaceID, WorktreeSessionID: r.ExternalID, CandidateCommit: claim.CandidateCommit, Execution: x}, p.cfg.Now())
			if e == nil {
				p.publish(ctx, contract.CommittedChanges{{Kind: "operation", ID: contract.EntityID(id), MachineID: contract.EntityID(r.MachineID)}})
			}
			return e
		}
		git, e := p.app.control.Workspaces.Result(ctx, id, x)
		var prob *contract.Problem
		if errors.As(e, &prob) && prob.Code == "WORKSPACE_OPERATION_PENDING" {
			return nil
		}
		if e != nil {
			return e
		}
		diff := kernel.GitDiff{BaseCommit: git.Base, HeadCommit: git.Head, DiffSha256: git.Hash, ChangedPaths: git.Paths, Clean: git.Clean, JudgePathsUnchanged: git.JudgePathsUnchanged(c.Snapshot.Protocol.JudgePaths)}
		raw, e := json.Marshal(diff)
		if e != nil {
			return e
		}
		if e = emit("fact_recorded", kernel.Fact{Kind: "git_diff", NodeID: r.NodeID, ExecutionRef: r, SubjectCommit: git.Head, Values: raw}); e != nil {
			return e
		}
		if !diff.Clean || !diff.JudgePathsUnchanged {
			return emit("blocked", kernel.Reason{Reason: "git_verification_failed"})
		}
		if e = emit("candidate_pinned", kernel.Candidate{HeadCommit: git.Head, GitFactSeq: c.LastSeq}); e != nil || c.Execution == nil {
			return e
		}
	}
	return finish("reported", "")
}
