package app

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control"
	"github.com/ai-builder/controller/internal/control/workspaces"
	"github.com/ai-builder/controller/internal/kernel"
	"github.com/ai-builder/controller/internal/pgutil"

	"github.com/jackc/pgx/v5"
)

const caseMergeBackTimeout = 60 * time.Second

func (p *casePorts) workspaceAuth(a kernel.Actor) workspaces.Authorize {
	return func(ctx context.Context, tx pgx.Tx, scope workspaces.Scope, write bool) error {
		s := kernel.ScopeRef{Scope: "personal", ID: scope.OwnerID}
		if scope.ProjectID != "" {
			s = kernel.ScopeRef{Scope: "project", ID: scope.ProjectID}
		}
		op := "read"
		if write {
			op = "write"
		}
		return p.store.AuthorizeTx(ctx, tx, a, s, op)
	}
}

func (p *casePorts) StartMergeBackTx(ctx context.Context, tx pgx.Tx, a kernel.Actor, caseID string, in kernel.MergeBackInput) (kernel.MergeBackDispatch, error) {
	var out kernel.MergeBackDispatch
	if a.Runtime && a.Execution != nil {
		return out, messagingDenied()
	}
	if in.Strategy != "" && in.Strategy != "ff" && in.Strategy != "merge" {
		return out, contract.NewProblem(400, "INVALID_ARGUMENT", "Use ff or merge as the merge strategy.")
	}
	c, err := kernel.Load(ctx, tx, caseID, true)
	if err != nil {
		return out, err
	}
	if err := p.store.AuthorizeTx(ctx, tx, a, c.Scope, "write"); err != nil {
		return out, err
	}
	if c.ParentCaseID != "" {
		return out, contract.NewProblem(409, "CASE_NOT_MERGEABLE", "Only root cases can be merged back.")
	}
	if c.Status != "succeeded" {
		return out, contract.NewProblem(409, "CASE_NOT_MERGEABLE", "Case must succeed before merging back.")
	}
	if !c.Snapshot.Code || c.WorkspaceID == "" || c.IntegrationBranch == "" || c.Candidate == "" {
		return out, contract.NewProblem(409, "CASE_NOT_MERGEABLE", "Case has no mergeable code candidate.")
	}
	if c.MergedBackCommit != "" {
		return kernel.MergeBackDispatch{
			Result: &kernel.MergeBackResult{
				Merged:          true,
				AlreadyMerged:   true,
				CaseID:          c.ID,
				WorkspaceID:     c.WorkspaceID,
				Branch:          c.IntegrationBranch,
				TargetBranch:    c.MergedBackBranch,
				HeadCommit:      c.MergedBackCommit,
				CandidateCommit: c.Candidate,
				Strategy:        "already_merged",
			},
		}, nil
	}
	wsAuth := p.workspaceAuth(a)
	ws, err := p.app.control.Workspaces.Get(ctx, c.WorkspaceID, wsAuth)
	if err != nil {
		return out, err
	}
	if ws.Status != "ready" || ws.NeedsRebuild {
		return out, contract.NewProblem(409, "WORKSPACE_NOT_READY", "Target workspace is not ready.")
	}
	machineID := ws.MachineID
	if ws.WorkerMachineID != "" {
		machineID = ws.WorkerMachineID
	}
	m, err := p.app.control.Fleet.Machine(ctx, a.UserID, machineID, p.cfg.Now())
	if err != nil {
		return out, err
	}
	if !m.Online || m.InstanceID == "" || m.Revoked {
		return out, contract.NewProblem(409, "MACHINE_UNAVAILABLE", "Target workspace machine is offline.")
	}
	payload := map[string]any{
		"caseId":          c.ID,
		"workspaceId":     c.WorkspaceID,
		"cwd":             ws.Path,
		"branch":          c.IntegrationBranch,
		"candidateCommit": c.Candidate,
	}
	if in.Strategy != "" {
		payload["strategy"] = in.Strategy
	}
	cmd, err := p.app.control.Workspaces.Queue(ctx, workspaces.Request{
		WorkspaceID: ws.ID,
		Target:      workspaces.Node{MachineID: m.ID, InstanceID: m.InstanceID},
		Version:     ws.Version,
		Kind:        workspaces.CaseMergeBack,
		Payload:     payload,
	}, wsAuth, p.cfg.Now())
	if err != nil {
		return out, err
	}
	p.publish(ctx, contract.CommittedChanges{
		{Kind: "workspace", ID: contract.EntityID(ws.ID), MachineID: contract.EntityID(m.ID)},
		{Kind: "command", ID: contract.EntityID(cmd.ID), MachineID: contract.EntityID(m.ID)},
	})
	return kernel.MergeBackDispatch{CommandID: cmd.ID}, nil
}

func (p *casePorts) FinishMergeBack(ctx context.Context, a kernel.Actor, caseID, commandID string) (kernel.MergeBackResult, error) {
	var out kernel.MergeBackResult
	wsAuth := p.workspaceAuth(a)
	outcome, err := p.waitCaseMergeBack(ctx, wsAuth, commandID, caseMergeBackTimeout)
	if err != nil {
		return out, err
	}
	if !outcome.OK {
		return out, p.parseMergeBackFailure(ctx, caseID, outcome)
	}
	if err := json.Unmarshal(outcome.Value, &out); err != nil || !out.Merged || out.HeadCommit == "" {
		return kernel.MergeBackResult{}, contract.NewProblem(409, "WORKSPACE_COMMAND_FAILED", "Node returned an invalid merge-back result.")
	}
	err = pgutil.WithTransaction(ctx, p.app.state, func(ctx context.Context, tx pgx.Tx) error {
		c, err := kernel.Load(ctx, tx, caseID, true)
		if err != nil {
			return err
		}
		if out.CaseID == "" {
			out.CaseID = c.ID
		}
		if out.WorkspaceID == "" {
			out.WorkspaceID = c.WorkspaceID
		}
		if out.Branch == "" {
			out.Branch = c.IntegrationBranch
		}
		if out.CandidateCommit == "" {
			out.CandidateCommit = c.Candidate
		}
		if out.Strategy == "" {
			if out.AlreadyMerged {
				out.Strategy = "already_merged"
			} else {
				out.Strategy = "merge"
			}
		}
		if c.MergedBackCommit != "" {
			return nil
		}
		actorRef := kernel.ActorRef{Kind: "user", ID: a.UserID}
		if a.Runtime && a.SessionID != "" {
			actorRef = kernel.ActorRef{Kind: "session", ID: a.SessionID}
		}
		res, err := p.store.AppendTx(ctx, tx, kernel.AppendEvent{
			CaseID:         c.ID,
			Type:           "case.merged_back",
			IdempotencyKey: "merge_back:" + c.ID + ":" + c.Candidate,
			Actor:          actorRef,
			Payload: kernel.MergedBack{
				WorkspaceID:     c.WorkspaceID,
				Branch:          c.IntegrationBranch,
				TargetBranch:    out.TargetBranch,
				BeforeHead:      out.BeforeHead,
				HeadCommit:      out.HeadCommit,
				CandidateCommit: c.Candidate,
				Strategy:        out.Strategy,
				AlreadyMerged:   out.AlreadyMerged,
			},
		})
		if err != nil {
			return err
		}
		p.hint(ctx, "case", c.ID, res.Case.LastSeq)
		return nil
	})
	if err != nil {
		return kernel.MergeBackResult{}, err
	}
	return out, nil
}

func (p *casePorts) waitCaseMergeBack(ctx context.Context, authorize workspaces.Authorize, commandID string, timeout time.Duration) (workspaces.Result, error) {
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		wake, release := p.app.control.Runtime.Watch(control.WakeKey{Kind: "operation", ID: commandID})
		value, err := p.app.control.Workspaces.Outcome(waitCtx, commandID, authorize)
		var prob *contract.Problem
		if errors.As(err, &prob) && prob.Code == "WORKSPACE_OPERATION_PENDING" {
			select {
			case <-waitCtx.Done():
			case <-wake:
				release()
				continue
			}
		}
		release()
		if waitCtx.Err() != nil {
			return workspaces.Result{}, contract.NewProblem(504, "WORKSPACE_TIMEOUT", "The Node did not answer in time.")
		}
		if err != nil {
			return workspaces.Result{}, err
		}
		return value, nil
	}
}

func (p *casePorts) parseMergeBackFailure(ctx context.Context, caseID string, outcome workspaces.Result) error {
	var failure struct {
		Code    contract.ErrorCode `json:"code"`
		Details map[string]any     `json:"details"`
	}
	if json.Unmarshal(outcome.Value, &failure) == nil && failure.Code != "" {
		switch failure.Code {
		case "ORIGIN_DIRTY":
			return &contract.Problem{
				Status:  409,
				Code:    "ORIGIN_DIRTY",
				Message: "目标工作区存在未提交改动，请先清理或暂存后再合回",
				Details: failure.Details,
			}
		case "MERGE_CONFLICT":
			msg := outcome.Error
			if msg == "" {
				msg = "合回目标工作区时发生代码冲突，请结合上下文解决冲突后重试"
			}
			details := map[string]any{}
			for k, v := range failure.Details {
				details[k] = v
			}
			if p.app != nil && p.app.state != nil {
				if c, err := kernel.Load(ctx, p.app.state, caseID, false); err == nil {
					if _, ok := details["branch"]; !ok && c.IntegrationBranch != "" {
						details["branch"] = c.IntegrationBranch
					}
					if _, ok := details["candidateCommit"]; !ok && c.Candidate != "" {
						details["candidateCommit"] = c.Candidate
					}
				}
			}
			if _, ok := details["conflictFiles"]; !ok {
				details["conflictFiles"] = []string{}
			}
			return &contract.Problem{
				Status:  409,
				Code:    "MERGE_CONFLICT",
				Message: msg,
				Details: details,
			}
		default:
			msg := outcome.Error
			if msg == "" {
				msg = "Workspace merge-back failed."
			}
			return &contract.Problem{Status: 409, Code: failure.Code, Message: msg, Details: failure.Details}
		}
	}
	msg := outcome.Error
	if msg == "" {
		msg = "Workspace merge-back failed."
	}
	return contract.NewProblem(409, "WORKSPACE_COMMAND_FAILED", msg)
}
