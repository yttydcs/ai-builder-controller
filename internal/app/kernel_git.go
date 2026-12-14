package app

import (
	"context"
	"errors"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control/workspaces"
	"github.com/ai-builder/controller/internal/kernel"
	"github.com/ai-builder/controller/internal/pgutil"

	"github.com/jackc/pgx/v5"
)

// Verify a workspace script against the actual worktree, including the
// integration HEAD after merging children. Never use stdout as Git evidence.
func (p *casePorts) verifyCommit(ctx context.Context, r kernel.ExecutionRef, commit string) (*kernel.GitDiff, error) {
	var diff *kernel.GitDiff
	err := pgutil.WithTransaction(ctx, p.app.state, func(ctx context.Context, tx pgx.Tx) error {
		c, e := kernel.Load(ctx, tx, r.CaseID, true)
		if e != nil {
			return e
		}
		if c.Execution == nil || *c.Execution != r || !p.cfg.Now().Before(*c.LeaseUntil) {
			return nil
		}
		id := "diff_" + r.ExternalID
		x := workspaces.CaseExecution(sessionRef(r))
		var exists bool
		if e = tx.QueryRow(ctx, "select exists(select from aib_cp_commands where id=$1)", id).Scan(&exists); e != nil {
			return e
		}
		if !exists {
			s, tree, e := worktree(ctx, tx, c.WorkspaceID, c.ID, c.Attempt)
			if e != nil {
				return e
			}
			n := tree.Node
			_, e = p.app.control.Workspaces.EnqueueTx(ctx, tx, workspaces.GitDispatch{Kind: workspaces.CaseDiff, Target: n, CommandID: id, WorkspaceID: c.WorkspaceID, WorktreeSessionID: s, CandidateCommit: commit, Execution: x}, p.cfg.Now())
			if e == nil {
				p.publish(ctx, contract.CommittedChanges{{Kind: "operation", ID: contract.EntityID(id), MachineID: contract.EntityID(n.MachineID)}})
			}
			return e
		}
		v, e := p.app.control.Workspaces.Result(ctx, id, x)
		var prob *contract.Problem
		if errors.As(e, &prob) && prob.Code == "WORKSPACE_OPERATION_PENDING" {
			return nil
		}
		if e != nil {
			return e
		}
		diff = &kernel.GitDiff{BaseCommit: v.Base, HeadCommit: v.Head, DiffSha256: v.Hash, ChangedPaths: v.Paths, Clean: v.Clean, JudgePathsUnchanged: v.JudgePathsUnchanged(c.Snapshot.Protocol.JudgePaths)}
		return nil
	})
	return diff, err
}
