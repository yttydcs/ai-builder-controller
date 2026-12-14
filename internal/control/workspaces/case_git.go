package workspaces

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

const (
	CaseDiff      Kind = "git_diff"
	CasePrepare   Kind = "case_prepare"
	CaseMerge     Kind = "case_merge"
	CaseMergeBack Kind = "case_merge_back"
)

type CaseExecution struct {
	CaseID     string `json:"caseId"`
	Attempt    int64  `json:"attempt"`
	LeaseEpoch int64  `json:"leaseEpoch"`
	NodeID     string `json:"nodeId"`
}

type GitPayload struct {
	Execution    CaseExecution `json:"caseExecution"`
	WorkspaceID  string        `json:"workspaceId"`
	WorktreePath string        `json:"worktreePath,omitempty"`
	Cwd          string        `json:"cwd"`
	Base         string        `json:"baseCommit,omitempty"`
	Expected     string        `json:"expectedHead,omitempty"`
	Candidate    string        `json:"candidateCommit,omitempty"`
}

type GitDispatch struct {
	Kind                                                                     Kind
	Target                                                                   Node
	CommandID, WorkspaceID, WorktreeSessionID, ExpectedHead, CandidateCommit string
	Execution                                                                CaseExecution
}

type GitObservation struct {
	ConflictFiles []string      `json:"conflictFiles,omitempty"`
	Execution     CaseExecution `json:"caseExecution"`
	WorkspaceID   string        `json:"workspaceId"`
	WorktreePath  string        `json:"worktreePath,omitempty"`
	Branch        string        `json:"branch"`
	Base          string        `json:"baseCommit"`
	Head          string        `json:"headCommit"`
	Before        string        `json:"beforeHead"`
	Child         string        `json:"childHead"`
	Hash          string        `json:"diffSha256"`
	Paths         []string      `json:"changedPaths"`
	Clean         bool          `json:"clean"`
}

var commitID = regexp.MustCompile("^[a-f0-9]{40}([a-f0-9]{24})?$")

type PreparedWorktree struct {
	Node       Node
	Path, Base string
}

// Use the Controller-issued path only after the Node has acknowledged preparation.
func PreparedWorktreeTx(ctx context.Context, tx pgx.Tx, workspace, id string, attempt int64) (PreparedWorktree, error) {
	var tree PreparedWorktree
	err := tx.QueryRow(ctx, `select machine_id,instance_id,record#>>'{command,payload,worktreePath}',workspace_result->>'baseCommit'
 from aib_cp_commands where id=$1 and kind='case_prepare' and workspace_id=$2 and not retired and result->>'ok'='true'
 and record#>>'{command,payload,caseExecution,caseId}'=$3 and record#>>'{command,payload,caseExecution,attempt}'=$4 for share`,
		"prepare_"+id, workspace, id, fmt.Sprint(attempt)).Scan(&tree.Node.MachineID, &tree.Node.InstanceID, &tree.Path, &tree.Base)
	return tree, err
}

func (r *Repository) EnqueueTx(ctx context.Context, tx pgx.Tx, d GitDispatch, now time.Time) (Command, error) {
	var cmd Command
	x := d.Execution
	if !contract.EntityID(d.CommandID).Valid() || x.CaseID == "" || x.Attempt < 1 || x.LeaseEpoch < 1 || x.NodeID == "" || d.Kind != CaseDiff && d.Kind != CaseMerge && d.Kind != CasePrepare ||
		d.Kind == CasePrepare && (d.CandidateCommit != "" || d.ExpectedHead != "" && !commitID.MatchString(d.ExpectedHead)) ||
		d.Kind == CaseMerge && (!commitID.MatchString(d.ExpectedHead) || !commitID.MatchString(d.CandidateCommit) || d.ExpectedHead == d.CandidateCommit) ||
		d.Kind == CaseDiff && (d.ExpectedHead != "" || d.CandidateCommit != "" && !commitID.MatchString(d.CandidateCommit)) {
		return cmd, invalid("Invalid Case Git operation or commit.")
	}
	cluster, windows, err := lockNode(ctx, tx, d.Target)
	if err != nil {
		return cmd, err
	}
	w, err := read(ctx, tx, d.WorkspaceID, true)
	if err != nil {
		return cmd, err
	}
	if w.PendingCommandID != "" {
		return cmd, conflict("WORKSPACE_OPERATION_PENDING", "Wait for the previous workspace operation.")
	}
	if w.MachineID != d.Target.MachineID && w.MachineID != cluster || w.NeedsRebuild || w.Status != "ready" || w.WorkerMachineID != "" && (w.WorkerMachineID != d.Target.MachineID || w.WorkerInstanceID != d.Target.InstanceID) {
		return cmd, stale()
	}
	var cwd, base string
	if d.Kind == CasePrepare {
		cwd, base = w.Path, d.ExpectedHead
	} else if d.WorktreeSessionID == "" {
		tree, e := PreparedWorktreeTx(ctx, tx, w.ID, x.CaseID, x.Attempt)
		if e != nil {
			return cmd, e
		}
		if tree.Node != d.Target {
			return cmd, stale()
		}
		cwd, base = tree.Path, tree.Base
	} else {
		err = tx.QueryRow(ctx, `SELECT meta#>>'{session,cwd}',meta#>>'{session,caseBaseCommit}' FROM aib_cp_sessions
 WHERE id=$1 AND workspace_id=$2 AND coalesce(worker_machine_id,machine_id)=$3 AND instance_id=$4
 AND meta#>>'{session,caseExecution,caseId}'=$5 AND meta#>>'{session,worktreeBranch}'='aib/case-'||$5
 AND meta#>>'{session,worktree}'='true' AND coalesce(meta#>>'{session,worktreeCleaned}','false')='false' FOR SHARE`, d.WorktreeSessionID, w.ID, d.Target.MachineID, d.Target.InstanceID, x.CaseID).Scan(&cwd, &base)
		if err == pgx.ErrNoRows {
			return cmd, stale()
		}
		if err != nil {
			return cmd, err
		}
	}
	if cwd == "" || d.Kind != CasePrepare && !commitID.MatchString(base) {
		return cmd, invalid("Missing trusted worktree baseline.")
	}
	payload := map[string]any{"workspaceId": w.ID, "caseExecution": x, "cwd": cwd, "candidateCommit": d.CandidateCommit}
	if d.Kind == CasePrepare {
		root, ok := contract.MachinePath(w.Path, windows)
		if !ok || !contract.EntityID(x.CaseID).Valid() {
			return cmd, invalid("Invalid Case worktree target.")
		}
		payload["worktreePath"] = path.Join(root, ".aib-worktrees", x.CaseID)
		payload["branch"] = "aib/case-" + x.CaseID
		payload["baseCommit"] = base
	} else if d.Kind == CaseMerge {
		payload["expectedHead"] = d.ExpectedHead
	} else {
		payload["baseCommit"] = base
	}
	cmd = Command{ID: d.CommandID, MachineID: d.Target.MachineID, Type: d.Kind, Payload: payload, CreatedAt: now}
	_, err = tx.Exec(ctx, `INSERT INTO aib_cp_commands(id,machine_id,instance_id,workspace_id,session_id,kind,record,updated_at)
 VALUES($1,$2,$3,$4,'',$5,jsonb_build_object('command',$6::jsonb),$7)`, cmd.ID, cmd.MachineID, d.Target.InstanceID, w.ID, d.Kind, cmd, now)
	if err != nil {
		return Command{}, err
	}
	_, err = tx.Exec(ctx, `UPDATE aib_cp_workspaces SET pending_command_id=$2,version=version+1,updated_at=$3 WHERE id=$1`, w.ID, cmd.ID, now)
	return cmd, err
}

func verifyGit(kind Kind, in GitPayload, raw json.RawMessage) (GitObservation, error) {
	var g GitObservation
	if json.Unmarshal(raw, &g) != nil || !g.Clean || g.Execution != in.Execution || g.WorkspaceID != in.WorkspaceID || g.Branch != "aib/case-"+in.Execution.CaseID || !commitID.MatchString(g.Head) {
		return GitObservation{}, invalid("Invalid Case Git observation.")
	}
	if kind == CasePrepare {
		if g.Head != g.Base || in.Base != "" && g.Base != in.Base || g.WorktreePath != "" && g.WorktreePath != in.WorktreePath || len(g.ConflictFiles) > 0 {
			return GitObservation{}, invalid("Invalid prepared Case worktree.")
		}
		return g, nil
	}
	if kind == CaseMerge {
		if g.Before != in.Expected || g.Child != in.Candidate || (g.Head == g.Before) != (len(g.ConflictFiles) > 0) || g.Head == g.Child {
			return GitObservation{}, invalid("Integration checkpoint mismatch.")
		}
	} else {
		if len(g.ConflictFiles) > 0 || g.Base != in.Base || in.Candidate != "" && g.Head != in.Candidate || len(g.Hash) != 64 || !commitID.MatchString(g.Hash) || g.Paths == nil {
			return GitObservation{}, invalid("Git comparison does not match the pinned candidate.")
		}
	}
	paths := g.Paths
	if kind == CaseMerge {
		paths = g.ConflictFiles
	}
	if len(paths) > 10000 || !slices.IsSorted(paths) {
		return GitObservation{}, invalid("Invalid Git path list.")
	}
	for i, p := range paths {
		if p == "" || p == "." || p == ".." || strings.HasPrefix(p, "../") || path.IsAbs(p) || path.Clean(p) != p || strings.ContainsAny(p, "\\:\x00\r\n") || i > 0 && paths[i-1] == p {
			return GitObservation{}, invalid("Invalid changed path.")
		}
	}
	return g, nil
}

func (r *Repository) Result(ctx context.Context, id string, x CaseExecution) (GitObservation, error) {
	var kind Kind
	var input GitPayload
	var receipt *Result
	var raw json.RawMessage
	err := pgutil.Executor(ctx, r.pool).QueryRow(ctx, `SELECT c.kind,c.record#>'{command,payload}',c.result,c.workspace_result
 FROM aib_cp_commands c JOIN aib_cp_machines m ON m.id=c.machine_id AND m.instance_id=c.instance_id
 WHERE c.id=$1 AND NOT c.retired AND NOT m.revoked AND c.session_id='' AND c.kind IN ('case_merge','git_diff','case_prepare') AND c.workspace_id IS NOT NULL`, id).Scan(&kind, &input, &receipt, &raw)
	if err != nil && err != pgx.ErrNoRows {
		return GitObservation{}, err
	}
	if err == pgx.ErrNoRows || input.Execution != x {
		return GitObservation{}, conflict("CASE_LEASE_STALE", "Git execution changed.")
	}
	if receipt == nil {
		return GitObservation{}, conflict("WORKSPACE_OPERATION_PENDING", "Git operation pending.")
	}
	if !receipt.OK {
		return GitObservation{}, conflict("CASE_GIT_FAILED", receipt.Error)
	}
	return verifyGit(kind, input, raw)
}

// JudgePathsUnchanged checks both sides of renames in the no-renames diff.
func (g GitObservation) JudgePathsUnchanged(judges []string) bool {
	if !g.Clean || g.Paths == nil || len(g.Hash) != 64 {
		return false
	}
	for _, judge := range judges {
		root, tree := strings.CutSuffix(judge, "/**")
		if root == "" || root == "." || root == ".." || path.IsAbs(root) || path.Clean(root) != root || strings.HasPrefix(root, "../") || strings.ContainsAny(root, "*?[]:\\") {
			return false
		}
		for _, file := range g.Paths {
			if file == root || tree && strings.HasPrefix(file, root+"/") {
				return false
			}
		}
	}
	return true
}
