package fleet

import (
	"context"
	"encoding/json"
	"errors"
	"path"
	"slices"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

func (r *Repository) QueueGitDiff(ctx context.Context, owner string, target Instance, cwd string, judge map[string]any, now time.Time) (Command, contract.CommittedChanges, error) {
	payload := map[string]any{"cwd": cwd}
	for _, key := range []string{"caseBases", "candidateCommit", "candidateBranch", "reportedPaths"} {
		if v, ok := judge[key]; ok {
			payload[key] = v
		}
	}
	cmd := commandFor(target, newID("git_"), "git_diff", payload, now)
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		m, err := scanMachine(tx.QueryRow(ctx, `SELECT `+machineColumns+` FROM aib_cp_machines m WHERE m.id=$1 AND NOT m.revoked FOR SHARE OF m`, target.MachineID), now)
		if err != nil {
			return missingRow(err)
		}
		if m.InstanceID != target.InstanceID || !m.Online || !m.AIBRuntime {
			return conflict("NODE_OFFLINE", "Git diff requires an online runtime Node.")
		}
		if !slices.ContainsFunc(m.Roots, func(root string) bool { return contract.MachinePathWithin(cwd, root, m.OS == "windows") }) {
			return contract.NewProblem(403, "ROOT_DENIED", "Directory is outside machine roots.")
		}
		if err := writeCommand(ctx, tx, target, cmd); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO aib_cp_operations(id,owner_id,machine_id,instance_id,kind,status,expires_at,command_id,record,updated_at)
			VALUES($1,$2,$3,$4,'git_diff','pending',$5,$1,'{}',$6)`, cmd.ID, owner, target.MachineID, target.InstanceID, now.Add(10*time.Second), now)
		return err
	})
	if err != nil {
		return Command{}, nil, err
	}
	return cmd, changes(target.MachineID, "command", cmd.ID), nil
}

func (r *Repository) AcknowledgeGitDiff(ctx context.Context, node Node, id string, result CommandResult, value json.RawMessage, now time.Time) (contract.CommittedChanges, error) {
	if result.OK && !jsonObject(value, 2<<20) {
		return nil, invalid("Git diff ACK requires a result object.")
	}
	status := "failed"
	if result.OK {
		status = "succeeded"
	}
	out, err := json.Marshal(struct {
		CommandResult
		Value json.RawMessage `json:"value,omitempty"`
	}{result, value})
	if err != nil {
		return nil, err
	}
	err = pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		if _, err := requiredNode(ctx, tx, node, now, false); err != nil {
			return err
		}
		if err := finishCommand(ctx, tx, node.Instance, id, "git_diff", result, now); err != nil {
			var previous CommandResult
			readErr := tx.QueryRow(ctx, `SELECT result FROM aib_cp_commands WHERE id=$1 AND machine_id=$2 AND instance_id=$3
				AND kind='git_diff' AND result IS NOT NULL AND NOT retired`, id, node.MachineID, node.InstanceID).Scan(&previous)
			if readErr == nil && previous == result {
				return nil
			}
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE aib_cp_operations SET status=$4,result=$5,updated_at=$6 WHERE id=$1
			AND machine_id=$2 AND instance_id=$3 AND kind='git_diff' AND status='pending' AND expires_at>$6`,
			id, node.MachineID, node.InstanceID, status, out, now)
		if err == nil && tag.RowsAffected() == 0 {
			return staleACK()
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return changes(node.MachineID, "operation", id), nil
}

func (r *Repository) GitDiff(ctx context.Context, owner, id string) (json.RawMessage, bool, error) {
	var status string
	var out struct {
		CommandResult
		Value json.RawMessage `json:"value"`
	}
	err := pgutil.Executor(ctx, r.pool).QueryRow(ctx, `SELECT o.status,coalesce(o.result,'{}'::jsonb)
		FROM aib_cp_operations o JOIN aib_cp_machines m ON m.id=o.machine_id
		WHERE o.id=$1 AND o.kind='git_diff' AND o.owner_id=$2 AND m.instance_id=o.instance_id AND NOT m.revoked`, id, owner).Scan(&status, &out)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, staleACK()
	}
	if err != nil {
		return nil, false, err
	}
	switch status {
	case "pending":
		return nil, true, nil
	case "succeeded":
		return out.Value, false, nil
	}
	return nil, false, contract.NewProblem(422, "GIT_DIFF_FAILED", out.Error)
}

func (m Machine) WorktreePath(cwd, id string, managed bool) string {
	windows := m.OS == "windows"
	source, ok := contract.MachinePath(cwd, windows)
	if !ok {
		return ""
	}
	if managed {
		return path.Join(source, "worktrees", id)
	}
	for _, root := range m.Roots {
		if base, ok := contract.MachinePath(root, windows); ok && source == base {
			return path.Join(source, ".aib-worktrees", id)
		}
	}
	return path.Join(path.Dir(source), ".aib-worktrees", path.Base(source)+"-"+id)
}
