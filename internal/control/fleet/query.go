package fleet

import (
	"context"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

func (r *Repository) List(ctx context.Context, user string, now time.Time) ([]Machine, error) {
	db := pgutil.Executor(ctx, r.pool)
	rows, err := db.Query(ctx, `SELECT id FROM aib_cp_machines m WHERE cluster_id IS NULL AND (owner_id=$1 OR EXISTS(
        SELECT 1 FROM aib_cp_project_members p JOIN aib_cp_workspaces w ON w.project_id=p.project_id
        WHERE p.user_id=$1 AND w.machine_id=m.id AND NOT w.deleted
        UNION ALL SELECT 1 FROM aib_cp_project_members p JOIN aib_cp_locations l ON l.project_id=p.project_id
        WHERE p.user_id=$1 AND l.machine_id=m.id)) ORDER BY id`, user)
	if err != nil {
		return nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	out := make([]Machine, 0, len(ids))
	for _, id := range ids {
		m, err := r.Machine(ctx, user, id, now)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, nil
}

type CommandTarget struct {
	Kind        string
	WorkspaceID string
	Version     int64
}

func (r *Repository) CommandTarget(ctx context.Context, node Node, id string, now time.Time) (CommandTarget, error) {
	var target CommandTarget
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		if _, err := requiredNode(ctx, tx, node, now, false); err != nil {
			return err
		}
		var owned, current bool
		err := tx.QueryRow(ctx, `SELECT c.machine_id=$2,c.instance_id=$3 AND NOT c.retired,c.kind,coalesce(i.version,0),coalesce(c.workspace_id,'') FROM aib_cp_commands c
            LEFT JOIN aib_cp_fleet_sync_intents i ON i.id=c.id WHERE c.id=$1`,
			id, node.MachineID, node.InstanceID).Scan(&owned, &current, &target.Kind, &target.Version, &target.WorkspaceID)
		if err != nil {
			return ackRow(err)
		}
		if !owned {
			return contract.NewProblem(403, "COMMAND_FORBIDDEN", "This command belongs to another machine.")
		}
		if !current {
			return staleACK()
		}
		return nil
	})
	if err != nil {
		return CommandTarget{}, err
	}
	return target, nil
}

func (r *Repository) Bindings(ctx context.Context, owner, machine string) ([]Binding, error) {
	rows, err := pgutil.Executor(ctx, r.pool).Query(ctx, `SELECT b.machine_id,b.harness_id,b.purpose,b.version,b.pool_id,b.account_id,b.account_version,b.payload_hash,b.record
 FROM aib_cp_account_bindings b JOIN aib_cp_machines m ON m.id=b.machine_id
 WHERE m.owner_id=$1 AND NOT m.revoked AND ($2='' OR m.id=$2) ORDER BY b.machine_id,b.harness_id,b.purpose`, owner, machine)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Binding])
}
