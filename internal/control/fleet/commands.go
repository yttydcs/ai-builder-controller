package fleet

import (
	"context"
	"errors"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

type Command struct {
	ID        string         `json:"id"`
	MachineID string         `json:"machineId"`
	SessionID string         `json:"sessionId"`
	Type      string         `json:"type"`
	Payload   map[string]any `json:"payload"`
	CreatedAt time.Time      `json:"createdAt"`
}

func commandFor(node Instance, id, kind string, payload map[string]any, now time.Time) Command {
	return Command{ID: id, MachineID: node.MachineID, Type: kind, Payload: payload, CreatedAt: now}
}

func writeCommand(ctx context.Context, tx pgx.Tx, node Instance, c Command) error {
	_, err := tx.Exec(ctx, `INSERT INTO aib_cp_commands(id,machine_id,instance_id,kind,record,updated_at)
        VALUES($1,$2,$3,$4,jsonb_build_object('command',$5::jsonb),$6)`, c.ID, node.MachineID, node.InstanceID, c.Type, c, c.CreatedAt)
	return err
}

type CommandResult struct {
	OK       bool   `json:"ok"`
	Error    string `json:"error,omitempty"`
	DataHash string `json:"dataHash,omitempty"`
}

func finishCommand(ctx context.Context, tx pgx.Tx, node Instance, id, kind string, result CommandResult, now time.Time) error {
	tag, err := tx.Exec(ctx, `UPDATE aib_cp_commands SET result=$5,updated_at=$6 WHERE id=$1 AND machine_id=$2
        AND instance_id=$3 AND kind=$4 AND result IS NULL AND NOT retired`, id, node.MachineID, node.InstanceID, kind, result, now)
	if err == nil && tag.RowsAffected() == 0 {
		return staleACK()
	}
	return err
}

func staleACK() error {
	return conflict("ACK_STALE", "The command or expected version is no longer current.")
}

func requiredNode(ctx context.Context, tx pgx.Tx, node Node, now time.Time, write bool) (Machine, error) {
	if !contract.EntityID(node.InstanceID).Valid() {
		return Machine{}, invalid("A current Node instance ID is required.")
	}
	return readNode(ctx, tx, node, now, write)
}

func (r *Repository) PendingCommands(ctx context.Context, node Node, limit int, now time.Time) ([]Command, error) {
	if limit < 1 || limit > 256 {
		return nil, invalid("Choose a command limit from 1 to 256.")
	}
	var commands []Command
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		if _, err := requiredNode(ctx, tx, node, now, false); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT c.record->'command' FROM aib_cp_commands c
            LEFT JOIN aib_cp_fleet_sync_intents i ON i.id=c.id
            LEFT JOIN aib_cp_operations o ON o.command_id=c.id
            WHERE c.machine_id=$1 AND c.instance_id=$2 AND c.result IS NULL AND NOT c.retired
              AND c.workspace_id IS NULL AND c.session_id=''
              AND c.kind IN ('inspect','inspect_cancel','account_sync','harness_sync','machine_settings','self_update','git_diff')
              AND (i.id IS NULL OR i.status='pending' AND i.expires_at>$4)
              AND (o.id IS NULL OR o.status='pending' AND o.expires_at>$4)
            ORDER BY c.ord LIMIT $3`, node.MachineID, node.InstanceID, limit, now)
		if err != nil {
			return err
		}
		commands, err = pgx.CollectRows(rows, pgx.RowTo[Command])
		return err
	})
	return commands, err
}

func ackRow(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return staleACK()
	}
	return err
}
