package fleet

import (
	"context"
	"encoding/json"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

type NativeChoices struct {
	ModelID       string            `json:"modelId,omitempty"`
	ConfigOptions map[string]string `json:"configOptions,omitempty"`
}

type NativeConfigRequest struct {
	MachineID, InstanceID, SessionID, HarnessID string
	ExpectedVersion                             int64
	Choices                                     NativeChoices
	ExpiresAt                                   time.Time
}

// QueueSessionCommand writes the Node's open or message command in the same
// transaction as its native configuration intent.
type QueueSessionCommand func(context.Context, pgx.Tx, Instance, NativeChoices) (Command, error)

func (r *Repository) QueueNativeConfig(ctx context.Context, owner string, v NativeConfigRequest, queue QueueSessionCommand, now time.Time) (SyncIntent, Command, contract.CommittedChanges, error) {
	key := SyncKey{Domain: NativeConfigSync, MachineID: v.MachineID, HarnessID: v.HarnessID, Purpose: "native", ResourceID: v.SessionID}
	if !contract.EntityID(v.SessionID).Valid() || v.ExpectedVersion < 0 || v.ExpectedVersion >= maxVersion ||
		!v.ExpiresAt.After(now) || !nativeChoicesValid(v.Choices) {
		return SyncIntent{}, Command{}, nil, invalid("Invalid native configuration or session.")
	}
	var op SyncIntent
	var cmd Command
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		m, err := syncMachine(ctx, tx, owner, key, v.InstanceID, now)
		if err != nil {
			return err
		}
		var session string
		err = tx.QueryRow(ctx, `SELECT id FROM aib_cp_sessions WHERE id=$1 AND owner_id=$2
            AND coalesce(worker_machine_id,machine_id)=$3 AND instance_id=$4 AND archived_at IS NULL FOR UPDATE`,
			v.SessionID, owner, m.ID, m.InstanceID).Scan(&session)
		if err != nil {
			return missingRow(err)
		}
		target, err := lockSyncTarget(ctx, tx, m, key, now)
		if err != nil {
			return err
		}
		if target.DesiredVersion != v.ExpectedVersion {
			return conflict("VERSION_CONFLICT", "Native configuration changed.")
		}
		if target.PendingCommandID != "" {
			// Supersede the configuration intent without retiring an open or
			// message command that can still have session side effects.
			if _, err := tx.Exec(ctx, `UPDATE aib_cp_fleet_sync_intents SET status='superseded',updated_at=$2 WHERE id=$1 AND status='pending'`,
				target.PendingCommandID, now); err != nil {
				return err
			}
		}
		cmd, err = queue(ctx, tx, m.instance(), v.Choices)
		if err != nil {
			return err
		}
		if cmd.MachineID != m.ID || cmd.SessionID != session || cmd.Type != "open" && cmd.Type != "message" {
			return invalid("Native choices require an open or message command on the current session.")
		}
		var id string
		err = tx.QueryRow(ctx, `SELECT id FROM aib_cp_commands WHERE id=$1 AND machine_id=$2 AND instance_id=$3 AND session_id=$4
            AND kind=$5 AND NOT retired AND result IS NULL`, cmd.ID, m.ID, m.InstanceID, session, cmd.Type).Scan(&id)
		if err != nil {
			return ackRow(err)
		}
		desired, err := json.Marshal(v.Choices)
		if err != nil {
			return err
		}
		op = SyncIntent{ID: cmd.ID, SyncKey: key, InstanceID: m.InstanceID, Version: v.ExpectedVersion + 1,
			Action: "configure", Status: "pending", ExpiresAt: v.ExpiresAt, Desired: desired}
		return r.persistIntent(ctx, tx, m, op, nil, now)
	})
	return queuedSync(op, cmd, err)
}

type NativeConfigResult struct {
	State string `json:"state"`
	NativeChoices
}

// SettleNativeConfig is called by the session command handler inside its ACK
// transaction. The handler publishes confirmed choices only when Applied is true.
func (r *Repository) SettleNativeConfig(ctx context.Context, tx pgx.Tx, node Node, id string, result NativeConfigResult, ok bool, now time.Time) (applied bool, err error) {
	if result.State != "confirmed" && result.State != "unknown" || result.State == "unknown" && (result.ModelID != "" || len(result.ConfigOptions) > 0) ||
		!nativeChoicesValid(result.NativeChoices) || ok && result.State != "confirmed" {
		return false, invalid("Invalid native configuration confirmation.")
	}
	m, err := requiredNode(ctx, tx, node, now, false)
	if err != nil {
		return false, err
	}
	op, err := scanIntent(tx.QueryRow(ctx, `SELECT `+intentFields+` FROM aib_cp_fleet_sync_intents WHERE id=$1 AND machine_id=$2
        AND instance_id=$3 AND domain='native' AND status='pending' AND expires_at>$4`, id, m.ID, m.InstanceID, now))
	if err != nil {
		return false, ackRow(err)
	}
	t, err := scanTarget(tx.QueryRow(ctx, `SELECT `+targetFields+` FROM aib_cp_fleet_sync_targets WHERE `+targetWhere+` FOR UPDATE`, op.SyncKey.args()...), op.SyncKey)
	if err != nil {
		return false, ackRow(err)
	}
	if t.PendingCommandID != op.ID || t.DesiredVersion != op.Version || t.InstanceID != node.InstanceID {
		return false, staleACK()
	}
	var desired NativeChoices
	if err := json.Unmarshal(op.Desired, &desired); err != nil {
		return false, err
	}
	if ok {
		if desired.ModelID != "" && desired.ModelID != result.ModelID {
			return false, invalid("Confirmed native model does not match.")
		}
		for key, value := range desired.ConfigOptions {
			if result.ConfigOptions[key] != value {
				return false, invalid("Confirmed native choices do not match.")
			}
		}
	}
	op.Status = "failed"
	if ok {
		op.Status = "succeeded"
	}
	data, err := json.Marshal(result)
	if err != nil {
		return false, err
	}
	if err := completeSync(ctx, tx, op, data, nil, now); err != nil {
		return false, err
	}
	return ok, nil
}

func nativeChoicesValid(choices NativeChoices) bool {
	if choices.ModelID != "" && !label(choices.ModelID, 256) || len(choices.ConfigOptions) > 32 {
		return false
	}
	for k, v := range choices.ConfigOptions {
		if !label(k, 256) || !label(v, 256) {
			return false
		}
	}
	return true
}
