package fleet

import (
	"context"
	"encoding/json"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

type SettingsRequest struct {
	MachineID, InstanceID string
	Capacity              int
	ExpectedVersion       int64
	ExpiresAt             time.Time
}

type SettingsResult struct {
	Capacity        int   `json:"capacity"`
	SettingsVersion int64 `json:"settingsVersion"`
}

type settingsIntent struct {
	Capacity         int   `json:"capacity"`
	PreviousCapacity int   `json:"previousCapacity"`
	ExpectedVersion  int64 `json:"expectedVersion"`
}

func (r *Repository) QueueSettings(ctx context.Context, owner string, request SettingsRequest, now time.Time) (SyncIntent, Command, contract.CommittedChanges, error) {
	if request.Capacity < 1 || request.Capacity > 256 || request.ExpectedVersion < 0 || request.ExpectedVersion > maxVersion ||
		!request.ExpiresAt.After(now) {
		return SyncIntent{}, Command{}, nil, invalid("Invalid capacity, settings version or expiry.")
	}
	key := SyncKey{Domain: MachineSettingsSync, MachineID: request.MachineID, Purpose: "settings"}
	var op SyncIntent
	var cmd Command
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		m, err := syncMachine(ctx, tx, owner, key, request.InstanceID, now)
		if err != nil {
			return err
		}
		if m.SettingsVersion != request.ExpectedVersion {
			return settingsChanged()
		}
		if request.ExpectedVersion == maxVersion && request.Capacity != m.Capacity {
			return settingsChanged()
		}
		// Lock the machine before reading the internal target revision, so
		// concurrent settings queues and ACKs use a single ordering.
		version, err := settingsTargetVersion(ctx, tx, key)
		if err != nil {
			return err
		}
		meta := settingsIntent{request.Capacity, m.Capacity, request.ExpectedVersion}
		desired, err := json.Marshal(meta)
		if err != nil {
			return err
		}
		req := SyncRequest{Key: key, InstanceID: m.InstanceID, ExpectedVersion: version, Action: "update", Desired: desired, ExpiresAt: request.ExpiresAt}
		payload := map[string]any{"capacity": request.Capacity, "expectedVersion": request.ExpectedVersion,
			"instanceId": m.InstanceID, "expiresAt": request.ExpiresAt}
		op, cmd, err = r.queueSyncTx(ctx, tx, m, req, payload, now)
		return err
	})
	return queuedSync(op, cmd, err)
}

func settingsTargetVersion(ctx context.Context, tx pgx.Tx, key SyncKey) (int64, error) {
	var v int64
	err := tx.QueryRow(ctx, `SELECT coalesce((SELECT desired_version FROM aib_cp_fleet_sync_targets WHERE `+targetWhere+`),0)`, key.args()...).Scan(&v)
	return v, err
}

func settingsChanged() error {
	return conflict("SETTINGS_CHANGED", "Machine settings changed. Reload before retrying.")
}

func applySettings(ctx context.Context, tx pgx.Tx, m Machine, op SyncIntent, raw json.RawMessage, now time.Time) error {
	var desired settingsIntent
	if err := json.Unmarshal(op.Desired, &desired); err != nil {
		return err
	}
	var wire struct {
		Capacity        *int   `json:"capacity"`
		SettingsVersion *int64 `json:"settingsVersion"`
	}
	expected := desired.ExpectedVersion
	if desired.Capacity != desired.PreviousCapacity {
		expected++
	}
	if json.Unmarshal(raw, &wire) != nil || wire.Capacity == nil || wire.SettingsVersion == nil ||
		*wire.Capacity != desired.Capacity || *wire.SettingsVersion != expected {
		return invalid("Node settings ACK does not match the requested capacity and version.")
	}
	if m.SettingsVersion > expected || m.SettingsVersion != desired.ExpectedVersion && m.Capacity != desired.Capacity {
		return settingsChanged()
	}
	_, err := tx.Exec(ctx, `UPDATE aib_cp_machines SET settings_version=$2,updated_at=$4,
        record=jsonb_set(record,'{machine}',record->'machine' || jsonb_build_object('capacity',$3::int,'settingsVersion',$2::bigint))
        WHERE id=$1`, m.ID, expected, desired.Capacity, now)
	return err
}

func reconcileReportedSettings(ctx context.Context, tx pgx.Tx, m Machine, report *NodeReport, now time.Time) error {
	if report.SettingsVersion == m.SettingsVersion && m.SettingsVersion > 0 && report.Capacity != m.Capacity {
		return settingsChanged()
	}
	if report.SettingsVersion > m.SettingsVersion {
		var pending bool
		err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_fleet_sync_intents
            WHERE machine_id=$1 AND instance_id=$2 AND domain='settings' AND status='pending' AND expires_at>$3)`,
			m.ID, m.InstanceID, now).Scan(&pending)
		if err != nil {
			return err
		}
		if !pending {
			return nil
		}
	} else if report.SettingsVersion == m.SettingsVersion {
		return nil
	}
	report.SettingsVersion, report.Capacity = m.SettingsVersion, m.Capacity
	return nil
}
