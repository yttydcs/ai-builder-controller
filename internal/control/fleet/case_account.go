package fleet

import (
	"context"
	"encoding/json"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/jackc/pgx/v5"
)

// BindTx returns the existing confirmed operation or queues an encrypted push.
// Only a successful current-instance ACK makes that operation usable for OpenTx.
func (r *Repository) BindTx(ctx context.Context, tx pgx.Tx, p MachineReservation, q AccountRequest, now time.Time) (string, contract.CommittedChanges, error) {
	if !contract.EntityID(q.PoolID).Valid() || q.HarnessID == "" || q.Purpose == "" || q.Selection.AccountID == "" {
		return "", nil, invalid("Missing Case account selection.")
	}
	var owner, existing string
	err := tx.QueryRow(ctx, `SELECT m.owner_id,coalesce(p.account_command,'') FROM aib_cp_machines m JOIN aib_cp_case_placement p ON p.machine_id=m.id AND p.instance_id=m.instance_id
 WHERE m.id=$1 AND m.instance_id=$2 AND NOT m.revoked AND p.reservation_id=$3 AND p.case_id=$4 AND p.lease_epoch=$5 AND p.attempt=$6 AND p.node_id=$7 AND p.state='preparing' FOR UPDATE OF m,p`, p.MachineID, p.InstanceID, p.ReservationID, p.CaseID, p.LeaseEpoch, p.Attempt, p.NodeID).Scan(&owner, &existing)
	if err != nil {
		return "", nil, missingRow(err)
	}
	k := accountKey(p.MachineID, q.HarnessID, q.Purpose)
	target, err := lockSyncTarget(ctx, tx, Machine{ID: p.MachineID, OwnerID: owner, NodeReport: NodeReport{InstanceID: p.InstanceID}}, k, now)
	if err != nil {
		return "", nil, err
	}
	b, err := readBinding(ctx, tx, k, true)
	if err != nil {
		return "", nil, err
	}
	var meta struct{ BindingGeneration string }
	if len(b.Details) > 0 {
		if err = json.Unmarshal(b.Details, &meta); err != nil {
			return "", nil, err
		}
	}
	same := b.PoolID == q.PoolID && b.AccountID == q.Selection.AccountID && b.AccountVersion == q.Selection.AccountVersion && b.PayloadHash == q.Selection.PayloadHash
	if existing != "" {
		if same && existing == meta.BindingGeneration {
			return existing, nil, nil
		}
		return "", nil, conflict("ACCOUNT_BUSY", "Placement already has an account command.")
	}
	var busy, confirmed bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_fleet_sync_intents WHERE machine_id=$1 AND harness_id=$2 AND purpose=$3 AND domain='account' AND status='pending' AND expires_at>$4)
 OR EXISTS(SELECT 1 FROM aib_cp_case_placement WHERE machine_id=$1 AND harness_id=$2 AND purpose=$3 AND state='preparing'),
 EXISTS(SELECT 1 FROM aib_cp_fleet_sync_intents WHERE id=$5 AND instance_id=$6 AND status='succeeded')`, p.MachineID, q.HarnessID, q.Purpose, now, meta.BindingGeneration, p.InstanceID).Scan(&busy, &confirmed)
	if err != nil {
		return "", nil, err
	}
	if busy {
		return "", nil, conflict("ACCOUNT_BUSY", "Account switch pending.")
	}
	id := meta.BindingGeneration
	var changes contract.CommittedChanges
	if !confirmed || !same {
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_sessions s JOIN aib_cp_machines m ON m.id=coalesce(s.worker_machine_id,s.machine_id)
 WHERE m.id=$1 AND s.harness_id=$2 AND (s.id=ANY(m.active_sessions) OR (s.archived_at IS NULL AND s.status IN ('opening','running','idle','waiting_permission'))))`, p.MachineID, q.HarnessID).Scan(&busy)
		if err != nil {
			return "", nil, err
		}
		if busy {
			return "", nil, conflict("ACCOUNT_BUSY", "Harness is in use.")
		}
		q.execution = &p.ExecutionRef
		q.MachineID, q.InstanceID, q.Action, q.Vendor = p.MachineID, p.InstanceID, "push", q.Selection.Vendor
		q.ExpectedVersion, q.ExpectedBindingVersion = target.DesiredVersion, b.Version
		op, _, added, err := r.queueAccountTx(ctx, tx, owner, q, func(context.Context, pgx.Tx, PoolRequest) (AccountSelection, error) { return q.Selection, nil }, nil, now)
		if err != nil {
			return "", nil, err
		}
		id, changes = op.ID, added
	}
	_, err = tx.Exec(ctx, `UPDATE aib_cp_case_placement SET harness_id=$2,purpose=$3,account_command=$4 WHERE reservation_id=$1`, p.ReservationID, q.HarnessID, q.Purpose, id)
	return id, changes, err
}

func (r *Repository) CaseAccountStatusTx(ctx context.Context, tx pgx.Tx, p MachineReservation, now time.Time) (string, error) {
	var status string
	err := tx.QueryRow(ctx, `SELECT CASE WHEN i.status='pending' AND i.expires_at<=$4 THEN 'expired' ELSE i.status END
 FROM aib_cp_case_placement p JOIN aib_cp_fleet_sync_intents i ON i.id=p.account_command JOIN aib_cp_machines m ON m.id=p.machine_id
 WHERE p.reservation_id=$1 AND p.case_id=$2 AND p.lease_epoch=$3 AND i.instance_id=m.instance_id AND NOT m.revoked FOR SHARE OF m,i`, p.ReservationID, p.CaseID, p.LeaseEpoch, now).Scan(&status)
	return status, missingRow(err)
}
