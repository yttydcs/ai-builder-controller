package sessions

import (
	"context"
	"maps"
	"slices"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

type CaseExecution struct {
	CaseID     string `json:"caseId"`
	Attempt    int64  `json:"attempt"`
	LeaseEpoch int64  `json:"leaseEpoch"`
	NodeID     string `json:"nodeId"`
}

type AgentDispatch struct {
	Start
	Execution         CaseExecution
	ReservationID     string
	LocalAccount      bool
	CatalogGeneration int64
}

type ExecutionBinding struct {
	SessionID, CommandID string
	Instance
	CaseExecution
}

func staleCase() error { return conflict("CASE_LEASE_STALE", "Case execution is no longer current.") }

func admitOpen(ctx context.Context, tx pgx.Tx, target Instance, id string) error {
	var harness string
	if err := tx.QueryRow(ctx, `SELECT s.harness_id FROM aib_cp_machines m JOIN aib_cp_sessions s ON coalesce(s.worker_machine_id,s.machine_id)=m.id
 WHERE m.id=$1 AND m.instance_id=$2 AND s.id=$3 AND NOT m.revoked FOR UPDATE OF m`, target.MachineID, target.InstanceID, id).Scan(&harness); err != nil {
		return missingRow(err)
	}

	var free, busy bool
	err := tx.QueryRow(ctx, `SELECT aib_cp_occupied(id,$2)<(record#>>'{machine,capacity}')::int,
 EXISTS(SELECT 1 FROM aib_cp_case_placement WHERE machine_id=$1 AND harness_id=$3 AND state='preparing' AND account_command IS NOT NULL)
 FROM aib_cp_machines WHERE id=$1`, target.MachineID, id, harness).Scan(&free, &busy)
	if err != nil {
		return err
	}
	if busy {
		return conflict("ACCOUNT_BUSY", "Case account switch pending.")
	}
	if !free {
		return conflict("NO_CAPACITY", "No free Node execution slot.")
	}
	return nil
}

func (r *Repository) OpenTx(ctx context.Context, tx pgx.Tx, d AgentDispatch, now time.Time) (ExecutionBinding, contract.CommittedChanges, error) {
	var empty ExecutionBinding
	x := d.Execution
	if d.DeferredCluster || d.OpenPayload == nil || d.ResidentID != "" || d.Details.AutomationScopes == nil || slices.Contains(*d.Details.AutomationScopes, "project_delegate") || slices.Contains(*d.Details.AutomationScopes, "automation_config") || d.RuntimeEndpoint == "" {
		return empty, nil, invalid("Case open requires explicit scopes, endpoint and a concrete target.")
	}
	if err := lockTarget(ctx, tx, d.MachineID, d.Target); err != nil {
		return empty, nil, err
	}
	if d.Details.ModelID != "" {
		var valid bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_catalog_records WHERE machine_id=$1 AND harness_id=$2 AND generation=$3 AND NOT invalidated AND EXISTS(SELECT 1 FROM jsonb_array_elements(record#>'{snapshot,models}') m WHERE m->>'id'=$4) FOR SHARE)`, d.Target.MachineID, d.HarnessID, d.CatalogGeneration, d.Details.ModelID).Scan(&valid); err != nil {
			return empty, nil, err
		}
		if !valid {
			return empty, nil, conflict("CATALOG_CHANGED", "Refresh the current model catalog before opening the Case session.")
		}
	}
	if d.ID == "" {
		d.ID = newID("session_")
	}
	tag, err := tx.Exec(ctx, `UPDATE aib_cp_case_placement p SET state='dispatched',external_id=$1
 WHERE p.reservation_id=$2 AND p.machine_id=$3 AND p.instance_id=$4 AND p.case_id=$5 AND p.attempt=$6 AND p.lease_epoch=$7 AND p.node_id=$8 AND p.state='preparing'
 AND p.harness_id=$9 AND (($10 AND p.account_command IS NULL) OR EXISTS (
 SELECT FROM aib_cp_fleet_sync_intents i,aib_cp_account_bindings b WHERE i.id=p.account_command AND i.instance_id=p.instance_id AND i.status='succeeded'
 AND b.machine_id=p.machine_id AND b.harness_id=p.harness_id AND b.purpose=p.purpose AND b.record->>'bindingGeneration'=i.id))`,
		d.ID, d.ReservationID, d.Target.MachineID, d.Target.InstanceID, x.CaseID, x.Attempt, x.LeaseEpoch, x.NodeID, d.HarnessID, d.LocalAccount)
	if err != nil {
		return empty, nil, err
	}
	if tag.RowsAffected() != 1 {
		return empty, nil, conflict("ACCOUNT_NOT_READY", "Current placement and account ACK required.")
	}
	d.Details.CaseID, d.Details.CaseExecution = x.CaseID, &x
	d.OpenPayload = maps.Clone(d.OpenPayload)
	d.OpenPayload["caseId"], d.OpenPayload["caseExecution"] = x.CaseID, x
	d.OpenPayload["harnessId"] = d.HarnessID
	d.OpenPayload["worktree"] = d.Details.Worktree
	if d.Details.Worktree && d.Details.CaseBaseCommit != "" {
		d.OpenPayload["caseGitRef"] = d.Details.CaseBaseCommit
	}
	if d.Details.ModelID != "" {
		d.OpenPayload["modelId"] = d.Details.ModelID
	}
	if len(d.Details.ConfigOptions) > 0 {
		d.OpenPayload["configOptions"] = d.Details.ConfigOptions
	}
	s, changes, err := r.StartTx(ctx, tx, d.Start, now)
	if err != nil {
		return empty, nil, err
	}
	b := ExecutionBinding{SessionID: s.ID, Instance: d.Target, CaseExecution: x}
	err = tx.QueryRow(ctx, `SELECT id FROM aib_cp_commands WHERE session_id=$1 AND kind='open'`, s.ID).Scan(&b.CommandID)
	return b, changes, err
}

func checkCase(ctx context.Context, db pgutil.DB, s Session) error {
	x := s.CaseExecution
	if x == nil {
		return staleCase()
	}
	var ok bool
	err := db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_case_placement p JOIN aib_cp_machines m ON m.id=p.machine_id AND m.instance_id=p.instance_id
 WHERE external_id=$1 AND p.machine_id=$2 AND p.instance_id=$3 AND case_id=$4 AND attempt=$5 AND lease_epoch=$6 AND node_id=$7 AND state='dispatched' AND NOT m.revoked)`, s.ID, s.execution().MachineID, s.InstanceID, x.CaseID, x.Attempt, x.LeaseEpoch, x.NodeID).Scan(&ok)
	if err == nil && !ok {
		return staleCase()
	}
	return err
}

func (r *Repository) ValidateCaseTx(ctx context.Context, tx pgx.Tx, b ExecutionBinding) (Session, error) {
	s, err := readSession(ctx, tx, b.SessionID, true)
	if err != nil {
		return Session{}, err
	}
	if s.execution() != b.Instance || s.CaseExecution == nil || *s.CaseExecution != b.CaseExecution || terminal(s.Status) {
		return Session{}, staleCase()
	}
	var valid bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_commands WHERE id=$1 AND session_id=$2 AND instance_id=$3 AND kind='open' AND NOT retired AND session_epoch=$4)`, b.CommandID, b.SessionID, b.InstanceID, s.ExecutionEpoch).Scan(&valid); err != nil {
		return Session{}, err
	}
	if !valid {
		return Session{}, staleCase()
	}
	return s, checkCase(ctx, tx, s)
}

func (r *Repository) RetireTx(ctx context.Context, tx pgx.Tx, b ExecutionBinding, now time.Time) (contract.CommittedChanges, bool, error) {
	s, err := readSession(ctx, tx, b.SessionID, true)
	if err != nil {
		return nil, false, err
	}
	if s.execution() != b.Instance || s.CaseExecution == nil || *s.CaseExecution != b.CaseExecution {
		return nil, false, staleCase()
	}
	tag, err := tx.Exec(ctx, `UPDATE aib_cp_case_placement SET state='stopping' WHERE external_id=$1 AND case_id=$2 AND lease_epoch=$3 AND state='dispatched'`, s.ID, b.CaseID, b.LeaseEpoch)
	if err != nil {
		return nil, false, err
	}
	if tag.RowsAffected() != 1 {
		return nil, false, staleCase()
	}
	if _, err = tx.Exec(ctx, `UPDATE aib_cp_commands SET retired=true,record=record-'runtimeCipher' WHERE session_id=$1 AND result IS NULL`, s.ID); err != nil {
		return nil, false, err
	}
	prior := s
	s.Status = "interrupted"
	s.ExecutionEpoch++
	if err = saveSession(ctx, tx, s, now); err != nil {
		return nil, false, err
	}
	added, queued, err := queueCloseIfCurrent(ctx, tx, prior, s.ExecutionEpoch, now)
	return append(sessionChanges(s), added...), queued, err
}

func (r *Repository) RuntimeScopeTx(ctx context.Context, tx pgx.Tx, secret, scope string, write bool) (Session, error) {
	s, err := r.RuntimeTx(ctx, tx, secret, write)
	if err != nil {
		return Session{}, err
	}
	denied := contract.NewProblem(403, "FORBIDDEN", "Runtime scope is not granted.")
	if s.CaseExecution != nil || s.AutomationScopes == nil || !slices.Contains(*s.AutomationScopes, scope) {
		return Session{}, denied
	}
	switch scope {
	case "automation_config":
	case "project_delegate":
		if s.ProjectID != "" || s.ResidentID == "" {
			return Session{}, denied
		}
		a, err := readResident(ctx, tx, s.ResidentID, write)
		if err != nil {
			return Session{}, err
		}
		if a.Scope != "personal" || a.OwnerID != s.OwnerID || a.Epoch != s.ResidentEpoch || a.ActiveSessionID != s.ID || !a.Details.Enabled || a.Details.ParentAgentID != "" {
			return Session{}, denied
		}
	default:
		return Session{}, denied
	}
	return s, nil
}
