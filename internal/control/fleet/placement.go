package fleet

import (
	"context"
	"regexp"
	"slices"
	"sort"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

var caseLabel = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")

func (r *Repository) SetCaseLabels(ctx context.Context, admin, id string, expected int64, labels []string, now time.Time) (Machine, contract.CommittedChanges, error) {
	if len(labels) > 32 {
		return Machine{}, nil, invalid("Too many Case labels.")
	}
	labels = nonNil(slices.Clone(labels))
	sort.Strings(labels)
	for i, l := range labels {
		if !caseLabel.MatchString(l) || i > 0 && labels[i-1] == l {
			return Machine{}, nil, invalid("Invalid or duplicate Case label.")
		}
	}
	var m Machine
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		var allowed bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_users WHERE id=$1 AND is_site_admin FOR SHARE)`, admin).Scan(&allowed); err != nil {
			return err
		}
		if !allowed {
			return contract.NewProblem(403, "FORBIDDEN", "Only administrators may assign Case labels.")
		}
		var err error
		m, err = scanMachine(tx.QueryRow(ctx, `UPDATE aib_cp_machines m SET version=version+1,updated_at=$3,record=jsonb_set(record,'{machine,caseLabels}',to_jsonb($4::text[])) WHERE id=$1 AND version=$2 AND NOT revoked RETURNING `+machineColumns, id, expected, now, labels), now)
		if err == pgx.ErrNoRows {
			return conflict("VERSION_CONFLICT", "Machine metadata changed.")
		}
		return err
	})
	if err != nil {
		return Machine{}, nil, err
	}
	return m, changes(id, "machine", id), nil
}

type PlacementQuery struct {
	Scope, RunAs, ProjectID, WorkspaceID, Kind, Affinity, MachineID string
	Labels, Harnesses                                               []string
	RequireAffinity                                                 bool
}

type MachineCandidate struct {
	Machine
	Used int
}

type ExecutionRef struct {
	CaseID     string `json:"caseId"`
	NodeID     string `json:"nodeId"`
	Attempt    int64  `json:"attempt"`
	LeaseEpoch int64  `json:"leaseEpoch"`
}

type MachineReservation struct {
	Instance
	ExecutionRef
	ReservationID string
}

func (m Machine) PlacementLabels() []string {
	if m.OS == "" {
		return m.CaseLabels
	}
	return append(slices.Clone(m.CaseLabels), "os:"+m.OS)
}

func (m Machine) MatchesLabels(required []string) bool {
	labels := m.PlacementLabels()
	for _, l := range required {
		if !slices.Contains(labels, l) {
			return false
		}
	}
	return true
}

func eligible(m Machine, q PlacementQuery) bool {
	if q.MachineID != "" && q.MachineID != m.ID || !m.Online || m.InstanceID == "" || m.CaseExecutionVersion < 1 || q.RequireAffinity && q.Affinity != m.ID {
		return false
	}
	if !m.MatchesLabels(q.Labels) {
		return false
	}
	if q.Kind == "exec" {
		return m.ScriptExecution
	}
	if q.Kind != "agent" || !m.AIBRuntime {
		return false
	}
	for _, h := range m.Harnesses {
		if h.Available && slices.Contains(q.Harnesses, h.ID) {
			return true
		}
	}
	return false
}

func placementRows(ctx context.Context, db pgutil.DB, q PlacementQuery, id string, now time.Time, requireCapacity bool) ([]MachineCandidate, error) {
	var cutoff *time.Time
	if q.Kind != "" {
		t := now.Add(-onlineTTL)
		cutoff = &t
	}
	rows, err := db.Query(ctx, `SELECT `+machineColumns+`,aib_cp_occupied(m.id) FROM aib_cp_machines m
 WHERE NOT revoked AND token_hash<>'' AND (m.cluster_id IS NULL OR EXISTS(SELECT 1 FROM aib_cp_cluster_workers cw WHERE cw.machine_id=m.id AND cw.phase='ready')) AND ($1='' OR m.id=$1)
 AND ($6::timestamptz IS NULL OR last_seen >= $6) AND (
 ($2='personal' AND $4='' AND m.owner_id=$3) OR
 ($2='system' AND $4='' AND EXISTS(SELECT 1 FROM aib_cp_users WHERE id=$3 AND is_site_admin)) OR
 ($2='project' AND EXISTS(SELECT 1 FROM aib_cp_project_members WHERE user_id=$3 AND project_id=$4 AND role<>'viewer')
 AND (EXISTS(SELECT 1 FROM aib_cp_locations WHERE project_id=$4 AND machine_id IN(m.id,m.cluster_id))
 OR EXISTS(SELECT 1 FROM aib_cp_workspaces WHERE project_id=$4 AND NOT deleted AND machine_id IN(m.id,m.cluster_id)))))
 AND ($5='' OR EXISTS(SELECT 1 FROM aib_cp_workspaces w WHERE w.id=$5 AND NOT w.deleted AND NOT w.needs_rebuild AND w.status='ready' AND w.pending_command_id IS NULL
 AND w.machine_id IN(m.id,m.cluster_id) AND (w.worker_machine_id IS NULL OR (w.worker_machine_id=m.id AND w.worker_instance_id=m.instance_id))
 AND w.project_id=$4 AND ($4<>'' OR w.owner_id=$3)))`, id, q.Scope, q.RunAs, q.ProjectID, q.WorkspaceID, cutoff)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (MachineCandidate, error) {
		var used int
		m, err := scanMachine(row, now, &used)
		return MachineCandidate{m, used}, err
	})
	if err != nil {
		return nil, err
	}
	if q.Kind == "" {
		return out, nil
	}
	out = slices.DeleteFunc(out, func(c MachineCandidate) bool {
		return !eligible(c.Machine, q) || requireCapacity && c.Used >= c.Capacity
	})
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		aFull, bFull := a.Used >= a.Capacity, b.Used >= b.Capacity
		if aFull != bFull {
			return !aFull
		}
		if (a.ID == q.Affinity) != (b.ID == q.Affinity) {
			return a.ID == q.Affinity
		}
		if x, y := a.Used*b.Capacity, b.Used*a.Capacity; x != y {
			return x < y
		}
		if a.Used != b.Used {
			return a.Used < b.Used
		}
		return a.ID < b.ID
	})
	return out, nil
}

func PlacementInventoryTx(ctx context.Context, tx pgx.Tx, q PlacementQuery, now time.Time) ([]MachineCandidate, error) {
	q.Kind = ""
	return placementRows(ctx, tx, q, q.MachineID, now, false)
}
func (r *Repository) Candidates(ctx context.Context, q PlacementQuery, now time.Time) ([]MachineCandidate, error) {
	return placementRows(ctx, pgutil.Executor(ctx, r.pool), q, q.MachineID, now, false)
}

func (r *Repository) ReserveTx(ctx context.Context, tx pgx.Tx, q PlacementQuery, i Instance, ref ExecutionRef, now time.Time) (MachineReservation, error) {
	var empty MachineReservation
	if ref.CaseID == "" || ref.NodeID == "" || ref.Attempt < 1 || ref.LeaseEpoch < 1 {
		return empty, invalid("Invalid Case execution.")
	}
	var id string
	err := tx.QueryRow(ctx, `SELECT id FROM aib_cp_machines WHERE id=$1 AND instance_id=$2 AND NOT revoked FOR UPDATE`, i.MachineID, i.InstanceID).Scan(&id)
	if err == pgx.ErrNoRows {
		return empty, instanceChanged()
	}
	if err != nil {
		return empty, err
	}
	rows, err := placementRows(ctx, tx, q, id, now, true)
	if err != nil {
		return empty, err
	}
	if len(rows) == 0 {
		return empty, conflict("NO_CAPACITY", "Machine unavailable or no longer eligible.")
	}
	res := MachineReservation{i, ref, newID("placement_")}
	_, err = tx.Exec(ctx, `INSERT INTO aib_cp_case_placement(reservation_id,machine_id,instance_id,case_id,lease_epoch,attempt,node_id,state,created_at) VALUES($1,$2,$3,$4,$5,$6,$7,'preparing',$8)`, res.ReservationID, id, i.InstanceID, ref.CaseID, ref.LeaseEpoch, ref.Attempt, ref.NodeID, now)
	return res, err
}

func (r *Repository) ReleaseTx(ctx context.Context, tx pgx.Tx, p MachineReservation) error {
	tag, err := tx.Exec(ctx, `DELETE FROM aib_cp_case_placement WHERE reservation_id=$1 AND machine_id=$2 AND instance_id=$3 AND case_id=$4 AND lease_epoch=$5 AND attempt=$6 AND node_id=$7`, p.ReservationID, p.MachineID, p.InstanceID, p.CaseID, p.LeaseEpoch, p.Attempt, p.NodeID)
	if err == nil && tag.RowsAffected() != 1 {
		return conflict("CASE_LEASE_STALE", "Placement no longer belongs to this execution.")
	}
	return err
}
