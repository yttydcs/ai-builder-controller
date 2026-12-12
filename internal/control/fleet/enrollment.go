package fleet

import (
	"context"
	"errors"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

type Enrollment struct {
	Token     string    `json:"enrollmentToken"`
	ExpiresAt time.Time `json:"expiresAt"`
}

type Registration struct {
	MachineID string                    `json:"machineId"`
	NodeToken string                    `json:"nodeToken"`
	Retired   *Instance                 `json:"-"`
	Changes   contract.CommittedChanges `json:"-"`
}

func (r *Repository) IssueEnrollment(ctx context.Context, owner, name string, ttl time.Duration, now time.Time) (Enrollment, error) {
	if !label(name, 128) || ttl <= 0 || ttl > 24*time.Hour {
		return Enrollment{}, invalid("Enrollment needs a name and expiry within 24 hours.")
	}
	e := Enrollment{Token: newID("enroll_"), ExpiresAt: now.Add(ttl)}
	err := insertEnrollment(ctx, pgutil.Executor(ctx, r.pool), owner, name, e, "", "", "", now)
	if err != nil {
		return Enrollment{}, err
	}
	return e, nil
}

func insertEnrollment(ctx context.Context, db pgutil.DB,
	owner, name string, e Enrollment, target, cluster, worker string, now time.Time) error {
	hash := hashToken(e.Token)
	_, err := db.Exec(ctx, `INSERT INTO aib_cp_enrollments(id,owner_id,name,token_hash,target_machine_id,cluster_id,worker_id,expires_at,record,updated_at)
        VALUES($1,$2,$3,$1,nullif($4,''),nullif($5,''),nullif($6,''),$7,'{}',$8)`, hash, owner, name, target, cluster, worker, e.ExpiresAt, now)
	return err
}

func (r *Repository) Register(ctx context.Context, enrollment, name string, report NodeReport, now time.Time) (Registration, error) {
	if !label(name, 128) {
		return Registration{}, invalid("A bounded Node name is required.")
	}
	if err := validateReport(report); err != nil {
		return Registration{}, err
	}
	out := Registration{MachineID: newID("machine_"), NodeToken: newID("node_")}
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		var owner, target, cluster, worker string
		hash := hashToken(enrollment)
		err := tx.QueryRow(ctx, `SELECT owner_id,coalesce(target_machine_id,''),coalesce(cluster_id,''),coalesce(worker_id,'')
            FROM aib_cp_enrollments WHERE token_hash=$1 AND NOT used AND expires_at>$2`, hash, now).Scan(&owner, &target, &cluster, &worker)
		if errors.Is(err, pgx.ErrNoRows) {
			return invalidEnrollment()
		}
		if err != nil {
			return err
		}
		managed := target
		if cluster != "" {
			managed = cluster
		}
		// Managed provisioning and registration take the parent machine row
		// before consuming its enrollment, including concurrent revocation.
		if managed != "" {
			if _, err := readOwner(ctx, tx, owner, managed, now, true); err != nil {
				return err
			}
		}
		tag, err := tx.Exec(ctx, `UPDATE aib_cp_enrollments SET used=true,updated_at=$2 WHERE token_hash=$1 AND NOT used AND expires_at>$2`, hash, now)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return invalidEnrollment()
		}
		report.ActiveSessionIDs = nil
		if target != "" {
			out.MachineID = target
			previous, err := registerTarget(ctx, tx, target, owner, report, hashToken(out.NodeToken), now)
			if err != nil {
				return err
			}
			out.Retired = previous
		} else {
			if cluster != "" && (report.Capacity != 1 || !report.AccountSync || !report.AIBRuntime) {
				return invalid("Cluster workers require capacity one, accountSync and aibRuntime.")
			}
			nameView := Machine{CaseLabels: []string{}, ID: out.MachineID, OwnerID: owner, Name: name, Kind: "node", NodeReport: report, UpdateStatus: "idle"}
			_, err = tx.Exec(ctx, `INSERT INTO aib_cp_machines(id,owner_id,instance_id,token_hash,kind,cluster_id,worker_id,last_seen,settings_version,telemetry,record,updated_at,storage_telemetry)
                VALUES($1,$2,$3,$4,'node',nullif($5,''),nullif($6,''),$7,$8,$9,
                    jsonb_build_object('machine',$10::jsonb-ARRAY['resources','activeSessionIds','storage']),$7,$11)`,
				out.MachineID, owner, report.InstanceID, hashToken(out.NodeToken), cluster, worker, now, report.SettingsVersion, report.Resources, nameView, report.Storage)
			if err != nil {
				return err
			}
			if _, err := advanceInstance(ctx, tx, Machine{ID: out.MachineID}, report.InstanceID, now); err != nil {
				return err
			}
			if cluster != "" {
				if err := registerWorker(ctx, tx, cluster, worker, out.MachineID, hash, now); err != nil {
					return err
				}
				out.Changes = emit(out.Changes, cluster, "machine", cluster)
			}
		}
		out.Changes = emit(out.Changes, out.MachineID, "machine", out.MachineID)
		return nil
	})
	if err != nil {
		return Registration{}, err
	}
	return out, nil
}

func registerTarget(ctx context.Context, tx pgx.Tx, id, owner string, report NodeReport, hash string, now time.Time) (*Instance, error) {
	m, err := readOwner(ctx, tx, owner, id, now, true)
	if err != nil {
		return nil, err
	}
	if m.Kind != "kubernetes_node" {
		return nil, conflict("ENROLLMENT_CONFLICT", "The enrollment target is no longer active.")
	}
	var previous *Instance
	if m.InstanceID != report.InstanceID {
		previous, err = advanceInstance(ctx, tx, m, report.InstanceID, now)
		if err != nil {
			return nil, err
		}
	}
	_, err = tx.Exec(ctx, `UPDATE aib_cp_machines SET instance_id=$2,token_hash=$3,last_seen=$4,settings_version=$5,
        telemetry=$6,storage_telemetry=$8,active_sessions='{}',updated_at=$4,record=jsonb_set(record-'k8sNodeTokenCipher'-'k8sNodeEnrollmentHash',
        '{machine}',record->'machine' || ($7::jsonb-ARRAY['resources','activeSessionIds','storage'])) WHERE id=$1`,
		id, report.InstanceID, hash, now, report.SettingsVersion, report.Resources, report, report.Storage)
	if err != nil {
		return nil, err
	}
	_, err = tx.Exec(ctx, `UPDATE aib_cp_cluster_reconcile SET due_at=$2,enrollment_cipher=NULL,enrollment_hash=NULL WHERE machine_id=$1`, id, now)
	return previous, err
}

func invalidEnrollment() error {
	return contract.NewProblem(401, "ENROLLMENT_INVALID", "Enrollment is invalid, expired or already used.")
}
