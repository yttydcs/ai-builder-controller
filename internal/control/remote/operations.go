package remote

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

type OperationDetails struct {
	Result    json.RawMessage `json:"result,omitempty"`
	CreatedAt time.Time       `json:"createdAt"`
	Error     string          `json:"error,omitempty"`
	ErrorCode string          `json:"errorCode,omitempty"`
}
type Operation struct {
	ID        string    `json:"id"`
	DeviceID  string    `json:"deviceId"`
	Kind      string    `json:"kind"`
	Status    string    `json:"status"`
	UpdatedAt time.Time `json:"updatedAt"`
	Version   int64     `json:"version"`
	OperationDetails
	Snapshot  Snapshot  `json:"-"`
	Epoch     int64     `json:"-"`
	ExpiresAt time.Time `json:"-"`
}

type WorkloadTarget struct {
	Kind            string `json:"kind"`
	Namespace       string `json:"namespace"`
	Name            string `json:"name"`
	UID             string `json:"uid"`
	ResourceVersion string `json:"resourceVersion,omitempty"`
}

type OperationInput struct {
	Kind      string
	Target    *WorkloadTarget
	Replicas  *int32
	Namespace string
}

type operationPayload struct {
	Operation OperationDetails `json:"operation"`
	Snapshot  Snapshot         `json:"snapshot"`
	Target    *WorkloadTarget  `json:"target,omitempty"`
	Replicas  *int32           `json:"replicas,omitempty"`
	Namespace string           `json:"namespace,omitempty"`
}

func (r *Repository) OpenOperation(ctx context.Context, id string, snapshot Snapshot, settingsVersion int64, input OperationInput, now, expires time.Time) (Operation, error) {
	switch input.Kind {
	case "overview", "namespaces", "workloads", "pods", "services", "nodes", "restart", "scale",
		"kubernetes_cluster_ensure_pod", "kubernetes_cluster_delete_pod", "kubernetes_node_ensure", "kubernetes_node_delete",
		"ssh_exec", "http_request", "kubernetes_exec", "kubernetes_logs", "kubernetes_action":
	default:
		return Operation{}, contract.NewProblem(400, "INVALID_REQUEST", "Unknown remote operation.")
	}
	if !expires.After(now) || snapshot.RelayGeneration == "" {
		return Operation{}, contract.NewProblem(400, "INVALID_REQUEST", "Invalid remote relay or operation expiry.")
	}
	op := Operation{ID: id, DeviceID: snapshot.DeviceID, Kind: input.Kind, Status: "pending", UpdatedAt: now,
		Version: 1, Epoch: 1, ExpiresAt: expires, Snapshot: snapshot, OperationDetails: OperationDetails{CreatedAt: now}}
	data := operationPayload{Operation: op.OperationDetails, Snapshot: snapshot, Target: input.Target, Replicas: input.Replicas, Namespace: input.Namespace}
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		if err := lockRelay(ctx, tx, snapshot.OwnerID, relayFor(snapshot)); err != nil {
			return err
		}
		if err := verifySettings(ctx, tx, snapshot, settingsVersion); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO aib_cp_remote_operations(id,owner_id,device_id,machine_id,instance_id,epoch,kind,status,expires_at,record,updated_at)
            VALUES($1,$2,$3,$4,$5,1,$6,'pending',$7,$8,$9)`, id, snapshot.OwnerID, snapshot.DeviceID, snapshot.MachineID,
			snapshot.InstanceID, input.Kind, expires, data, now)
		return err
	})
	if err != nil {
		return Operation{}, err
	}
	return op, nil
}

const operationColumns = `id,device_id,kind,status,epoch,version,expires_at,record,updated_at`

func readOperation(row pgx.Row) (Operation, error) {
	var op Operation
	var payload operationPayload
	err := row.Scan(&op.ID, &op.DeviceID, &op.Kind, &op.Status, &op.Epoch, &op.Version, &op.ExpiresAt, &payload, &op.UpdatedAt)
	op.OperationDetails, op.Snapshot = payload.Operation, payload.Snapshot
	return op, err
}

func (r *Repository) Operation(ctx context.Context, owner, id string, now time.Time) (Operation, error) {
	value, err := readOperation(r.pool.QueryRow(ctx, `SELECT `+operationColumns+` FROM aib_cp_remote_operations
        WHERE owner_id=$1 AND id=$2 AND expires_at>$3`, owner, id, now))
	if errors.Is(err, pgx.ErrNoRows) {
		return Operation{}, missing()
	}
	return value, err
}

type OperationUpdate struct {
	Result                   json.RawMessage
	ID, OwnerID              string
	Relay                    Relay
	Epoch, Version           int64
	Status, ErrorCode, Error string
}

func (r *Repository) FinishOperation(ctx context.Context, u OperationUpdate, now time.Time) (Operation, error) {
	if u.Status != "succeeded" && u.Status != "failed" && u.Status != "unknown" {
		return Operation{}, contract.NewProblem(400, "INVALID_REQUEST", "Invalid remote operation outcome.")
	}
	var op Operation
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		if err := lockRelay(ctx, tx, u.OwnerID, u.Relay); err != nil {
			return err
		}
		var err error
		op, err = readOperation(tx.QueryRow(ctx, `UPDATE aib_cp_remote_operations
            SET status=$7,updated_at=$8,expires_at=$9,version=version+1,
                record=jsonb_set(record,'{operation}',record->'operation' || jsonb_build_object('errorCode',$10::text,'error',$11::text,'result',$13::jsonb))
            WHERE id=$1 AND owner_id=$2 AND machine_id=$3 AND instance_id=$4 AND epoch=$5 AND version=$6
                AND record#>>'{snapshot,relayGeneration}'=$12 AND status='pending' AND expires_at>$8
            RETURNING `+operationColumns, u.ID, u.OwnerID, u.Relay.MachineID, u.Relay.InstanceID, u.Epoch, u.Version,
			u.Status, now, now.Add(retention), u.ErrorCode, u.Error, u.Relay.Generation, u.Result))
		if errors.Is(err, pgx.ErrNoRows) {
			return epochChanged()
		}
		return err
	})
	if err != nil {
		return Operation{}, err
	}
	return op, nil
}

// Recover fences work owned by the previous process before opening any relays.
// In-flight mutations have unknown outcomes and are never replayed.
func (r *Repository) Recover(ctx context.Context, now time.Time) error {
	return pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE aib_cp_remote_sessions SET status='lost',epoch=epoch+1,version=version+1,
            updated_at=$1,expires_at=$2,
            record=jsonb_set(record,'{session}',record->'session' ||
                '{"errorCode":"CONTROLLER_RESTARTED","error":"Controller 已重启，请新建远程会话。"}'::jsonb)
            WHERE status IN ('connecting','active') AND deleted_at IS NULL`, now, now.Add(retention)); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE aib_cp_remote_operations SET
            status=CASE WHEN kind IN ('scale','restart') THEN 'unknown' ELSE 'expired' END,
            record=jsonb_set(record,'{operation}',record->'operation' ||
                CASE WHEN status='pending' THEN '{"errorCode":"UNKNOWN_OUTCOME","error":"Remote operation outcome is unknown."}'::jsonb
                     ELSE '{"errorCode":"RESULT_EXPIRED","error":"The query result expired. Run the query again."}'::jsonb END),
            epoch=epoch+1,version=version+1,updated_at=$1,expires_at=$2
            WHERE status='pending' OR (status='succeeded' AND kind NOT IN ('scale','restart'))`, now, now.Add(retention))
		return err
	})
}

func (r *Repository) Prune(ctx context.Context, now time.Time) error {
	return pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM aib_cp_remote_sessions WHERE expires_at<=$1 AND status NOT IN ('connecting','active')`, now); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM aib_cp_remote_operations WHERE expires_at<=$1 AND status <> 'pending'`, now)
		return err
	})
}
