package control_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/ai-builder/controller/internal/control/fleet"
	"github.com/jackc/pgx/v5"
)

func TestFleetPGClusterLeaseAndTargetedEnrollment(t *testing.T) {
	pool := fresh(t)
	r := fleetFor(t, pool)
	ctx := t.Context()
	authorize := func(_ context.Context, _ pgx.Tx, owner, device string) error {
		if owner != "owner" || device != "device" {
			t.Errorf("unscoped managed machine authorization %s %s", owner, device)
		}
		return nil
	}
	config := fleet.ClusterConfig{DeviceResourceID: "device", Namespace: "agents", Image: "node:test", ImagePullPolicy: "IfNotPresent",
		ControllerURL: "https://controller.example.test", MinReplicas: 1, MaxReplicas: 2, IdleTTLSeconds: 1, WorkspaceStorage: "emptyDir"}
	cluster, _, err := r.PutManagedMachine(ctx, "owner", fleet.ManagedMachine{Name: "cluster", Cluster: &config}, authorize, now)
	must(t, err)
	lease, ok, err := r.ClaimReconciliation(ctx, now, 10*time.Second)
	must(t, err)
	if !ok || lease.MachineID != cluster.ID {
		t.Fatalf("cluster lease %#v", lease)
	}
	_, ok, err = r.ClaimReconciliation(ctx, now, 10*time.Second)
	must(t, err)
	if ok {
		t.Fatal("two reconcilers claimed one cluster")
	}
	plan, err := r.BuildReconcilePlan(ctx, lease, 1, now)
	must(t, err)
	if len(plan.Workers) != 1 || plan.Workers[0].EnrollmentToken == "" {
		t.Fatalf("worker plan %#v", plan)
	}
	retry, err := r.BuildReconcilePlan(ctx, lease, 1, now)
	must(t, err)
	if len(retry.Workers) != 1 || retry.Workers[0].Worker.WorkerID != plan.Workers[0].Worker.WorkerID ||
		retry.Workers[0].EnrollmentToken != plan.Workers[0].EnrollmentToken {
		t.Fatal("reconciliation duplicated provisioning")
	}
	report := fleetReport("worker-1")
	report.Capacity = 1
	worker, err := r.Register(ctx, plan.Workers[0].EnrollmentToken, "worker", report, now)
	must(t, err)
	if got := pgValue[string](t, pool, "SELECT machine_id FROM aib_cp_cluster_workers WHERE cluster_id=$1", cluster.ID); got != worker.MachineID {
		t.Fatalf("worker bound to %q", got)
	}
	config.MinReplicas = 0
	changed, _, err := r.PutManagedMachine(ctx, "owner", fleet.ManagedMachine{ID: cluster.ID, Name: "cluster", ExpectedVersion: cluster.MetadataVersion,
		Cluster: &config}, authorize, now.Add(time.Second))
	must(t, err)
	if changed.MetadataVersion != cluster.MetadataVersion+1 {
		t.Fatal("config update did not advance revision")
	}
	_, err = r.CompleteReconciliation(ctx, lease, fleet.ReconcileOutcome{Status: json.RawMessage(`{}`)}, now.Add(time.Minute), now.Add(2*time.Second))
	status(t, err, "ACK_STALE")
	lease, ok, err = r.ClaimReconciliation(ctx, now.Add(3*time.Second), time.Minute)
	must(t, err)
	if !ok || lease.Generation <= 1 {
		t.Fatalf("replacement lease %#v", lease)
	}
	scaled, err := r.BuildReconcilePlan(ctx, lease, 0, now.Add(3*time.Second))
	must(t, err)
	if len(scaled.Workers) != 1 || !scaled.Workers[0].Remove {
		t.Fatalf("idle worker was not retired %#v", scaled)
	}
	outcome, err := r.CompleteReconciliation(ctx, lease, fleet.ReconcileOutcome{Status: json.RawMessage(`{"readyReplicas":0}`),
		RemovedWorkers: []string{scaled.Workers[0].Worker.WorkerID}}, now.Add(time.Minute), now.Add(4*time.Second))
	must(t, err)
	if len(outcome.Retired) != 1 || outcome.Retired[0].MachineID != worker.MachineID {
		t.Fatalf("worker retirement %#v", outcome)
	}
	_, err = pool.Exec(ctx, `INSERT INTO aib_cp_cluster_workers(cluster_id,worker_id,pod_name,phase,generation,updated_at)
		VALUES($1,'failed-worker','failed-pod','failed',$2,$3)`, cluster.ID, lease.Generation, now)
	must(t, err)
	workers, err := r.ClusterWorkers(ctx, cluster.ID, now.Add(4*time.Second))
	must(t, err)
	if len(workers) != 1 || workers[0].Phase != "error" || !workers[0].CreatedAt.Equal(now) {
		t.Fatalf("unexpected failed worker summary: %+v", workers)
	}

	k8s := fleet.K8sNodeConfig{DeviceResourceID: "device", Namespace: "agents", Image: "node:test", ImagePullPolicy: "IfNotPresent",
		ControllerURL: "https://controller.example.test", Capacity: 3, StorageSizeGiB: 10}
	static, _, err := r.PutManagedMachine(ctx, "owner", fleet.ManagedMachine{Name: "static", Node: &k8s}, authorize, now.Add(4*time.Second))
	must(t, err)
	lease, ok, err = r.ClaimReconciliation(ctx, now.Add(4*time.Second), time.Minute)
	must(t, err)
	if !ok || lease.MachineID != static.ID {
		t.Fatalf("static Node lease %#v", lease)
	}
	plan, err = r.BuildReconcilePlan(ctx, lease, 0, now.Add(4*time.Second))
	must(t, err)
	node, err := r.Register(ctx, plan.EnrollmentToken, "static-node", fleetReport("static-1"), now.Add(4*time.Second))
	must(t, err)
	if node.MachineID != static.ID {
		t.Fatalf("targeted enrollment created %s instead of %s", node.MachineID, static.ID)
	}
}
