package app

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/api/controlhttp"
	"github.com/ai-builder/controller/internal/capabilities/resources"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control/fleet"
)

func (a *App) reconcileKubernetes(ctx context.Context, c Config, h *controlhttp.Handler) error {
	repo := a.control.Fleet
	lease, claimed, err := repo.ClaimReconciliation(ctx, c.Now(), 2*time.Minute)
	if err != nil || !claimed {
		return err
	}
	var demand int
	err = a.state.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM aib_cp_sessions WHERE machine_id=$1 AND archived_at IS NULL AND status IN('opening','running','waiting_permission','closing'))
		+(SELECT count(*) FROM aib_cp_workspaces WHERE machine_id=$1 AND NOT deleted AND pending_command_id IS NULL
            AND (status='provisioning' OR needs_rebuild) AND coalesce(record#>>'{workspace,error}','')='')
        +(SELECT count(*) FROM aib_script_runs WHERE (machine_id=$1 OR requested_machine=$1) AND status IN('queued','starting','running'))`, lease.MachineID).Scan(&demand)
	if err != nil {
		return err
	}
	plan, err := repo.BuildReconcilePlan(ctx, lease, demand, c.Now())
	if err != nil {
		return err
	}

	bounded, cancel := context.WithTimeout(ctx, 65*time.Second)
	defer cancel()
	var outcome fleet.ReconcileOutcome
	m := plan.Machine
	var errTask error
	next := 10 * time.Second
	if cfg := m.K8sNodeConfig; cfg != nil {
		slug := strings.ReplaceAll(strings.TrimPrefix(strings.ToLower(m.ID), "machine_"), "_", "-")
		name := "aib-node-" + strings.Trim(slug[:min(42, len(slug))], "-")
		spec := &controlhttp.RemoteClusterNodeSpec{MachineID: m.ID, WorkloadName: name, Namespace: cfg.Namespace, Image: cfg.Image, ImagePullPolicy: cfg.ImagePullPolicy, ControllerURL: cfg.ControllerURL,
			MachineName: m.Name, Capacity: cfg.Capacity, EnrollmentToken: plan.EnrollmentToken, StorageClassName: cfg.StorageClassName, StorageSizeGiB: cfg.StorageSizeGiB,
			ConfigGeneration: fmt.Sprintf("gen-%d", plan.Generation), DeleteStorage: plan.DeleteStorage}
		kind := "kubernetes_node_ensure"
		if plan.Remove {
			kind = "kubernetes_node_delete"
		} else {
			spec.Env, errTask = a.clusterEnvironment(m, cfg.ControllerURL, cfg.Env)
		}
		if errTask == nil {
			errTask = repo.VerifyReconciliation(ctx, lease, c.Now())
		}
		if errTask == nil {
			_, errTask = h.RunKubernetesTask(bounded, m.OwnerID, cfg.DeviceResourceID, m.ID, kind, nil, spec)
		}
		phase := "provisioning"
		switch {
		case plan.Remove:
			phase = "revoked"
		case m.Online:
			phase = "ready"
		case errTask != nil:
			phase = "error"
		}
		status := map[string]any{"workloadName": name, "phase": phase, "lastReconciledAt": c.Now(), "relayConnected": errTask == nil}
		if errTask != nil {
			status["lastError"] = errTask.Error()
		} else if plan.Remove || m.Online {
			next = time.Minute
		}
		outcome.Status, _ = json.Marshal(status)
	} else {
		cfg := m.ClusterConfig
		for _, worker := range plan.Reclaim {
			changes, err := a.control.Sessions.ReclaimClusterWorker(ctx, worker.MachineID, c.Now())
			if err != nil {
				errTask = err
				break
			}
			a.control.Publish(changes)
		}
		var env map[string]string
		if errTask == nil && !plan.Remove && len(plan.Workers) > 0 {
			env, errTask = a.clusterEnvironment(m, cfg.ControllerURL, cfg.Env)
		}
		for _, task := range plan.Workers {
			if errTask != nil {
				break
			}
			if errTask = repo.VerifyReconciliation(ctx, lease, c.Now()); errTask != nil {
				break
			}
			workspaceStorage := cfg.WorkspaceStorage
			if workspaceStorage == "emptyDir" {
				workspaceStorage = "platform"
			}
			spec := &controlhttp.RemoteClusterPodSpec{ClusterMachineID: m.ID, WorkerID: task.Worker.WorkerID, PodName: task.Worker.PodName, Namespace: cfg.Namespace, Image: cfg.Image, ImagePullPolicy: cfg.ImagePullPolicy, ControllerURL: cfg.ControllerURL,
				Env: env, EnrollmentToken: task.EnrollmentToken, WorkspaceStorage: workspaceStorage, WorkspaceStorageAccessMode: cfg.WorkspaceStorageAccessMode,
				ExistingPVCName: cfg.ExistingPVCName, StorageClassName: cfg.StorageClassName, StorageSizeGiB: cfg.StorageSizeGiB, SharedWorkspace: cfg.MaxReplicas > 1}
			kind := "kubernetes_cluster_ensure_pod"
			if task.Remove {
				kind = "kubernetes_cluster_delete_pod"
			}
			raw, taskErr := h.RunKubernetesTask(bounded, m.OwnerID, cfg.DeviceResourceID, "", kind, spec, nil)
			if taskErr != nil {
				errTask = taskErr
				break
			}
			if task.Remove {
				var result struct {
					PodStopped bool `json:"podStopped"`
				}
				if err := json.Unmarshal(raw, &result); err != nil || !result.PodStopped {
					errTask = contract.NewProblem(409, "WORKER_EXIT_UNCONFIRMED", "The relay has not confirmed the worker Pod stopped.")
					break
				}
				outcome.RemovedWorkers = append(outcome.RemovedWorkers, task.Worker.WorkerID)
			}
		}
		status := map[string]any{"desiredReplicas": plan.Desired, "lastReconciledAt": c.Now(), "relayConnected": errTask == nil}
		if errTask != nil {
			status["lastError"] = errTask.Error()
		}
		outcome.Status, _ = json.Marshal(status)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	now := c.Now()
	value, err := repo.CompleteReconciliation(ctx, lease, outcome, now.Add(next), now)
	if err != nil {
		return err
	}
	a.control.Publish(value.Changes)
	return a.control.RecoverInstances(ctx, "", now)
}

func (a *App) clusterEnvironment(m fleet.Machine, origin string, values map[string]string) (map[string]string, error) {
	result := make(map[string]string, len(values))
	needed := false
	for _, value := range values {
		if strings.Contains(value, "{{") {
			needed = true
			break
		}
	}
	if !needed {
		return values, nil
	}
	a.resources.Lock()
	variables := a.resources.Current().ConfigVariables[m.OwnerID]
	secrets, err := a.resources.ReadConfigurationSecrets(variables)
	a.resources.Unlock()
	if err != nil {
		return nil, err
	}
	for name, value := range values {
		if !strings.Contains(value, "{{") {
			result[name] = value
			continue
		}
		rendered, err := resources.RenderTemplate("text", []byte(value), variables, secrets, m.ID, origin)
		if err != nil || len(rendered) > 4096 {
			return nil, contract.NewProblem(422, "UNRESOLVED_CONFIGURATION_VARIABLE", "Cannot resolve the cluster environment variable "+name+".")
		}
		result[name] = string(rendered)
	}
	return result, nil
}
