package fleet

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

type ClusterConfig struct {
	DeviceResourceID           string            `json:"deviceResourceId"`
	Namespace                  string            `json:"namespace"`
	Image                      string            `json:"image"`
	ImagePullPolicy            string            `json:"imagePullPolicy,omitempty"`
	ControllerURL              string            `json:"controllerUrl"`
	Env                        map[string]string `json:"env,omitempty"`
	MinReplicas                int               `json:"minReplicas"`
	MaxReplicas                int               `json:"maxReplicas"`
	IdleTTLSeconds             int               `json:"idleTtlSeconds"`
	WorkspaceStorage           string            `json:"workspaceStorage"`
	WorkspaceStorageAccessMode string            `json:"workspaceStorageAccessMode,omitempty"`
	ExistingPVCName            string            `json:"existingPvcName,omitempty"`
	StorageClassName           string            `json:"storageClassName,omitempty"`
	StorageSizeGiB             int               `json:"storageSizeGiB,omitempty"`
	AccountPoolIDs             map[string]string `json:"accountPoolIds,omitempty"`
}

type K8sNodeConfig struct {
	DeviceResourceID string            `json:"deviceResourceId"`
	Namespace        string            `json:"namespace"`
	Image            string            `json:"image"`
	ImagePullPolicy  string            `json:"imagePullPolicy,omitempty"`
	ControllerURL    string            `json:"controllerUrl"`
	Capacity         int               `json:"capacity"`
	StorageClassName string            `json:"storageClassName,omitempty"`
	StorageSizeGiB   int               `json:"storageSizeGiB"`
	Env              map[string]string `json:"env,omitempty"`
	Generation       int64             `json:"generation,omitempty"`
}

type DeviceAuthorization func(ctx context.Context, tx pgx.Tx, owner, deviceID string) error

type ManagedMachine struct {
	ID, Name, Description string
	ExpectedVersion       int64
	Cluster               *ClusterConfig
	Node                  *K8sNodeConfig
	Harnesses             []Harness
}

var dnsLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var envKey = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

func validateKubernetes(device, namespace, image, policy, controller string, env map[string]string) error {
	if !contract.EntityID(device).Valid() || !dnsLabel.MatchString(namespace) || !label(image, 512) || strings.ContainsAny(image, " \t") ||
		policy != "IfNotPresent" && policy != "Always" && policy != "Never" || !origin(controller) || len(env) > 64 {
		return invalid("Invalid Kubernetes device, namespace, image, pull policy or Controller origin.")
	}
	for k, v := range env {
		upper := strings.ToUpper(k)
		if !envKey.MatchString(k) || strings.HasPrefix(upper, "AI_BUILDER_") || strings.HasPrefix(upper, "AIB_") ||
			len(v) > 4096 || strings.ContainsRune(v, 0) {
			return invalid("Invalid or reserved container environment variable.")
		}
		switch upper {
		case "HOME", "PATH", "USER", "LOGNAME", "PWD", "SHLVL", "_", "HOSTNAME", "TERM", "SHELL":
			return invalid("Invalid or reserved container environment variable.")
		}
	}
	return nil
}

func (r *Repository) PutManagedMachine(ctx context.Context, owner string, request ManagedMachine, authorize DeviceAuthorization, now time.Time) (Machine, contract.CommittedChanges, error) {
	if !label(request.Name, 128) || len(request.Description) > 1024 || request.Cluster == nil && request.Node == nil || request.Cluster != nil && request.Node != nil {
		return Machine{}, nil, invalid("Provide a machine name and one Kubernetes configuration.")
	}
	var device, kind string
	if c := request.Cluster; c != nil {
		kind, device = "kubernetes_cluster", c.DeviceResourceID
		if err := validateKubernetes(device, c.Namespace, c.Image, c.ImagePullPolicy, c.ControllerURL, c.Env); err != nil {
			return Machine{}, nil, err
		}
		if c.MinReplicas < 0 || c.MaxReplicas < c.MinReplicas || c.MaxReplicas < 1 || c.MaxReplicas > 64 ||
			c.IdleTTLSeconds < 1 || c.WorkspaceStorage != "platform" && c.WorkspaceStorage != "emptyDir" && c.WorkspaceStorage != "pvc" ||
			c.WorkspaceStorage == "pvc" && c.ExistingPVCName == "" && (c.StorageSizeGiB < 1 || c.StorageSizeGiB > 1024) {
			return Machine{}, nil, invalid("Invalid cluster capacity, idle timeout or storage configuration.")
		}
	} else {
		c := request.Node
		kind, device = "kubernetes_node", c.DeviceResourceID
		if err := validateKubernetes(device, c.Namespace, c.Image, c.ImagePullPolicy, c.ControllerURL, c.Env); err != nil {
			return Machine{}, nil, err
		}
		if c.Capacity < 1 || c.Capacity > 64 || c.StorageSizeGiB < 1 || c.StorageSizeGiB > 1024 {
			return Machine{}, nil, invalid("Invalid Kubernetes Node capacity or storage configuration.")
		}
	}
	var m Machine
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		if err := authorize(ctx, tx, owner, device); err != nil {
			return err
		}
		if request.ID == "" {
			m = Machine{ID: newID("machine_"), OwnerID: owner, Kind: kind, Name: request.Name, Description: request.Description,
				MetadataVersion: 1, UpdateStatus: "idle", ClusterConfig: request.Cluster, K8sNodeConfig: request.Node,
				NodeReport: NodeReport{OS: "linux", Arch: "amd64", Version: "1", Roots: []string{"/workspace"}, Harnesses: request.Harnesses}}
			if len(m.Harnesses) == 0 {
				m.Harnesses = defaultManagedHarnesses()
			}
			m.AIBRuntime, m.CloudSkills, m.WorkspaceRuntime, m.WorkspaceProbe, m.AccountSync, m.ResourceSync, m.SessionConfig = true, true, true, true, true, true, true
			if m.K8sNodeConfig != nil {
				m.Capacity, m.ControllerURL = m.K8sNodeConfig.Capacity, m.K8sNodeConfig.ControllerURL
				c := *m.K8sNodeConfig
				c.Generation = 1
				m.K8sNodeConfig = &c
			} else {
				m.Capacity, m.ControllerURL = m.ClusterConfig.MaxReplicas, m.ClusterConfig.ControllerURL
			}
			if _, err := tx.Exec(ctx, `INSERT INTO aib_cp_machines(id,owner_id,kind,record,updated_at)
                VALUES($1,$2,$3,jsonb_build_object('machine',$4::jsonb),$5)`, m.ID, owner, kind, m, now); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO aib_cp_cluster_reconcile(machine_id,due_at) VALUES($1,$2)`, m.ID, now)
			return err
		}
		var err error
		m, err = readOwner(ctx, tx, owner, request.ID, now, true)
		if err != nil {
			return err
		}
		if m.Kind != kind || m.MetadataVersion != request.ExpectedVersion {
			return conflict("VERSION_CONFLICT", "Managed machine changed.")
		}
		if m.ClusterConfig != nil && (m.ClusterConfig.DeviceResourceID != request.Cluster.DeviceResourceID || m.ClusterConfig.Namespace != request.Cluster.Namespace) {
			var active bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_cluster_workers WHERE cluster_id=$1 AND phase<>'deleted')`, m.ID).Scan(&active); err != nil {
				return err
			}
			if active {
				return conflict("CLUSTER_WORKERS_ACTIVE", "Drain cluster workers before changing the device or namespace.")
			}
		}
		if m.K8sNodeConfig != nil && (m.K8sNodeConfig.DeviceResourceID != request.Node.DeviceResourceID || m.K8sNodeConfig.Namespace != request.Node.Namespace) {
			return conflict("K8S_NODE_TARGET_CHANGED", "Create a new managed Node to change the device or namespace.")
		}
		var generation int64
		err = tx.QueryRow(ctx, `UPDATE aib_cp_cluster_reconcile SET generation=generation+1,lease_id=NULL,lease_until=NULL,due_at=$2
            WHERE machine_id=$1 RETURNING generation`, m.ID, now).Scan(&generation)
		if err != nil {
			return err
		}
		m.Name, m.Description, m.MetadataVersion = request.Name, request.Description, m.MetadataVersion+1
		m.ClusterConfig, m.K8sNodeConfig = request.Cluster, request.Node
		if m.K8sNodeConfig != nil {
			c := *m.K8sNodeConfig
			c.Generation = generation
			m.K8sNodeConfig = &c
			m.ControllerURL = c.ControllerURL
		} else {
			m.Capacity, m.ControllerURL = m.ClusterConfig.MaxReplicas, m.ClusterConfig.ControllerURL
		}
		_, err = tx.Exec(ctx, `UPDATE aib_cp_machines SET version=$2,updated_at=$4,
            record=jsonb_set(record,'{machine}',$3::jsonb-ARRAY['resources','activeSessionIds']) WHERE id=$1`,
			m.ID, m.MetadataVersion, m, now)
		return err
	})
	if err != nil {
		return Machine{}, nil, err
	}
	return m, changes(m.ID, "machine", m.ID), nil
}

type ReconcileLease struct {
	ID         string
	MachineID  string
	Generation int64
	Until      time.Time
}

func (r *Repository) ClaimReconciliation(ctx context.Context, now time.Time, ttl time.Duration) (ReconcileLease, bool, error) {
	if ttl <= 0 {
		return ReconcileLease{}, false, invalid("A reconciliation lease needs a positive duration.")
	}
	lease := ReconcileLease{ID: newID("reconcile_"), Until: now.Add(ttl)}
	err := r.pool.QueryRow(ctx, `WITH available AS (
        SELECT machine_id FROM aib_cp_cluster_reconcile WHERE due_at<=$1
            AND (lease_until IS NULL OR lease_until<=$1) ORDER BY due_at,machine_id LIMIT 1 FOR UPDATE SKIP LOCKED
      ) UPDATE aib_cp_cluster_reconcile c SET lease_id=$2,lease_until=$3
        FROM available a WHERE c.machine_id=a.machine_id RETURNING c.machine_id,c.generation`, now, lease.ID, lease.Until).
		Scan(&lease.MachineID, &lease.Generation)
	if errors.Is(err, pgx.ErrNoRows) {
		return ReconcileLease{}, false, nil
	}
	return lease, err == nil, err
}

func (r *Repository) WakeReconciliation(ctx context.Context, id string, now time.Time) error {
	_, err := pgutil.Executor(ctx, r.pool).Exec(ctx, `UPDATE aib_cp_cluster_reconcile SET due_at=least(due_at,$2) WHERE machine_id=$1`, id, now)
	return err
}

func lockManaged(ctx context.Context, tx pgx.Tx, lease ReconcileLease, now time.Time) (Machine, error) {
	m, err := scanMachine(tx.QueryRow(ctx, `SELECT `+machineColumns+` FROM aib_cp_machines m WHERE m.id=$1 FOR UPDATE OF m`, lease.MachineID), now)
	if err != nil {
		return Machine{}, missingRow(err)
	}
	var id string
	err = tx.QueryRow(ctx, `SELECT machine_id FROM aib_cp_cluster_reconcile WHERE machine_id=$1 AND generation=$2 AND lease_id=$3
        AND lease_until>$4 FOR UPDATE`, m.ID, lease.Generation, lease.ID, now).Scan(&id)
	return m, ackRow(err)
}

type Worker struct {
	WorkerID           string     `json:"workerId"`
	MachineID          string     `json:"machineId,omitempty"`
	PodName            string     `json:"podName"`
	Phase              string     `json:"phase"`
	Online             bool       `json:"online"`
	ActiveSessionCount int        `json:"activeSessionCount,omitempty"`
	CreatedAt          time.Time  `json:"createdAt"`
	LastActiveAt       *time.Time `json:"lastActiveAt,omitempty"`
	UpdatedAt          time.Time  `json:"updatedAt"`
	busy               bool
	liveSession        bool
	enrollmentActive   bool
	generation         int64
	cipher             []byte
}

type WorkerTask struct {
	Worker          Worker
	Remove          bool
	EnrollmentToken string `json:"-"`
}

type ReconcilePlan struct {
	Machine         Machine
	Generation      int64
	Desired         int
	Workers         []WorkerTask
	Reclaim         []Worker
	EnrollmentToken string `json:"-"`
	Remove          bool
	DeleteStorage   bool
}

// BuildReconcilePlan writes provisioning intent before any relay or Kubernetes
// calls. The caller can retry named tasks and later commit the lease outcome.
func (r *Repository) BuildReconcilePlan(ctx context.Context, lease ReconcileLease, demand int, now time.Time) (ReconcilePlan, error) {
	var plan ReconcilePlan
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		m, err := lockManaged(ctx, tx, lease, now)
		if err != nil {
			return err
		}
		plan = ReconcilePlan{Machine: m, Generation: lease.Generation, Remove: m.Revoked}
		if m.Kind == "kubernetes_node" {
			if m.Revoked {
				return tx.QueryRow(ctx, `SELECT coalesce((record->>'deleteK8sStorage')::bool,false) FROM aib_cp_machines WHERE id=$1`, m.ID).Scan(&plan.DeleteStorage)
			}
			token, err := r.k8sEnrollment(ctx, tx, m, now)
			plan.EnrollmentToken = token
			return err
		}
		config := m.ClusterConfig
		if !m.Revoked {
			plan.Desired = max(config.MinReplicas, min(config.MaxReplicas, demand))
		}
		workers, err := clusterWorkers(ctx, tx, m.ID, now)
		if err != nil {
			return err
		}
		active := 0
		for _, w := range workers {
			if w.Phase == "ready" || w.Phase == "provisioning" && w.generation == lease.Generation && w.enrollmentActive {
				active++
			}
		}
		for _, w := range workers {
			switch {
			case w.Phase == "ready" && !w.busy && (m.Revoked || active > plan.Desired && now.Sub(w.UpdatedAt) >= time.Duration(config.IdleTTLSeconds)*time.Second):
				active--
				if err := drainWorker(ctx, tx, m.ID, w.WorkerID, now); err != nil {
					return err
				}
				w.Phase = "draining"
				if w.liveSession && !m.Revoked {
					plan.Reclaim = append(plan.Reclaim, w)
					continue
				}
				plan.Workers = append(plan.Workers, WorkerTask{Worker: w, Remove: true})
			case w.Phase == "draining" && !m.Revoked && (w.busy || w.liveSession):
				if !w.busy {
					plan.Reclaim = append(plan.Reclaim, w)
				}
			case w.Phase == "draining" || w.Phase == "failed" ||
				w.Phase == "provisioning" && (m.Revoked || w.generation != lease.Generation || !w.enrollmentActive):
				if err := drainWorker(ctx, tx, m.ID, w.WorkerID, now); err != nil {
					return err
				}
				w.Phase = "draining"
				plan.Workers = append(plan.Workers, WorkerTask{Worker: w, Remove: true})
			case w.Phase == "provisioning":
				token, err := r.openSecret(m.ID+":"+w.WorkerID, w.cipher)
				if err != nil {
					return err
				}
				plan.Workers = append(plan.Workers, WorkerTask{Worker: w, EnrollmentToken: string(token)})
			}
		}
		for active < plan.Desired {
			task, err := r.provisionWorker(ctx, tx, m, lease.Generation, now)
			if err != nil {
				return err
			}
			plan.Workers = append(plan.Workers, task)
			active++
		}
		return nil
	})
	if err != nil {
		return ReconcilePlan{}, err
	}
	return plan, nil
}

func (r *Repository) ClusterWorkers(ctx context.Context, cluster string, now time.Time) ([]Worker, error) {
	var workers []Worker
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		var err error
		workers, err = clusterWorkers(ctx, tx, cluster, now)
		return err
	})
	// Keep database phases intact for BuildReconcilePlan.
	for i, w := range workers {
		switch {
		case w.Phase == "failed":
			workers[i].Phase = "error"
		case w.Phase == "ready" && w.busy:
			workers[i].Phase = "busy"
		}
	}
	return workers, err
}

func clusterWorkers(ctx context.Context, tx pgx.Tx, cluster string, now time.Time) ([]Worker, error) {
	rows, err := tx.Query(ctx, `SELECT w.worker_id,coalesce(w.machine_id,''),w.pod_name,w.phase,w.generation,
        w.updated_at,m.last_active_at,greatest(w.updated_at,m.last_active_at) AS updated_at,w.enrollment_cipher,
        coalesce(NOT e.used AND e.expires_at>$2,false),
        coalesce(NOT m.revoked AND m.last_seen>=$3,false),
        (SELECT count(*) FROM aib_cp_sessions s WHERE s.worker_machine_id=w.machine_id
            AND s.archived_at IS NULL AND s.status IN ('opening','running','waiting_permission','closing')),
        EXISTS(SELECT 1 FROM aib_cp_commands c WHERE c.machine_id=w.machine_id AND c.result IS NULL AND NOT c.retired),
		EXISTS(SELECT 1 FROM aib_cp_sessions s WHERE s.worker_machine_id=w.machine_id AND s.archived_at IS NULL
			AND s.status NOT IN('closed','error','interrupted') AND NOT coalesce((s.meta->>'hibernated')::boolean,false))
        FROM aib_cp_cluster_workers w LEFT JOIN aib_cp_machines m ON m.id=w.machine_id
        LEFT JOIN aib_cp_enrollments e ON e.token_hash=w.enrollment_hash
        WHERE w.cluster_id=$1 AND w.phase<>'deleted' ORDER BY w.updated_at,w.worker_id`, cluster, now, now.Add(-onlineTTL))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Worker, error) {
		var w Worker
		var pendingCommand bool
		err := row.Scan(&w.WorkerID, &w.MachineID, &w.PodName, &w.Phase, &w.generation,
			&w.CreatedAt, &w.LastActiveAt, &w.UpdatedAt, &w.cipher, &w.enrollmentActive, &w.Online,
			&w.ActiveSessionCount, &pendingCommand, &w.liveSession)
		w.busy = w.ActiveSessionCount > 0 || pendingCommand
		return w, err
	})
}

func (r *Repository) provisionWorker(ctx context.Context, tx pgx.Tx, m Machine, generation int64, now time.Time) (WorkerTask, error) {
	worker := newID("w-")
	pod := "aib-worker-" + worker
	e := Enrollment{Token: newID("enroll_"), ExpiresAt: now.Add(20 * time.Minute)}
	if err := insertEnrollment(ctx, tx, m.OwnerID, m.Name, e, "", m.ID, worker, now); err != nil {
		return WorkerTask{}, err
	}
	_, err := tx.Exec(ctx, `INSERT INTO aib_cp_cluster_workers(cluster_id,worker_id,pod_name,phase,generation,enrollment_hash,enrollment_cipher,updated_at)
        VALUES($1,$2,$3,'provisioning',$4,$5,$6,$7)`, m.ID, worker, pod, generation, hashToken(e.Token), r.sealSecret(m.ID+":"+worker, []byte(e.Token)), now)
	return WorkerTask{Worker: Worker{WorkerID: worker, PodName: pod, Phase: "provisioning", CreatedAt: now, UpdatedAt: now}, EnrollmentToken: e.Token}, err
}

func registerWorker(ctx context.Context, tx pgx.Tx, cluster, worker, machine, hash string, now time.Time) error {
	tag, err := tx.Exec(ctx, `UPDATE aib_cp_cluster_workers w SET machine_id=$3,phase='ready',enrollment_hash=NULL,
        enrollment_cipher=NULL,updated_at=$5 FROM aib_cp_cluster_reconcile c
        WHERE w.cluster_id=$1 AND w.worker_id=$2 AND w.enrollment_hash=$4 AND w.phase='provisioning'
          AND c.machine_id=w.cluster_id AND c.generation=w.generation`, cluster, worker, machine, hash, now)
	if err == nil && tag.RowsAffected() == 0 {
		return conflict("ENROLLMENT_CONFLICT", "This worker enrollment is no longer active.")
	}
	return err
}

func drainWorker(ctx context.Context, tx pgx.Tx, cluster, worker string, now time.Time) error {
	if _, err := tx.Exec(ctx, `UPDATE aib_cp_enrollments SET used=true,updated_at=$3 WHERE cluster_id=$1 AND worker_id=$2 AND NOT used`,
		cluster, worker, now); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE aib_cp_cluster_workers SET phase='draining',enrollment_hash=NULL,enrollment_cipher=NULL,
        updated_at=$3 WHERE cluster_id=$1 AND worker_id=$2`, cluster, worker, now)
	return err
}

func (r *Repository) k8sEnrollment(ctx context.Context, tx pgx.Tx, m Machine, now time.Time) (string, error) {
	if m.InstanceID != "" {
		return "", nil
	}
	var sealed []byte
	err := tx.QueryRow(ctx, `SELECT c.enrollment_cipher FROM aib_cp_cluster_reconcile c JOIN aib_cp_enrollments e
        ON e.token_hash=c.enrollment_hash WHERE c.machine_id=$1 AND NOT e.used AND e.expires_at>$2`, m.ID, now).Scan(&sealed)
	if err == nil {
		token, err := r.openSecret(m.ID, sealed)
		return string(token), err
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	e := Enrollment{Token: newID("enroll_"), ExpiresAt: now.Add(20 * time.Minute)}
	if err := insertEnrollment(ctx, tx, m.OwnerID, m.Name, e, m.ID, "", "", now); err != nil {
		return "", err
	}
	_, err = tx.Exec(ctx, `UPDATE aib_cp_cluster_reconcile SET enrollment_hash=$2,enrollment_cipher=$3 WHERE machine_id=$1`,
		m.ID, hashToken(e.Token), r.sealSecret(m.ID, []byte(e.Token)))
	return e.Token, err
}

type ReconcileOutcome struct {
	Status         json.RawMessage
	RemovedWorkers []string
	FailedWorkers  []string
	Retired        []Instance
	Changes        contract.CommittedChanges
}

func (r *Repository) CompleteReconciliation(ctx context.Context, lease ReconcileLease, outcome ReconcileOutcome, next, now time.Time) (ReconcileOutcome, error) {
	if !jsonObject(outcome.Status, 128<<10) || !next.After(now) {
		return ReconcileOutcome{}, invalid("Invalid reconcile result or next check time.")
	}
	outcome.Retired, outcome.Changes = nil, nil
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		m, err := lockManaged(ctx, tx, lease, now)
		if err != nil {
			return err
		}
		for _, worker := range outcome.FailedWorkers {
			tag, err := tx.Exec(ctx, `UPDATE aib_cp_cluster_workers SET phase='failed',updated_at=$3
                WHERE cluster_id=$1 AND worker_id=$2 AND phase IN ('ready','provisioning')`, m.ID, worker, now)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				return staleACK()
			}
		}
		for _, worker := range outcome.RemovedWorkers {
			var machine string
			err := tx.QueryRow(ctx, `UPDATE aib_cp_cluster_workers SET phase='deleted',updated_at=$3
                WHERE cluster_id=$1 AND worker_id=$2 AND phase='draining' RETURNING coalesce(machine_id,'')`, m.ID, worker, now).Scan(&machine)
			if err != nil {
				return ackRow(err)
			}
			if machine != "" {
				var instance string
				if err := tx.QueryRow(ctx, `UPDATE aib_cp_machines SET revoked=true,token_hash=NULL,updated_at=$2
                    WHERE id=$1 AND cluster_id=$3 RETURNING instance_id`, machine, now, m.ID).Scan(&instance); err != nil {
					return err
				}
				retired := Instance{machine, instance}
				if err := retireInstance(ctx, tx, retired, now); err != nil {
					return err
				}
				outcome.Retired = append(outcome.Retired, retired)
				outcome.Changes = emit(outcome.Changes, machine, "machine", machine)
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE aib_cp_cluster_reconcile SET lease_id=NULL,lease_until=NULL,due_at=$2,status=$3
            WHERE machine_id=$1`, m.ID, next, outcome.Status); err != nil {
			return err
		}
		field := "clusterStatus"
		if m.Kind == "kubernetes_node" {
			field = "k8sNodeStatus"
		}
		_, err = tx.Exec(ctx, `UPDATE aib_cp_machines SET updated_at=$4,
            record=jsonb_set(record,ARRAY['machine',$2],$3::jsonb) WHERE id=$1`, m.ID, field, outcome.Status, now)
		outcome.Changes = emit(outcome.Changes, m.ID, "machine", m.ID)
		return err
	})
	if err != nil {
		return ReconcileOutcome{}, err
	}
	return outcome, nil
}

func defaultManagedHarnesses() []Harness {
	result := make([]Harness, 0, 7)
	for _, id := range []string{"codex", "pi", "claude", "antigravity", "opencode", "copilot", "qwen"} {
		protocol := "acp"
		if id == "codex" {
			protocol = "codex-app-server"
		} else if id == "pi" {
			protocol = "pi-rpc"
		}
		result = append(result, Harness{ID: id, Name: id, Protocol: protocol, Available: true, Capabilities: Capabilities{Prompt: true, Interrupt: true, Permissions: id != "pi", Inspect: true, Resume: id == "codex" || id == "pi"}})
	}
	return result
}

func (r *Repository) SetNodeRemoval(ctx context.Context, owner, id string, deleteStorage bool) error {
	tag, err := pgutil.Executor(ctx, r.pool).Exec(ctx, `UPDATE aib_cp_machines
		SET record=record || jsonb_build_object('deleteK8sStorage',coalesce((record->>'deleteK8sStorage')::bool,false) OR $3)
		WHERE id=$1 AND owner_id=$2 AND kind='kubernetes_node'`, id, owner, deleteStorage)
	if err == nil && tag.RowsAffected() == 0 {
		return missing()
	}
	return err
}

func (r *Repository) VerifyReconciliation(ctx context.Context, lease ReconcileLease, now time.Time) error {
	var id string
	err := r.pool.QueryRow(ctx, `SELECT machine_id FROM aib_cp_cluster_reconcile WHERE machine_id=$1 AND generation=$2 AND lease_id=$3 AND lease_until>$4`,
		lease.MachineID, lease.Generation, lease.ID, now).Scan(&id)
	return ackRow(err)
}

// LockClusterWorker reserves an available capacity-one worker for this transaction.
func (r *Repository) LockClusterWorker(ctx context.Context, tx pgx.Tx, cluster, harness, workspace, nowCwd string, now time.Time) (Machine, error) {
	rows, err := tx.Query(ctx, `SELECT m.id FROM aib_cp_cluster_workers w JOIN aib_cp_machines m ON m.id=w.machine_id
        WHERE w.cluster_id=$1 AND w.phase='ready' AND NOT m.revoked AND m.instance_id<>'' AND m.last_seen>=$4 AND aib_cp_occupied(m.id)=0
        AND ($2='' AND m.record#>>'{machine,workspaceRuntime}'='true' OR EXISTS(
            SELECT 1 FROM jsonb_array_elements(m.record#>'{machine,harnesses}') h WHERE h->>'id'=$2 AND h->>'available'='true'))
        AND NOT EXISTS(SELECT 1 FROM aib_cp_sessions s WHERE s.worker_machine_id=m.id AND s.archived_at IS NULL
            AND s.status NOT IN ('closed','error','interrupted') AND NOT coalesce((s.meta->>'hibernated')::boolean,false))
        AND NOT EXISTS(SELECT 1 FROM aib_cp_commands c
            LEFT JOIN aib_cp_fleet_sync_intents i ON i.id=c.id
            LEFT JOIN aib_cp_operations o ON o.command_id=c.id
            WHERE c.machine_id=m.id AND c.instance_id=m.instance_id AND NOT c.retired AND c.result IS NULL
                AND (i.id IS NULL OR i.status='pending' AND i.expires_at>$5)
                AND (o.id IS NULL OR o.status='pending' AND coalesce(o.expires_at>$5,true)))
        AND NOT EXISTS(WITH RECURSIVE lineage(id,parent_workspace_id,worker_machine_id) AS (
            SELECT id,parent_workspace_id,worker_machine_id FROM aib_cp_workspaces WHERE id=$3
            UNION SELECT x.id,x.parent_workspace_id,x.worker_machine_id FROM aib_cp_workspaces x JOIN lineage l ON x.id=l.parent_workspace_id
        ) SELECT 1 FROM lineage l WHERE l.worker_machine_id IS NOT NULL AND l.worker_machine_id<>m.id
            AND EXISTS(SELECT 1 FROM aib_cp_machines c WHERE c.id=$1 AND c.record#>>'{machine,clusterConfig,workspaceStorage}'<>'pvc'))
        ORDER BY w.updated_at,m.id FOR UPDATE OF w,m SKIP LOCKED`, cluster, harness, workspace, now.Add(-onlineTTL), now)
	if err != nil {
		return Machine{}, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return Machine{}, err
	}
	for _, id := range ids {
		m, err := scanMachine(tx.QueryRow(ctx, `SELECT `+machineColumns+` FROM aib_cp_machines m WHERE m.id=$1`, id), now)
		if err != nil {
			return Machine{}, err
		}
		if !m.Online {
			continue
		}
		for _, root := range m.Roots {
			if contract.MachinePathWithin(nowCwd, root, m.OS == "windows") {
				return m, nil
			}
		}
	}
	return Machine{}, nil
}
