package controlhttp

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/control/remote"
	"github.com/ai-builder/controller/internal/pgutil"
)

type RemoteClusterPodSpec struct {
	ClusterMachineID           string            `json:"clusterMachineId"`
	WorkerID                   string            `json:"workerId"`
	PodName                    string            `json:"podName"`
	Namespace                  string            `json:"namespace"`
	Image                      string            `json:"image,omitempty"`
	ImagePullPolicy            string            `json:"imagePullPolicy,omitempty"`
	ControllerURL              string            `json:"controllerUrl,omitempty"`
	Env                        map[string]string `json:"env,omitempty"`
	EnrollmentToken            string            `json:"enrollmentToken,omitempty"`
	WorkspaceStorage           string            `json:"workspaceStorage,omitempty"`
	StorageClassName           string            `json:"storageClassName,omitempty"`
	StorageSizeGiB             int               `json:"storageSizeGiB,omitempty"`
	WorkspaceStorageAccessMode string            `json:"workspaceStorageAccessMode,omitempty"`
	ExistingPVCName            string            `json:"existingPvcName,omitempty"`
	SharedWorkspace            bool              `json:"sharedWorkspace,omitempty"`
}

type RemoteClusterNodeSpec struct {
	MachineID        string            `json:"machineId"`
	WorkloadName     string            `json:"workloadName"`
	Namespace        string            `json:"namespace"`
	Image            string            `json:"image,omitempty"`
	ImagePullPolicy  string            `json:"imagePullPolicy,omitempty"`
	ControllerURL    string            `json:"controllerUrl,omitempty"`
	MachineName      string            `json:"machineName,omitempty"`
	Capacity         int               `json:"capacity,omitempty"`
	EnrollmentToken  string            `json:"enrollmentToken,omitempty"`
	StorageClassName string            `json:"storageClassName,omitempty"`
	StorageSizeGiB   int               `json:"storageSizeGiB,omitempty"`
	Env              map[string]string `json:"env,omitempty"`
	ConfigGeneration string            `json:"configGeneration,omitempty"`
	DeleteStorage    bool              `json:"deleteStorage,omitempty"`
}

type remoteRequest struct {
	Command        string                 `json:"command,omitempty"`
	Argv           []string               `json:"argv,omitempty"`
	Pod            *remote.PodTarget      `json:"pod,omitempty"`
	Logs           *remoteLogOptions      `json:"logs,omitempty"`
	Method         string                 `json:"method,omitempty"`
	Path           string                 `json:"path,omitempty"`
	Body           string                 `json:"body,omitempty"`
	TimeoutSeconds int                    `json:"timeoutSeconds,omitempty"`
	ClusterPod     *RemoteClusterPodSpec  `json:"clusterPod,omitempty"`
	ClusterNode    *RemoteClusterNodeSpec `json:"clusterNode,omitempty"`
	remoteGrant
	Kind               string                 `json:"kind"`
	Action             string                 `json:"action,omitempty"`
	Namespace          string                 `json:"namespace,omitempty"`
	Target             *remote.WorkloadTarget `json:"target,omitempty"`
	Replicas           *int32                 `json:"replicas,omitempty"`
	ConfirmScaleToZero bool                   `json:"confirmScaleToZero,omitempty"`
	Limit              int                    `json:"limit,omitempty"`
	ContinueToken      string                 `json:"continueToken,omitempty"`
	RestartAt          string                 `json:"restartAt,omitempty"`
}

type remoteOperationInput struct {
	ExpectedDeviceVersion   int                    `json:"expectedDeviceVersion"`
	ExpectedSettingsVersion *int64                 `json:"expectedSettingsVersion"`
	ExecutorMachineID       string                 `json:"executorMachineId"`
	ExpectedInstanceID      string                 `json:"expectedInstanceId"`
	Kind                    string                 `json:"kind"`
	Action                  string                 `json:"action"`
	Namespace               string                 `json:"namespace"`
	Target                  *remote.WorkloadTarget `json:"target"`
	Replicas                *int32                 `json:"replicas"`
	ConfirmScaleToZero      bool                   `json:"confirmScaleToZero"`
	Limit                   int                    `json:"limit"`
	ContinueToken           string                 `json:"continueToken"`
}

func (h *Handler) remoteOperation(write bool) Endpoint {
	return func(r *http.Request, a Actor, raw []byte) (int, any, error) {
		var input remoteOperationInput
		if err := decode(raw, &input); err != nil {
			return 0, nil, err
		}
		ctx, id, user := r.Context(), r.PathValue("id"), a.Principal.UserID
		p, err := h.Remote.Inventory(ctx, user, id, true)
		if err != nil {
			return 0, nil, err
		}
		settings, err := h.Remote.Repository.Settings(ctx, user, id)
		if err != nil {
			return 0, nil, err
		}
		if input.ExpectedDeviceVersion != p.DeviceVersion || input.ExpectedSettingsVersion == nil || *input.ExpectedSettingsVersion != settings.Version {
			return 0, nil, problem(409, "RESOURCE_CHANGED", "Reload the connection profile and relay settings.")
		}
		if p.Type != "kubernetes" {
			return 0, nil, invalid("Select a Kubernetes connection profile.")
		}
		if err := input.validate(write, p.Namespace); err != nil {
			return 0, nil, err
		}
		relay := h.Remote.peer(input.ExecutorMachineID)
		if relay == nil || relay.relay.InstanceID != input.ExpectedInstanceID || relay.owner != user {
			return 0, nil, problem(409, "RELAY_OFFLINE", "The authorized executor relay is offline.")
		}
		now := h.now()
		request := remoteRequest{Kind: input.Kind, Action: input.Action, Namespace: input.Namespace, Target: input.Target, Replicas: input.Replicas, ConfirmScaleToZero: input.ConfirmScaleToZero,
			Limit: input.Limit, ContinueToken: input.ContinueToken, remoteGrant: remoteGrant{Endpoint: p.Endpoint, Username: p.Username, Context: p.Context, Credential: remoteCredential{Type: p.CredentialType, Secret: p.Secret}}}
		if write {
			request.Kind = "action"
			if input.Action == "restart" {
				request.RestartAt = now.Format(time.RFC3339Nano)
			}
		}
		kind := input.Kind
		if write {
			kind = input.Action
		}
		op, err := h.Remote.Broker.OpenOperation(ctx, newID("remoteop_"), remote.Snapshot{
			OwnerID: user, DeviceID: id, DeviceVersion: p.DeviceVersion, CredentialID: p.CredentialID, CredentialVersion: p.CredentialVersion,
			MachineID: relay.relay.MachineID, InstanceID: relay.relay.InstanceID, RelayGeneration: relay.relay.Generation,
		}, settings.Version, remote.OperationInput{Kind: kind, Target: input.Target, Replicas: input.Replicas, Namespace: input.Namespace}, now, now.Add(45*time.Second))
		if err != nil {
			return 0, nil, err
		}
		pgutil.AfterCommit(ctx, func() { relay.send(relayFrame{Type: "run_operation", OperationID: op.ID, Request: &request}) })
		return 202, map[string]any{"operation": op}, nil
	}
}

func (in *remoteOperationInput) validate(write bool, namespace string) error {
	t := in.Target
	if t != nil && (!remoteDNS(t.Name, 253) || !remoteDNS(t.Namespace, 63) || t.UID == "" || len(t.UID) > 128 || strings.ContainsAny(t.UID, "/ \\\r\n") ||
		len(t.ResourceVersion) > 128 || namespace != "" && namespace != t.Namespace) {
		return invalid("Select an exact workload within the connection profile scope.")
	}
	if write {
		if t == nil || t.ResourceVersion == "" || in.Kind != "" || in.Namespace != "" || in.Limit != 0 || in.ContinueToken != "" ||
			t.Kind != "Deployment" && t.Kind != "StatefulSet" && t.Kind != "DaemonSet" {
			return invalid("Select an exact supported workload UID and resourceVersion.")
		}
		if in.Action == "restart" && in.Replicas == nil && !in.ConfirmScaleToZero {
			return nil
		}
		if in.Action == "scale" && t.Kind != "DaemonSet" && in.Replicas != nil && *in.Replicas >= 0 && *in.Replicas <= 1000 && (*in.Replicas > 0 || in.ConfirmScaleToZero) {
			return nil
		}
		return invalid("Choose restart or scale. Scaling to zero requires explicit confirmation.")
	}
	switch in.Kind {
	case "overview", "namespaces", "workloads", "pods", "services", "nodes":
	default:
		return invalid("Choose a supported typed Kubernetes query.")
	}
	if in.Action != "" || in.Replicas != nil || in.ConfirmScaleToZero || in.Limit < 0 || in.Limit > 200 || len(in.ContinueToken) > 8192 ||
		in.Namespace != "" && !remoteDNS(in.Namespace, 63) || t != nil && (in.Kind != "pods" || in.Namespace != "" && in.Namespace != t.Namespace) {
		return invalid("Invalid Kubernetes query options.")
	}
	if namespace != "" {
		if in.Namespace != "" && in.Namespace != namespace || in.Kind == "namespaces" || in.Kind == "nodes" || in.Kind == "overview" {
			return problem(403, "FORBIDDEN", "This profile only permits queries within its namespace.")
		}
		in.Namespace = namespace
	}
	if in.Limit == 0 {
		in.Limit = 100
	}
	return nil
}

func (h *Handler) remoteOperationResult(p *relayPeer, frame relayFrame) error {
	now := h.now()
	op, err := h.Remote.Repository.Operation(p.ctx, p.owner, frame.OperationID, now)
	if err != nil {
		return err
	}
	if op.Snapshot.RelayGeneration != p.relay.Generation || op.Snapshot.InstanceID != p.relay.InstanceID || op.Snapshot.MachineID != p.relay.MachineID {
		return invalid("The operation belongs to a different relay.")
	}
	profile, err := h.Remote.Inventory(p.ctx, p.owner, op.DeviceID, false)
	if err != nil {
		return err
	}
	if profile.DeviceVersion != op.Snapshot.DeviceVersion || profile.CredentialVersion != op.Snapshot.CredentialVersion || profile.CredentialID != op.Snapshot.CredentialID {
		return problem(409, "RESOURCE_CHANGED", "The connection profile changed.")
	}
	update := remote.OperationUpdate{ID: op.ID, OwnerID: p.owner, Relay: p.relay, Epoch: op.Epoch, Version: op.Version, Status: "succeeded"}
	if frame.ErrorCode != "" || frame.ExitCode != nil && *frame.ExitCode != 0 {
		update.Status, update.ErrorCode, update.Error = "failed", "REMOTE_OPERATION_FAILED", "The executor could not complete the remote operation."
	} else {
		var result map[string]json.RawMessage
		if json.Unmarshal(frame.Result, &result) != nil || result == nil || len(frame.Result) > 2<<20 {
			return invalid("An operation result must contain a bounded JSON object.")
		}
		update.Result = frame.Result
	}
	_, err = h.Remote.Broker.FinishOperation(p.ctx, update, now)
	return err
}
