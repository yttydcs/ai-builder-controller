package agentplatform

import (
	"encoding/json"
	"time"
)

const remoteProtocolVersion = 1
const remoteMessageLimit = 4 << 20
const remoteResultLimit = 2 << 20
const remoteRingLimit = 256 << 10
const remoteMaxSessions = 16

type RemoteRelayStatus struct {
	Connected       bool `json:"connected"`
	ProtocolVersion int  `json:"protocolVersion"`
}
type RemoteSettings struct {
	DeviceID              string `json:"deviceId"`
	Version               int64  `json:"version"`
	ExecutorMachineID     string `json:"executorMachineId,omitempty"`
	SSHHostKeyFingerprint string `json:"sshHostKeyFingerprint,omitempty"`
}
type RemotePodTarget struct {
	Namespace string `json:"namespace"`
	PodName   string `json:"podName"`
	PodUID    string `json:"podUid"`
	Container string `json:"container"`
}
type RemoteWorkloadTarget struct {
	Kind            string `json:"kind"`
	Namespace       string `json:"namespace"`
	Name            string `json:"name"`
	UID             string `json:"uid"`
	ResourceVersion string `json:"resourceVersion,omitempty"`
}
type RemoteLogOptions struct {
	TailLines  *int64 `json:"tailLines,omitempty"`
	Follow     bool   `json:"follow,omitempty"`
	Timestamps bool   `json:"timestamps,omitempty"`
}
type RemoteCredential struct {
	Type   string `json:"type"`
	Secret string `json:"secret"`
}

// RemoteGrant and its containing messages are in-memory transport objects only.
// They must never be included in state, command receipts or generic events.
type RemoteGrant struct {
	Endpoint              string           `json:"endpoint"`
	Username              string           `json:"username,omitempty"`
	Context               string           `json:"context,omitempty"`
	Credential            RemoteCredential `json:"credential"`
	SSHHostKeyFingerprint string           `json:"sshHostKeyFingerprint,omitempty"`
}
type RemoteOpen struct {
	RemoteGrant
	Namespace string            `json:"namespace,omitempty"`
	Kind      string            `json:"kind"`
	Cols      int               `json:"cols,omitempty"`
	Rows      int               `json:"rows,omitempty"`
	Target    *RemotePodTarget  `json:"target,omitempty"`
	Command   []string          `json:"command,omitempty"`
	Logs      *RemoteLogOptions `json:"logs,omitempty"`
}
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

type RemoteRequest struct {
	ClusterPod  *RemoteClusterPodSpec  `json:"clusterPod,omitempty"`
	ClusterNode *RemoteClusterNodeSpec `json:"clusterNode,omitempty"`
	RemoteGrant
	Command            string                `json:"command,omitempty"`
	Argv               []string              `json:"argv,omitempty"`
	Pod                *RemotePodTarget      `json:"pod,omitempty"`
	Logs               *RemoteLogOptions     `json:"logs,omitempty"`
	Method             string                `json:"method,omitempty"`
	Path               string                `json:"path,omitempty"`
	Body               string                `json:"body,omitempty"`
	TimeoutSeconds     int                   `json:"timeoutSeconds,omitempty"`
	Kind               string                `json:"kind"`
	Action             string                `json:"action,omitempty"`
	Namespace          string                `json:"namespace,omitempty"`
	Target             *RemoteWorkloadTarget `json:"target,omitempty"`
	Replicas           *int32                `json:"replicas,omitempty"`
	ConfirmScaleToZero bool                  `json:"confirmScaleToZero,omitempty"`
	Limit              int                   `json:"limit,omitempty"`
	ContinueToken      string                `json:"continueToken,omitempty"`
	RestartAt          string                `json:"restartAt,omitempty"`
}
type RemoteHostKeyChallenge struct {
	ID                  string    `json:"id"`
	Fingerprint         string    `json:"fingerprint"`
	PreviousFingerprint string    `json:"previousFingerprint,omitempty"`
	Host                string    `json:"host"`
	Port                int       `json:"port"`
	ExpiresAt           time.Time `json:"expiresAt"`
}
type RemoteSession struct {
	ID                string                  `json:"id"`
	DeviceID          string                  `json:"deviceId"`
	DeviceName        string                  `json:"deviceName"`
	Kind              string                  `json:"kind"`
	ExecutorMachineID string                  `json:"executorMachineId"`
	InstanceID        string                  `json:"instanceId"`
	Epoch             int64                   `json:"epoch"`
	Title             string                  `json:"title"`
	Status            string                  `json:"status"`
	CreatedAt         time.Time               `json:"createdAt"`
	UpdatedAt         time.Time               `json:"updatedAt"`
	Target            *RemotePodTarget        `json:"target,omitempty"`
	Error             string                  `json:"error,omitempty"`
	ErrorCode         string                  `json:"errorCode,omitempty"`
	HostKeyChallenge  *RemoteHostKeyChallenge `json:"hostKeyChallenge,omitempty"`
}
type RemoteOperation struct {
	ID               string                  `json:"id"`
	DeviceID         string                  `json:"deviceId"`
	Kind             string                  `json:"kind"`
	Status           string                  `json:"status"`
	CreatedAt        time.Time               `json:"createdAt"`
	UpdatedAt        time.Time               `json:"updatedAt"`
	Result           json.RawMessage         `json:"result,omitempty"`
	Error            string                  `json:"error,omitempty"`
	ErrorCode        string                  `json:"errorCode,omitempty"`
	HostKeyChallenge *RemoteHostKeyChallenge `json:"hostKeyChallenge,omitempty"`
}
type RemoteSessionState struct {
	Status string `json:"status"`
}
type RemoteEnvelope struct {
	Type             string                  `json:"type"`
	ProtocolVersion  int                     `json:"protocolVersion,omitempty"`
	InstanceID       string                  `json:"instanceId,omitempty"`
	SessionID        string                  `json:"sessionId,omitempty"`
	Epoch            int64                   `json:"epoch,omitempty"`
	OperationID      string                  `json:"operationId,omitempty"`
	Data             string                  `json:"data,omitempty"`
	Sequence         int64                   `json:"sequence,omitempty"`
	Cols             int                     `json:"cols,omitempty"`
	Rows             int                     `json:"rows,omitempty"`
	Open             *RemoteOpen             `json:"open,omitempty"`
	Request          *RemoteRequest          `json:"request,omitempty"`
	Session          *RemoteSessionState     `json:"session,omitempty"`
	Result           json.RawMessage         `json:"result,omitempty"`
	ErrorCode        string                  `json:"errorCode,omitempty"`
	Message          string                  `json:"message,omitempty"`
	HostKeyChallenge *RemoteHostKeyChallenge `json:"hostKeyChallenge,omitempty"`
	ExitCode         *int                    `json:"exitCode,omitempty"`
}
type RemoteObject struct {
	Name            string `json:"name"`
	Namespace       string `json:"namespace,omitempty"`
	UID             string `json:"uid"`
	ResourceVersion string `json:"resourceVersion"`
}
type RemoteWorkload struct {
	RemoteObject
	Kind              string `json:"kind"`
	DesiredReplicas   int32  `json:"desiredReplicas"`
	ReadyReplicas     int32  `json:"readyReplicas"`
	AvailableReplicas int32  `json:"availableReplicas"`
}
type RemoteOwnerReference struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	UID  string `json:"uid"`
}
type RemoteContainer struct {
	Name         string `json:"name"`
	Image        string `json:"image,omitempty"`
	Ready        bool   `json:"ready"`
	State        string `json:"state"`
	Reason       string `json:"reason,omitempty"`
	RestartCount int32  `json:"restartCount"`
}
type RemotePod struct {
	RemoteObject
	Phase           string                 `json:"phase"`
	Owners          []RemoteOwnerReference `json:"owners,omitempty"`
	ReadyContainers int                    `json:"readyContainers"`
	TotalContainers int                    `json:"totalContainers"`
	RestartCount    int32                  `json:"restartCount"`
	Containers      []RemoteContainer      `json:"containers"`
}
type RemoteServicePort struct {
	Name       string `json:"name,omitempty"`
	Port       int32  `json:"port"`
	Protocol   string `json:"protocol"`
	TargetPort string `json:"targetPort,omitempty"`
}
type RemoteService struct {
	RemoteObject
	Type      string              `json:"type"`
	ClusterIP string              `json:"clusterIP,omitempty"`
	Ports     []RemoteServicePort `json:"ports,omitempty"`
}
type RemoteNode struct {
	RemoteObject
	Ready          *bool    `json:"ready,omitempty"`
	Roles          []string `json:"roles,omitempty"`
	KubeletVersion string   `json:"kubeletVersion,omitempty"`
	OSImage        string   `json:"osImage,omitempty"`
}
type RemoteCounts struct {
	Pods              int `json:"pods"`
	Workloads         int `json:"workloads"`
	TotalContainers   int `json:"totalContainers"`
	RunningContainers int `json:"runningContainers"`
	ReadyContainers   int `json:"readyContainers"`
}
type RemoteQueryResult struct {
	SampledAt    time.Time        `json:"sampledAt"`
	Partial      bool             `json:"partial"`
	NextContinue string           `json:"nextContinue,omitempty"`
	Namespaces   []RemoteObject   `json:"namespaces,omitempty"`
	Workloads    []RemoteWorkload `json:"workloads,omitempty"`
	Pods         []RemotePod      `json:"pods,omitempty"`
	Services     []RemoteService  `json:"services,omitempty"`
	Nodes        []RemoteNode     `json:"nodes,omitempty"`
	Counts       *RemoteCounts    `json:"counts,omitempty"`
}
type RemoteActionResult struct {
	Accepted bool                 `json:"accepted"`
	Target   RemoteWorkloadTarget `json:"target"`
	Replicas *int32               `json:"replicas,omitempty"`
}

type remoteSnapshot struct {
	RelayGeneration   string `json:"relayGeneration"`
	OwnerID           string `json:"ownerId"`
	DeviceID          string `json:"deviceId"`
	DeviceVersion     int    `json:"deviceVersion"`
	CredentialID      string `json:"credentialId"`
	CredentialVersion int    `json:"credentialVersion"`
	MachineID         string `json:"machineId"`
	InstanceID        string `json:"instanceId"`
}
type remoteSessionRecord struct {
	ReplayKey string         `json:"replayKey,omitempty"`
	DeletedAt *time.Time     `json:"deletedAt,omitempty"`
	Session   RemoteSession  `json:"session"`
	Snapshot  remoteSnapshot `json:"snapshot"`
}

type RemoteSessionDeletion struct {
	ID        string    `json:"id"`
	Epoch     int64     `json:"epoch"`
	DeletedAt time.Time `json:"deletedAt"`
}
type remoteOperationRecord struct {
	ReplayKey string                `json:"replayKey,omitempty"`
	Replicas  *int32                `json:"replicas,omitempty"`
	Namespace string                `json:"namespace,omitempty"`
	Operation RemoteOperation       `json:"operation"`
	Snapshot  remoteSnapshot        `json:"snapshot"`
	ExpiresAt time.Time             `json:"expiresAt"`
	Target    *RemoteWorkloadTarget `json:"target,omitempty"`
}
type remoteState struct {
	Settings   map[string]RemoteSettings         `json:"settings"`
	Sessions   map[string]*remoteSessionRecord   `json:"sessions"`
	Operations map[string]*remoteOperationRecord `json:"operations"`
}
