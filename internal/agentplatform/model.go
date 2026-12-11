// Package agentplatform owns the machines, direct sessions and durable command queue.
package agentplatform

import (
	"encoding/json"
	"time"
)

type Capabilities struct {
	Prompt      bool `json:"prompt"`
	Interrupt   bool `json:"interrupt"`
	Permissions bool `json:"permissions"`
	Resume      bool `json:"resume"`
	Steer       bool `json:"steer"`
	Inspect     bool `json:"inspect,omitempty"`
}

type Harness struct {
	ReadinessRevision uint64       `json:"readinessRevision,omitempty"`
	CatalogRevision   uint64       `json:"catalogRevision,omitempty"`
	ID                string       `json:"id"`
	Name              string       `json:"name"`
	Protocol          string       `json:"protocol"`
	Available         bool         `json:"available"`
	Reason            string       `json:"reason,omitempty"`
	Capabilities      Capabilities `json:"capabilities"`
}

type Machine struct {
	WorkspaceRuntime bool                  `json:"workspaceRuntime,omitempty"`
	GitProxyRuntime  bool                  `json:"gitProxyRuntime,omitempty"`
	Kind             string                `json:"kind,omitempty"`
	ClusterConfig    *ClusterMachineConfig `json:"clusterConfig,omitempty"`
	ClusterStatus    *ClusterMachineStatus `json:"clusterStatus,omitempty"`
	K8sNodeConfig    *K8sNodeConfig        `json:"k8sNodeConfig,omitempty"`
	K8sNodeStatus    *K8sNodeStatus        `json:"k8sNodeStatus,omitempty"`
	WorkspaceProbe   bool                  `json:"workspaceProbe,omitempty"`
	WorktreeIfGit    bool                  `json:"worktreeIfGit,omitempty"`
	ScriptExecution  bool                  `json:"scriptExecution,omitempty"`
	AIBRuntime       bool                  `json:"aibRuntime,omitempty"`
	CloudSkills      bool                  `json:"cloudSkills,omitempty"`
	ControllerURL    string                `json:"controllerUrl,omitempty"`
	RemoteRelay      *RemoteRelayStatus    `json:"remoteRelay,omitempty"`
	NodeStorage      bool                  `json:"nodeStorage,omitempty"`
	Storage          *NodeStorageReport    `json:"storage,omitempty"`
	StorageRelay     *StorageRelayStatus   `json:"storageRelay,omitempty"`
	MachineSettings  bool                  `json:"machineSettings,omitempty"`
	SettingsVersion  int64                 `json:"settingsVersion,omitempty"`
	Resources        *MachineResources     `json:"resources,omitempty"`
	OwnerID          string                `json:"ownerId,omitempty"`
	ID               string                `json:"id"`
	Name             string                `json:"name"`
	Description      string                `json:"description,omitempty"`
	MetadataVersion  int64                 `json:"metadataVersion,omitempty"`
	OS               string                `json:"os"`
	Arch             string                `json:"arch"`
	Version          string                `json:"version"`
	InstanceID       string                `json:"instanceId"`
	Capacity         int                   `json:"capacity"`
	Roots            []string              `json:"roots"`
	Harnesses        []Harness             `json:"harnesses"`
	LastSeen         time.Time             `json:"lastSeen"`
	Online           bool                  `json:"online"`
	Revoked          bool                  `json:"revoked"`
	ResourceSync     bool                  `json:"resourceSync,omitempty"`
	AccountSync      bool                  `json:"accountSync,omitempty"`
	SessionConfig    bool                  `json:"sessionConfig,omitempty"`
	CatalogProbe     bool                  `json:"catalogProbe,omitempty"`

	NodeChannel         string `json:"nodeChannel,omitempty"`
	NodeCommit          string `json:"nodeCommit,omitempty"`
	BuildTime           string `json:"buildTime,omitempty"`
	SelfUpdateMode      string `json:"selfUpdateMode,omitempty"`
	SelfUpdate          bool   `json:"selfUpdate"`
	SignedSelfUpdate    bool   `json:"signedSelfUpdate,omitempty"`
	UpdateStatus        string `json:"updateStatus"`
	UpdateTargetVersion string `json:"updateTargetVersion,omitempty"`
	UpdateError         string `json:"updateError,omitempty"`
}

type Session struct {
	WorkspaceID          string            `json:"workspaceId,omitempty"`
	WorkspaceName        string            `json:"workspaceName,omitempty"`
	WorkspaceKind        string            `json:"workspaceKind,omitempty"`
	WorkspaceOriginPath  string            `json:"workspaceOriginPath,omitempty"`
	WorkspaceBranch      string            `json:"workspaceBranch,omitempty"`
	ResidentScope        string            `json:"residentScope,omitempty"`
	CaseID               string            `json:"caseId,omitempty"`
	CaseAttempt          int               `json:"caseAttempt,omitempty"`
	CaseRole             string            `json:"caseRole,omitempty"`
	ResidentAgentID      string            `json:"residentAgentId,omitempty"`
	ResidentEpoch        int64             `json:"residentEpoch,omitempty"`
	PlatformArchived     bool              `json:"platformArchived,omitempty"`
	ArchiveUpdatedAt     *time.Time        `json:"archiveUpdatedAt,omitempty"`
	AutoApprove          bool              `json:"autoApprove,omitempty"`
	Worktree             bool              `json:"worktree,omitempty"`
	WorktreeBranch       string            `json:"worktreeBranch,omitempty"`
	ParentSessionID      string            `json:"parentSessionId,omitempty"`
	DelegationDepth      int               `json:"delegationDepth,omitempty"`
	RoutedCrossMachine   bool              `json:"routedCrossMachine,omitempty"`
	HandoffFromSessionID string            `json:"handoffFromSessionId,omitempty"`
	HandoffUpToSequence  int64             `json:"handoffUpToSequence,omitempty"`
	HandoffMode          string            `json:"handoffMode,omitempty"`
	Role                 string            `json:"role,omitempty"`
	QueuedInboxCount     int               `json:"queuedInboxCount,omitempty"`
	CircuitBroken        bool              `json:"circuitBroken,omitempty"`
	OwnerID              string            `json:"ownerId,omitempty"`
	ProjectID            string            `json:"projectId,omitempty"`
	ModelID              string            `json:"modelId,omitempty"`
	ConfigOptions        map[string]string `json:"configOptions,omitempty"`
	ConfigState          string            `json:"configState,omitempty"`
	ID                   string            `json:"id"`
	MachineID            string            `json:"machineId"`
	HarnessID            string            `json:"harnessId"`
	Cwd                  string            `json:"cwd"`
	Title                string            `json:"title"`
	Status               string            `json:"status"`
	NativeSessionID      string            `json:"nativeSessionId,omitempty"`
	Capabilities         Capabilities      `json:"capabilities"`
	CreatedAt            time.Time         `json:"createdAt"`
	UpdatedAt            time.Time         `json:"updatedAt"`
	ArchivedAt           *time.Time        `json:"archivedAt,omitempty"`
	Error                string            `json:"error,omitempty"`

	ContextUsage *SessionContextUsage `json:"contextUsage,omitempty"`
}

type SessionContextUsage struct {
	UsedTokens    int64     `json:"usedTokens"`
	ContextWindow int64     `json:"contextWindow,omitempty"`
	InputTokens   int64     `json:"inputTokens,omitempty"`
	CachedTokens  int64     `json:"cachedTokens,omitempty"`
	OutputTokens  int64     `json:"outputTokens,omitempty"`
	TotalTokens   int64     `json:"totalTokens,omitempty"`
	UpdatedAt     time.Time `json:"updatedAt"`
}

type Command struct {
	ID        string         `json:"id"`
	MachineID string         `json:"machineId"`
	SessionID string         `json:"sessionId"`
	Type      string         `json:"type"`
	Payload   map[string]any `json:"payload"`
	CreatedAt time.Time      `json:"createdAt"`
}

type IncomingEvent struct {
	EventID   string         `json:"eventId"`
	Type      string         `json:"type"`
	Text      string         `json:"text,omitempty"`
	Data      map[string]any `json:"data,omitempty"`
	CreatedAt string         `json:"createdAt,omitempty"`
}

type Event struct {
	IncomingEvent
	Sequence  int64  `json:"sequence"`
	SessionID string `json:"sessionId"`
}

type machineRecord struct {
	FailedNodeUpdates      map[string]bool                    `json:"failedNodeUpdates,omitempty"`
	K8sNodeTokenCipher     []byte                             `json:"k8sNodeTokenCipher,omitempty"`
	K8sNodeEnrollmentHash  string                             `json:"k8sNodeEnrollmentHash,omitempty"`
	K8sNodeNeedsReconcile  bool                               `json:"k8sNodeNeedsReconcile,omitempty"`
	K8sNodeDeleteStorage   bool                               `json:"k8sNodeDeleteStorage,omitempty"`
	K8sNodeWorkloadDeleted bool                               `json:"k8sNodeWorkloadDeleted,omitempty"`
	PodDeleted             bool                               `json:"podDeleted,omitempty"`
	WorkerCreatedAt        time.Time                          `json:"workerCreatedAt,omitempty"`
	HiddenClusterID        string                             `json:"hiddenClusterId,omitempty"`
	WorkerID               string                             `json:"workerId,omitempty"`
	PodName                string                             `json:"podName,omitempty"`
	Draining               bool                               `json:"draining,omitempty"`
	RotateOut              bool                               `json:"rotateOut,omitempty"`
	RotateReclaimAfter     *time.Time                         `json:"rotateReclaimAfter,omitempty"`
	LastActiveAt           time.Time                          `json:"lastActiveAt,omitempty"`
	ClusterProvisioning    map[string]*clusterWorkerProvision `json:"clusterProvisioning,omitempty"`
	CatalogWarmupUntil     *time.Time                         `json:"catalogWarmupUntil,omitempty"`
	CatalogEpochs          map[string]uint64                  `json:"catalogEpochs,omitempty"`
	CatalogProbeLease      *catalogProbeLease                 `json:"catalogProbeLease,omitempty"`
	Machine                Machine                            `json:"machine"`
	TokenHash              string                             `json:"tokenHash"`
}

type sessionRecord struct {
	CaseAgentID               string                           `json:"caseAgentId,omitempty"`
	CasePhase                 string                           `json:"casePhase,omitempty"`
	CaseProtocol              string                           `json:"caseProtocol,omitempty"`
	CaseGitRef                string                           `json:"caseGitRef,omitempty"`
	KeepCaseBranch            bool                             `json:"keepCaseBranch,omitempty"`
	CaseBaseCommit            string                           `json:"caseBaseCommit,omitempty"`
	ExplicitWorkspace         bool                             `json:"explicitWorkspace,omitempty"`
	FailureReported           bool                             `json:"failureReported,omitempty"`
	WorktreeIfGit             bool                             `json:"worktreeIfGit,omitempty"`
	ResidentRoleKind          string                           `json:"residentRoleKind,omitempty"`
	TaskKey                   string                           `json:"taskKey,omitempty"`
	ResidentHandoff           string                           `json:"residentHandoff,omitempty"`
	CatalogOpenID             string                           `json:"catalogOpenId,omitempty"`
	CatalogGen                uint64                           `json:"catalogGen,omitempty"`
	LastWorkerMachineID       string                           `json:"lastWorkerMachineId,omitempty"`
	WorkerMachineID           string                           `json:"workerMachineId,omitempty"`
	ClusterRestoreContext     string                           `json:"clusterRestoreContext,omitempty"`
	WaitingClusterWorker      bool                             `json:"waitingClusterWorker,omitempty"`
	NeedsArchiveRestore       bool                             `json:"needsArchiveRestore,omitempty"`
	AllowNativeIDReset        bool                             `json:"allowNativeIdReset,omitempty"`
	PendingClusterMessage     map[string]any                   `json:"pendingClusterMessage,omitempty"`
	PendingClusterResumeID    string                           `json:"pendingClusterResumeId,omitempty"`
	ClusterReclaimCommandID   string                           `json:"clusterReclaimCommandId,omitempty"`
	TurnHadProgress           bool                             `json:"turnHadProgress,omitempty"`
	LastTurnPrompt            *pendingSessionPrompt            `json:"lastTurnPrompt,omitempty"`
	PendingPoolSwitch         *pendingPoolSwitch               `json:"pendingPoolSwitch,omitempty"`
	FailoverAttemptsInTurn    int                              `json:"failoverAttemptsInTurn,omitempty"`
	FailoverHadProgressInTurn bool                             `json:"failoverHadProgressInTurn,omitempty"`
	TurnTriedAccounts         []string                         `json:"turnTriedAccounts,omitempty"`
	EverAutoApproved          bool                             `json:"everAutoApproved,omitempty"`
	UnderlyingStatus          string                           `json:"underlyingStatus,omitempty"`
	WorktreeCleaned           bool                             `json:"worktreeCleaned,omitempty"`
	WorktreeSourceCwd         string                           `json:"worktreeSourceCwd,omitempty"`
	PendingUncommittedPatch   string                           `json:"pendingUncommittedPatch,omitempty"`
	Watches                   []SessionWatch                   `json:"watches,omitempty"`
	HandoffPending            bool                             `json:"handoffPending,omitempty"`
	InboxError                string                           `json:"inboxError,omitempty"`
	Inbox                     []InboxEnvelope                  `json:"inbox,omitempty"`
	AutomationScopes          *[]string                        `json:"automationScopes,omitempty"`
	AutoRootEventID           string                           `json:"autoRootEventId,omitempty"`
	AutoHopCount              int                              `json:"autoHopCount,omitempty"`
	CircuitBroken             bool                             `json:"circuitBroken,omitempty"`
	TurnStarted               bool                             `json:"turnStarted,omitempty"`
	RuntimeTokenHash          string                           `json:"runtimeTokenHash,omitempty"`
	TempDeviceGrants          map[string]string                `json:"tempDeviceGrants,omitempty"`
	IngestReceipts            map[string]ingestReceipt         `json:"ingestReceipts,omitempty"`
	Session                   Session                          `json:"session"`
	Hibernated                bool                             `json:"hibernated,omitempty"`
	InstanceID                string                           `json:"instanceId"`
	PendingPermissions        map[string][]string              `json:"pendingPermissions"`
	PendingPermissionDetails  map[string]PendingPermissionMeta `json:"pendingPermissionDetails,omitempty"`
	MessageOutbox             []SessionMessageOutbox           `json:"messageOutbox,omitempty"`
	Events                    []Event                          `json:"events"`
	EventHashes               map[string]string                `json:"eventHashes"`

	// Transient cold-storage metadata (PG mode only, never serialized to JSON).
	// When eventsLazy is true, archived session events remain in PostgreSQL
	// aib_cp_session_events and are hydrated on demand via ensureSessionEventsLoaded.
	eventsLazy        bool
	lazyEventCount    int
	lazyLastResultSeq int64
}

func (r *sessionRecord) eventCount() int {
	if r == nil {
		return 0
	}
	if r.eventsLazy {
		return r.lazyEventCount
	}
	return len(r.Events)
}

type PermissionOptionMeta struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Kind            string `json:"kind,omitempty"`
	ExternalAllowed bool   `json:"externalAllowed"`
}

type PendingPermissionMeta struct {
	RequestID string                 `json:"requestId"`
	Title     string                 `json:"title"`
	Details   map[string]any         `json:"details,omitempty"`
	Options   []PermissionOptionMeta `json:"options,omitempty"`
	CreatedAt time.Time              `json:"createdAt"`
}

type SessionMessageOutbox struct {
	Severity       string                 `json:"severity,omitempty"`
	RouteKey       string                 `json:"routeKey,omitempty"`
	AnswerText     string                 `json:"answerText,omitempty"`
	InteractionID  string                 `json:"interactionId,omitempty"`
	IdempotencyKey string                 `json:"idempotencyKey,omitempty"`
	Key            string                 `json:"key"`
	Kind           string                 `json:"kind"`
	RequestID      string                 `json:"requestId"`
	Title          string                 `json:"title,omitempty"`
	Details        map[string]any         `json:"details,omitempty"`
	Options        []PermissionOptionMeta `json:"options,omitempty"`
	OptionID       string                 `json:"optionId,omitempty"`
	ActorUserID    string                 `json:"actorUserId,omitempty"`
	Via            string                 `json:"via,omitempty"`
	CommandID      string                 `json:"commandId,omitempty"`
	CreatedAt      time.Time              `json:"createdAt"`
	AllowedScopes  []string               `json:"allowedScopes"`
	RootEventID    string                 `json:"rootEventId,omitempty"`
	CausationID    string                 `json:"causationId,omitempty"`
	HopCount       int                    `json:"hopCount,omitempty"`
}

type commandResult struct {
	OK       bool   `json:"ok"`
	Error    string `json:"error,omitempty"`
	DataHash string `json:"dataHash,omitempty"`
}

type commandRecord struct {
	WorkspaceID          string          `json:"workspaceId,omitempty"`
	WorkspaceParentID    string          `json:"workspaceParentId,omitempty"`
	WorkspaceMachineID   string          `json:"workspaceMachineId,omitempty"`
	WorkspaceDependsOn   string          `json:"workspaceDependsOn,omitempty"`
	WorkspaceResult      json.RawMessage `json:"workspaceResult,omitempty"`
	GitCredentialCipher  []byte          `json:"gitCredentialCipher,omitempty"`
	GitCredentialsCipher []byte          `json:"gitCredentialsCipher,omitempty"`
	RuntimeTokenCipher   []byte          `json:"runtimeTokenCipher,omitempty"`
	ReceiptOnly          bool            `json:"receiptOnly,omitempty"`
	Command              Command         `json:"command"`
	InstanceID           string          `json:"instanceId"`
	Retired              bool            `json:"retired,omitempty"`
	Result               *commandResult  `json:"result,omitempty"`
}

type enrollment struct {
	TargetMachineID  string    `json:"targetMachineId,omitempty"`
	ClusterMachineID string    `json:"clusterMachineId,omitempty"`
	WorkerID         string    `json:"workerId,omitempty"`
	OwnerID          string    `json:"ownerId,omitempty"`
	Name             string    `json:"name"`
	Hash             string    `json:"hash"`
	ExpiresAt        time.Time `json:"expiresAt"`
	Used             bool      `json:"used"`
}

type replay struct {
	OwnerID     string `json:"ownerId,omitempty"`
	RequestHash string `json:"requestHash"`
	Status      int    `json:"status"`
	Response    []byte `json:"response"`
}

type state struct {
	SystemSettings         *SystemSettings                     `json:"systemSettings,omitempty"`
	Workspaces             map[string]*workspaceRecord         `json:"workspaces,omitempty"`
	ResidentAgents         map[string]*ResidentAgentRecord     `json:"residentAgents,omitempty"`
	ResidentMessageChanges []residentMessageChange             `json:"residentMessageChanges,omitempty"`
	CatalogSeq             uint64                              `json:"catalogSeq,omitempty"`
	CatalogRecords         map[string]*catalogRecord           `json:"catalogRecords,omitempty"`
	SessionShares          map[string]*sessionShareRecord      `json:"sessionShares"`
	AccountBindings        map[string]*MachineAccountBinding   `json:"accountBindings,omitempty"`
	AccountSync            map[string]*accountSyncRecord       `json:"accountSync,omitempty"`
	Remote                 *remoteState                        `json:"remote,omitempty"`
	ConfigurationSync      map[string]*configurationSyncRecord `json:"configurationSync,omitempty"`
	MachineSettings        map[string]*machineSettingsRecord   `json:"machineSettings,omitempty"`
	BootstrapUserID        string                              `json:"bootstrapUserId,omitempty"`
	Users                  map[string]*userRecord              `json:"users"`
	AccountSessions        map[string]accountSession           `json:"accountSessions"`
	Projects               map[string]*projectRecord           `json:"projects"`
	Locations              map[string]*ProjectLocation         `json:"locations"`
	Invitations            map[string]*invitationRecord        `json:"invitations"`
	Operations             map[string]*operationRecord         `json:"operations"`
	ResourceSync           map[string]*resourceSyncRecord      `json:"resourceSync,omitempty"`
	Version                int                                 `json:"version"`
	Machines               map[string]*machineRecord           `json:"machines"`
	Sessions               map[string]*sessionRecord           `json:"sessions"`
	Commands               []*commandRecord                    `json:"commands"`
	Enrollments            map[string]*enrollment              `json:"enrollments"`
	Replays                map[string]replay                   `json:"replays"`
}

func emptyState() state {
	return state{Version: 3, SessionShares: map[string]*sessionShareRecord{}, Machines: map[string]*machineRecord{}, Sessions: map[string]*sessionRecord{}, Commands: []*commandRecord{}, Enrollments: map[string]*enrollment{}, Replays: map[string]replay{}, Users: map[string]*userRecord{}, AccountSessions: map[string]accountSession{}, Projects: map[string]*projectRecord{}, Locations: map[string]*ProjectLocation{}, Invitations: map[string]*invitationRecord{}, Operations: map[string]*operationRecord{}}
}

func terminal(status string) bool {
	return status == "closed" || status == "error" || status == "interrupted"
}
