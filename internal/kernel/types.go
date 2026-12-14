package kernel

import (
	"encoding/json"
	"time"
)

type ScopeRef struct {
	Scope string `json:"scope"`
	ID    string `json:"id,omitempty"`
}
type Ref struct {
	ID      string `json:"id"`
	Version int64  `json:"version"`
}
type Preference struct {
	HarnessID     string `json:"harnessId"`
	ModelID       string `json:"modelId"`
	Effort        string `json:"effort,omitempty"`
	AccountPoolID string `json:"accountPoolId,omitempty"`
}
type Settings struct {
	SystemPrompt   string            `json:"systemPrompt"`
	Preferences    []Preference      `json:"preferences"`
	Skills         []Ref             `json:"skills"`
	MCP            []Ref             `json:"mcp"`
	AllowedScripts []Ref             `json:"allowedScripts"`
	Capabilities   map[string]string `json:"capabilities"`
	MachineLabels  []string          `json:"machineLabels"`
	CanWriteCode   bool              `json:"canWriteCode"`
	CanSpawnChild  bool              `json:"canSpawnChild"`
}
type Override struct {
	SystemPrompt   string            `json:"systemPrompt,omitempty"`
	Preferences    *[]Preference     `json:"preferences,omitempty"`
	Skills         *[]Ref            `json:"skills,omitempty"`
	MCP            *[]Ref            `json:"mcp,omitempty"`
	AllowedScripts *[]Ref            `json:"allowedScripts,omitempty"`
	Capabilities   map[string]string `json:"capabilities,omitempty"`
	MachineLabels  *[]string         `json:"machineLabels,omitempty"`
	CanWriteCode   *bool             `json:"canWriteCode,omitempty"`
	CanSpawnChild  *bool             `json:"canSpawnChild,omitempty"`
}
type AgentProfile struct {
	SchemaVersion int      `json:"schemaVersion"`
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Scope         ScopeRef `json:"scope"`
	Defaults      Settings `json:"defaults"`
}
type Check struct {
	Kind   string   `json:"kind"`
	From   string   `json:"from,omitempty"`
	Name   string   `json:"name,omitempty"`
	Op     string   `json:"op,omitempty"`
	Equals *int     `json:"equals,omitempty"`
	Value  *float64 `json:"value,omitempty"`
}
type Node struct {
	MachineLabels  []string          `json:"machineLabels,omitempty"`
	Kind           string            `json:"kind"`
	Mode           string            `json:"mode,omitempty"`
	RunOn          string            `json:"runOn,omitempty"`
	ResourceKey    string            `json:"resourceKey,omitempty"`
	Prompt         string            `json:"prompt,omitempty"`
	TimeoutSeconds int               `json:"timeoutSeconds,omitempty"`
	Profile        *Ref              `json:"profile,omitempty"`
	Script         *Ref              `json:"script,omitempty"`
	Override       *Override         `json:"override,omitempty"`
	Checks         []Check           `json:"checks,omitempty"`
	Next           map[string]string `json:"next"`
}
type Observe struct {
	Seconds      int    `json:"seconds"`
	OnRegression string `json:"onRegression"`
}
type Protocol struct {
	SchemaVersion     int             `json:"schemaVersion"`
	ID                string          `json:"id"`
	Entry             string          `json:"entry"`
	Autonomy          string          `json:"autonomy"`
	MaxLoops          int             `json:"maxLoops"`
	WakeBudgetPerHour int             `json:"wakeBudgetPerHour"`
	JudgePaths        []string        `json:"judgePaths"`
	Observe           Observe         `json:"observe"`
	Nodes             map[string]Node `json:"nodes"`
}
type ProtocolSnapshot struct {
	SeedCount   int                   `json:"seedCount,omitempty"`
	WaitParent  bool                  `json:"waitParent,omitempty"`
	Coordinator bool                  `json:"coordinator,omitempty"`
	Protocol    Protocol              `json:"protocol"`
	Profiles    map[string]Settings   `json:"profiles"`
	Scripts     map[string]ScriptInfo `json:"scripts"`
	Resources   map[string]string     `json:"resources"`
	WorkspaceID string                `json:"workspaceId,omitempty"`
	Repo        string                `json:"repo,omitempty"`
	Code        bool                  `json:"code"`
}
type ScriptInfo struct {
	MachineID  string   `json:"machineId,omitempty"`
	ExecMode   string   `json:"execMode,omitempty"`
	Runtime    string   `json:"runtime,omitempty"`
	Purpose    string   `json:"purpose"`
	JudgePaths []string `json:"judgePaths,omitempty"`
}
type ActorRef struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}
type Actor struct {
	UserID, Via, SessionID                      string
	Runtime                                     bool
	Scope                                       ScopeRef
	Execution                                   *ExecutionRef
	AutomationConfig, ProjectDelegate, Resident bool
}
type Event struct {
	CaseID         string          `json:"caseId"`
	Seq            int64           `json:"seq"`
	Attempt        int64           `json:"attempt"`
	LeaseEpoch     *int64          `json:"leaseEpoch,omitempty"`
	Type           string          `json:"type"`
	IdempotencyKey string          `json:"idempotencyKey"`
	PayloadHash    string          `json:"payloadHash"`
	Actor          ActorRef        `json:"actor"`
	Payload        json.RawMessage `json:"payload"`
	RecordedAt     time.Time       `json:"recordedAt"`
}
type DecisionInput struct {
	PacketID    string `json:"packetId"`
	ExpectedSeq int64  `json:"expectedSeq"`
	OptionID    string `json:"optionId"`
	Comment     string `json:"comment,omitempty"`
}
type ExecutionRef struct {
	CaseID     string `json:"caseId"`
	NodeID     string `json:"nodeId"`
	MachineID  string `json:"machineId"`
	InstanceID string `json:"instanceId"`
	ExternalID string `json:"externalId"`
	Attempt    int64  `json:"attempt"`
	LeaseEpoch int64  `json:"leaseEpoch"`
}
type Origin struct {
	Kind          string `json:"kind"`
	SessionID     string `json:"sessionId,omitempty"`
	RouteTargetID string `json:"routeTargetId,omitempty"`
	OriginKey     string `json:"originKey,omitempty"`
}
type Created struct {
	Title             string   `json:"title"`
	Objective         string   `json:"objective"`
	RunAs             string   `json:"runAs"`
	Origin            Origin   `json:"origin"`
	ProtocolHash      string   `json:"protocolHash"`
	Scope             ScopeRef `json:"scope"`
	ParentCaseID      string   `json:"parentCaseId,omitempty"`
	DependsOn         []string `json:"dependsOn"`
	IntegrationBranch string   `json:"integrationBranch,omitempty"`
}
type Signal struct {
	EventID       string `json:"eventId"`
	SourceID      string `json:"sourceId"`
	RouteTargetID string `json:"routeTargetId"`
	RootEventID   string `json:"rootEventId"`
	HopCount      int    `json:"hopCount"`
	Summary       string `json:"summary"`
}
type Wake struct {
	RouteTargetID string    `json:"routeTargetId"`
	Generation    int64     `json:"generation"`
	DueAt         time.Time `json:"dueAt"`
}
type Queued struct {
	Reason    string    `json:"reason"`
	NextDueAt time.Time `json:"nextDueAt"`
}
type Grant struct {
	NodeID      string             `json:"nodeId"`
	Kind        string             `json:"kind"`
	MachineID   string             `json:"machineId"`
	InstanceID  string             `json:"instanceId"`
	ExternalID  string             `json:"externalId"`
	LeaseUntil  time.Time          `json:"leaseUntil"`
	Reservation MachineReservation `json:"reservation"`
	WorkspaceID string             `json:"workspaceId,omitempty"`
}
type Renew struct {
	LeaseUntil time.Time `json:"leaseUntil"`
}
type Dispatched struct {
	NodeID    string `json:"nodeId"`
	SessionID string `json:"sessionId"`
	CommandID string `json:"commandId"`
}
type Finished struct {
	Reason      string `json:"reason,omitempty"`
	NodeID      string `json:"nodeId"`
	Result      string `json:"result"`
	FinishedRef string `json:"finishedRef"`
}
type Lost struct {
	NodeID string `json:"nodeId"`
	Reason string `json:"reason"`
}
type GateResult struct {
	NodeID   string  `json:"nodeId"`
	Outcome  string  `json:"outcome"`
	FactSeqs []int64 `json:"factSeqs"`
}
type Decision struct {
	PacketID string `json:"packetId"`
	OptionID string `json:"optionId"`
	Comment  string `json:"comment"`
	Via      string `json:"via"`
}
type ChildCreated struct {
	ChildID string `json:"childId"`
}
type ChildSettled struct {
	Conflict       *MergeConflict `json:"conflict,omitempty"`
	ChildID        string         `json:"childId"`
	ChildSeq       int64          `json:"childSeq"`
	Status         string         `json:"status"`
	Head           string         `json:"head,omitempty"`
	IntegratedHead string         `json:"integratedHead,omitempty"`
}
type Base struct {
	Repo        string `json:"repo"`
	WorkspaceID string `json:"workspaceId"`
	BaseCommit  string `json:"baseCommit"`
	Branch      string `json:"branch"`
}
type Candidate struct {
	HeadCommit string `json:"headCommit"`
	GitFactSeq int64  `json:"gitFactSeq"`
}
type IntegrationReady struct {
	Repo        string `json:"repo"`
	Branch      string `json:"branch"`
	HeadCommit  string `json:"headCommit"`
	AcceptedSeq int64  `json:"acceptedSeq"`
}
type ChildIntegrated struct {
	ParentID       string `json:"parentId"`
	ParentSeq      int64  `json:"parentSeq"`
	ChildHead      string `json:"childHead"`
	IntegratedHead string `json:"integratedHead"`
}
type MergedBack struct {
	WorkspaceID     string `json:"workspaceId"`
	Branch          string `json:"branch"`
	TargetBranch    string `json:"targetBranch,omitempty"`
	BeforeHead      string `json:"beforeHead,omitempty"`
	HeadCommit      string `json:"headCommit"`
	CandidateCommit string `json:"candidateCommit"`
	Strategy        string `json:"strategy"`
	AlreadyMerged   bool   `json:"alreadyMerged,omitempty"`
}
type Timer struct {
	Kind  string    `json:"kind"`
	DueAt time.Time `json:"dueAt"`
}
type Reason struct {
	Reason string `json:"reason"`
}
type MergeConflict struct {
	ChildID         string   `json:"childId"`
	IntegrationHead string   `json:"integrationHead"`
	Candidate       string   `json:"candidate"`
	Files           []string `json:"files,omitempty"`
	Reason          string   `json:"reason"`
}
type Fact struct {
	Kind          string          `json:"kind"`
	NodeID        string          `json:"nodeId"`
	ExecutionRef  ExecutionRef    `json:"executionRef"`
	SubjectCommit string          `json:"subjectCommit,omitempty"`
	Values        json.RawMessage `json:"values"`
}
type ScriptExit struct {
	ScriptID      string `json:"scriptId"`
	ScriptVersion int64  `json:"scriptVersion"`
	RunID         string `json:"runId"`
	ExitCode      int    `json:"exitCode"`
}
type GitDiff struct {
	BaseCommit          string   `json:"baseCommit"`
	HeadCommit          string   `json:"headCommit"`
	DiffSha256          string   `json:"diffSha256"`
	ChangedPaths        []string `json:"changedPaths"`
	Clean               bool     `json:"clean"`
	JudgePathsUnchanged bool     `json:"judgePathsUnchanged"`
}
type Metric struct {
	Name  string  `json:"name"`
	Value float64 `json:"value"`
	RunID string  `json:"runId"`
}
type Artifact struct {
	Name      string `json:"name"`
	AssetID   string `json:"assetId"`
	Version   int64  `json:"version"`
	SHA256    string `json:"sha256"`
	SizeBytes int64  `json:"sizeBytes"`
	RunID     string `json:"runId"`
}
type Integration struct {
	ChildID               string `json:"childId"`
	ChildHead             string `json:"childHead"`
	BeforeHead            string `json:"beforeHead"`
	IntegratedHead        string `json:"integratedHead"`
	AllChildrenIntegrated bool   `json:"allChildrenIntegrated"`
}
type Claim struct {
	Summary         string    `json:"summary"`
	CandidateCommit string    `json:"candidateCommit,omitempty"`
	Findings        []Finding `json:"findings,omitempty"`
}
type Finding struct {
	Path    string `json:"path"`
	Line    int    `json:"line,omitempty"`
	Message string `json:"message"`
}
type Evidence struct {
	Seq   int64           `json:"seq"`
	Kind  string          `json:"kind"`
	Label string          `json:"label"`
	Value json.RawMessage `json:"value"`
}
type Option struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	Description string `json:"description"`
}
type DecisionPacket struct {
	Conflict    *MergeConflict `json:"conflict,omitempty"`
	ID          string         `json:"id"`
	CaseID      string         `json:"caseId"`
	Attempt     int64          `json:"attempt"`
	NodeID      string         `json:"nodeId"`
	ExpectedSeq int64          `json:"expectedSeq"`
	Reason      string         `json:"reason"`
	Facts       []Evidence     `json:"facts"`
	Options     []Option       `json:"options"`
	Status      string         `json:"status"`
}
type CaseCard struct {
	DependsOn         []string              `json:"dependsOn,omitempty"`
	ChildCount        int                   `json:"childCount,omitempty"`
	ProtocolNodes     []ProtocolNodeSummary `json:"protocolNodes,omitempty"`
	ID                string                `json:"id"`
	Title             string                `json:"title"`
	Scope             ScopeRef              `json:"scope"`
	Status            string                `json:"status"`
	NodeID            string                `json:"nodeId"`
	Attempt           int64                 `json:"attempt"`
	QueueReason       string                `json:"queueReason"`
	ParentCaseID      string                `json:"parentCaseId,omitempty"`
	LastSeq           int64                 `json:"lastSeq"`
	UpdatedAt         time.Time             `json:"updatedAt"`
	SourceSessionID   string                `json:"sourceSessionId,omitempty"`
	IntegrationBranch string                `json:"integrationBranch,omitempty"`
	CandidateCommit   string                `json:"candidateCommit,omitempty"`
	MergedBackCommit  string                `json:"mergedBackCommit,omitempty"`
	MergedBackBranch  string                `json:"mergedBackBranch,omitempty"`
}
type State struct {
	CaseCard
	Objective        string                  `json:"objective"`
	RunAs            string                  `json:"runAs"`
	Origin           Origin                  `json:"origin"`
	ProtocolHash     string                  `json:"protocolHash"`
	AttemptVisits     map[string]bool         `json:"attemptVisits"`
	Visits            map[string]int          `json:"visits"`
	Loops             int                     `json:"loops"`
	Wakes             []time.Time             `json:"wakes"`
	SignalCount       int                     `json:"signalCount"`
	LastSignal        *Signal                 `json:"lastSignal,omitempty"`
	Execution         *ExecutionRef           `json:"execution,omitempty"`
	Reservation       *MachineReservation     `json:"reservation,omitempty"`
	LeaseEpoch        int64                   `json:"leaseEpoch"`
	LeaseUntil        *time.Time              `json:"leaseUntil,omitempty"`
	Deadline          *time.Time              `json:"deadline,omitempty"`
	NextDueAt         *time.Time              `json:"nextDueAt,omitempty"`
	ObserveUntil      *time.Time              `json:"observeUntil,omitempty"`
	QueuedAt          time.Time               `json:"queuedAt"`
	Affinity          string                  `json:"affinity,omitempty"`
	WorkspaceID       string                  `json:"workspaceId,omitempty"`
	BaseCommit        string                  `json:"baseCommit,omitempty"`
	Candidate         string                  `json:"candidate,omitempty"`
	IntegrationHead   string                  `json:"integrationHead,omitempty"`
	IntegratedHead    string                  `json:"integratedHead,omitempty"`
	CompletionReason  string                  `json:"completionReason,omitempty"`
	Facts             map[string]Evidence     `json:"facts"`
	LastClaimSeq      int64                   `json:"lastClaimSeq"`
	AcceptedSeq       int64                   `json:"acceptedSeq"`
	Packet            *DecisionPacket         `json:"packet,omitempty"`
	MergeConflict     *MergeConflict          `json:"mergeConflict,omitempty"`
	Children          map[string]ChildSettled `json:"children"`
	Dispatched        bool                    `json:"dispatched"`
	Approved          bool                    `json:"approved"`
	Verified          bool                    `json:"verified"`
	Frozen            bool                    `json:"frozen"`
}
type Case struct {
	State
	ProtocolID, CreatedBy string
	ConfigVersion         int64
	Snapshot              ProtocolSnapshot
}
type CreateCase struct {
	Actor                                                                    Actor
	Scope                                                                    ScopeRef
	ProtocolID, Title, Objective, WorkspaceID, ParentCaseID, ChildKey, RunAs string
	Origin                                                                   Origin
	DependsOn                                                                []string
	Overrides                                                                map[string]Override
}
type AppendEvent struct {
	CaseID, Type, IdempotencyKey string
	Actor                        ActorRef
	Payload                      any
	Execution                    *ExecutionRef
}
type AppendResult struct {
	Case     Case
	Event    Event
	Replayed bool
}
