package kernel

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Store struct {
	Pool          *pgxpool.Pool
	Access        AccessPort
	Assets        AssetPort
	Routes        RoutePort
	Inventory     InventoryPort
	Delegation    DelegationPort
	Handoff       HandoffPort
	Fleet         FleetPort
	Accounts      AccountPort
	Sessions      SessionPort
	Scripts       ScriptPort
	Git           CaseGitPort
	MergeBack     MergeBackPort
	Metrics       MetricsPort
	Notifications NotificationPort
	Clock         func() time.Time
}
type AccessPort interface {
	AuthorizeTx(context.Context, pgx.Tx, Actor, ScopeRef, string) error
	AuthorizeEventTx(context.Context, pgx.Tx, Case, AppendEvent) error
}
type AssetPort interface {
	CheckProfileTx(context.Context, pgx.Tx, Actor, ScopeRef, Settings) error
	ScriptTx(context.Context, pgx.Tx, Actor, ScopeRef, Ref, []string) (ScriptInfo, error)
	ResourceTx(context.Context, pgx.Tx, Actor, ScopeRef, string) (string, error)
	WorkspaceTx(context.Context, pgx.Tx, Actor, ScopeRef, string) (string, error)
	RegularBlob(context.Context, pgx.Tx, Actor, ScopeRef, RepoImport) ([]byte, error)
}
type RoutePort interface {
	ValidateRouteTx(context.Context, pgx.Tx, Actor, ScopeRef, json.RawMessage, map[string]int64) error
	ActivateTx(context.Context, pgx.Tx, Actor, ScopeRef, map[string]json.RawMessage) error
	HistoryTx(context.Context, pgx.Tx, Actor, ScopeRef, History, int) ([]Trigger, error)
	Match(json.RawMessage, Trigger) ([]Match, error)
}
type InventoryPort interface {
	DiscoverTx(context.Context, pgx.Tx, Actor, DiscoverInput) (Inventory, error)
}
type NotificationPort interface {
	DraftTx(context.Context, pgx.Tx, ScopeRef, Draft) error
	Deliver(context.Context, Effect) error
}
type HandoffPort interface {
	SourceTx(context.Context, pgx.Tx, Actor, ScopeRef, string, string) (HandoffSource, error)
	NoticeTx(context.Context, pgx.Tx, string, string, string, map[string]any) error
	PendingProposalTx(context.Context, pgx.Tx, Actor, string, string) error
}
type PlacementQuery struct {
	Scope                                               ScopeRef
	RunAs, WorkspaceID, Repo, Kind, Affinity, MachineID string
	Labels, Harnesses                                   []string
	Pinned                                              bool
}
type CandidateIdentity struct {
	MachineID, InstanceID string
	Revision              int64
}
type MachineCandidate struct {
	CandidateIdentity
	Online, Workspace, Runner            bool
	CaseExecutionVersion, Capacity, Used int
	Labels, Harnesses                    []string
}
type MachineReservation struct {
	ID         string `json:"id"`
	MachineID  string `json:"machineId"`
	InstanceID string `json:"instanceId"`
	Generation int64  `json:"generation"`
}
type AccountSelection struct {
	ID         string
	Preference Preference
	Generation int64
}
type BindingRef struct {
	ID         string
	Generation int64
	Ready      bool
}
type ExecutionBinding struct {
	ExecutionRef
	CommandID string
}
type AgentDispatch struct {
	ExecutionRef
	Reservation                                                    MachineReservation
	Binding                                                        BindingRef
	Settings                                                       Settings
	Scope                                                          ScopeRef
	RunAs, WorkspaceID, Repo, Base, Branch, Objective, StartCommit string
	ConflictHead, Candidate                                        string
}
type ExecDispatch struct {
	ExecutionRef
	Reservation                               MachineReservation
	Scope                                     ScopeRef
	Script                                    Ref
	RunAs, WorkspaceID, Repo, Commit, Purpose string
	Input                                     []Evidence
}
type GitDispatch struct {
	ExecutionRef
	WorkspaceID, ExpectedHead, Candidate string
	Prepare                              bool
}
type GitObservation struct {
	Done          bool
	Head, Failure string
	ConflictFiles []string
}
type ScriptObservation struct {
	// Diff comes from the trusted Git command, never from script output.
	Diff          *GitDiff
	Done          bool
	FailureReason string
	Exit          *ScriptExit
	Metrics       []Metric
	Artifacts     []Artifact
}
type FleetPort interface {
	Candidates(context.Context, PlacementQuery) ([]MachineCandidate, error)
	ReserveTx(context.Context, pgx.Tx, CandidateIdentity, ExecutionRef) (MachineReservation, error)
	ReleaseTx(context.Context, pgx.Tx, MachineReservation) error
}
type AccountPort interface {
	SelectTx(context.Context, pgx.Tx, MachineReservation, []Preference) (AccountSelection, error)
	BindTx(context.Context, pgx.Tx, AccountSelection, ExecutionRef) (BindingRef, error)
}

// Retire and Cancel return nil only after trusted confirmation of termination.
// Until then the stop effect retains the reservation and resource slot.
type SessionPort interface {
	OpenTx(context.Context, pgx.Tx, AgentDispatch) (ExecutionBinding, error)
	Retire(context.Context, ExecutionRef) error
}
type ScriptPort interface {
	EnqueueTx(context.Context, pgx.Tx, ExecDispatch) (ExecutionBinding, error)
	Result(context.Context, ExecutionBinding) (ScriptObservation, error)
	Cancel(context.Context, ExecutionRef) error
}

// EnqueueTx prepares a worktree or binds a merge against ExpectedHead.
type CaseGitPort interface {
	EnqueueTx(context.Context, pgx.Tx, GitDispatch) (ExecutionBinding, error)
	Result(context.Context, ExecutionBinding) (GitObservation, error)
}
type MergeBackInput struct {
	Strategy string `json:"strategy,omitempty"`
}
type MergeBackResult struct {
	Merged          bool   `json:"merged"`
	AlreadyMerged   bool   `json:"alreadyMerged"`
	CaseID          string `json:"caseId"`
	WorkspaceID     string `json:"workspaceId"`
	Branch          string `json:"branch"`
	TargetBranch    string `json:"targetBranch,omitempty"`
	BeforeHead      string `json:"beforeHead,omitempty"`
	HeadCommit      string `json:"headCommit"`
	CandidateCommit string `json:"candidateCommit"`
	Strategy        string `json:"strategy"`
}
type MergeBackDispatch struct {
	CommandID string           `json:"commandId,omitempty"`
	Result    *MergeBackResult `json:"result,omitempty"`
}
type MergeBackPort interface {
	StartMergeBackTx(context.Context, pgx.Tx, Actor, string, MergeBackInput) (MergeBackDispatch, error)
	FinishMergeBack(context.Context, Actor, string, string) (MergeBackResult, error)
}
type CaseNodeMetrics struct {
	CaseID       string `json:"caseId"`
	DurationMs   int64  `json:"durationMs"`
	Active       bool   `json:"active"`
	Attempt      int64  `json:"attempt"`
	Loops        int    `json:"loops"`
	MaxLoops     int    `json:"maxLoops"`
	SessionCount int    `json:"sessionCount"`
	InputTokens  int64  `json:"inputTokens"`
	CachedTokens int64  `json:"cachedTokens"`
	OutputTokens int64  `json:"outputTokens"`
	TotalTokens  int64  `json:"totalTokens"`
}
type CaseTreeMetrics struct {
	Self   CaseNodeMetrics            `json:"self"`
	Tree   CaseNodeMetrics            `json:"tree"`
	ByCase map[string]CaseNodeMetrics `json:"byCase,omitempty"`
}
type MetricsPort interface {
	CaseMetricsTx(context.Context, pgx.Tx, string, time.Time) (CaseTreeMetrics, error)
}
type PersonalPrincipal struct {
	Actor
	OriginKey string
}
type VisibleProject struct {
	ProjectID string   `json:"projectId"`
	Name      string   `json:"name"`
	Writable  bool     `json:"writable"`
	Aliases   []string `json:"aliases,omitempty"`
}
type DelegateInput struct {
	ProjectID   string `json:"projectId"`
	ProtocolID  string `json:"protocolId"`
	Title       string `json:"title"`
	Objective   string `json:"objective"`
	WorkspaceID string `json:"workspaceId,omitempty"`
}
type DelegationPort interface {
	ListProjects(context.Context, PersonalPrincipal, string) ([]VisibleProject, error)
	AuthorizeProjectWriteTx(context.Context, pgx.Tx, PersonalPrincipal, string) error
	ProjectCaseInputTx(context.Context, pgx.Tx, PersonalPrincipal, DelegateInput) (CreateCase, error)
}
type ConfigService interface {
	Discover(context.Context, Actor, DiscoverInput) (Inventory, error)
	Validate(context.Context, Actor, ScopeRef, ChangeSet) (Validation, error)
	DryRun(context.Context, Actor, ScopeRef, DryRunInput) (Simulation, error)
	ApplyTx(context.Context, pgx.Tx, Actor, DraftInput) (Draft, error)
	DecideDraftTx(context.Context, pgx.Tx, Actor, DraftDecision) (Release, error)
	RollbackTx(context.Context, pgx.Tx, Actor, RollbackInput) (Release, error)
}

var _ ConfigService = (*Store)(nil)
