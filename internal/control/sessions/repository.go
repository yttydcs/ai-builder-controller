// Package sessions owns durable session execution and paged history.
package sessions

import (
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Repository struct {
	pool    *pgxpool.Pool
	archive cipher.AEAD
}

func New(pool *pgxpool.Pool, archive cipher.AEAD) *Repository {
	return &Repository{pool: pool, archive: archive}
}

type Instance struct {
	MachineID  string `json:"machineId"`
	InstanceID string `json:"instanceId"`
}

type Node struct {
	Instance
	Token string `json:"-"`
}

type Capabilities struct {
	Prompt      bool `json:"prompt"`
	Interrupt   bool `json:"interrupt"`
	Permissions bool `json:"permissions"`
	Resume      bool `json:"resume"`
	Steer       bool `json:"steer"`
	Inspect     bool `json:"inspect,omitempty"`
}

type ContextUsage struct {
	UsedTokens    int64     `json:"usedTokens"`
	ContextWindow int64     `json:"contextWindow,omitempty"`
	InputTokens   int64     `json:"inputTokens,omitempty"`
	CachedTokens  int64     `json:"cachedTokens,omitempty"`
	OutputTokens  int64     `json:"outputTokens,omitempty"`
	TotalTokens   int64     `json:"totalTokens,omitempty"`
	UpdatedAt     time.Time `json:"updatedAt"`
}

type Details struct {
	AutomationTargetScope string `json:"automationTargetScope,omitempty"`

	CaseExecution        *CaseExecution    `json:"caseExecution,omitempty"`
	AutomationScopes     *[]string         `json:"-"`
	WorktreeCleaned      bool              `json:"worktreeCleaned,omitempty"`
	WorkspaceName        string            `json:"workspaceName,omitempty"`
	WorkspaceKind        string            `json:"workspaceKind,omitempty"`
	WorkspaceOriginPath  string            `json:"workspaceOriginPath,omitempty"`
	WorkspaceBranch      string            `json:"workspaceBranch,omitempty"`
	ResidentScope        string            `json:"residentScope,omitempty"`
	CaseID               string            `json:"caseId,omitempty"`
	CaseAgentID          string            `json:"caseAgentId,omitempty"`
	CasePhase            string            `json:"casePhase,omitempty"`
	CaseProtocol         string            `json:"caseProtocol,omitempty"`
	CaseAttempt          int               `json:"caseAttempt,omitempty"`
	CaseBaseCommit       string            `json:"caseBaseCommit,omitempty"`
	WorktreeSourceCwd    string            `json:"worktreeSourceCwd,omitempty"`
	CaseRole             string            `json:"caseRole,omitempty"`
	AutoApprove          bool              `json:"autoApprove,omitempty"`
	Worktree             bool              `json:"worktree,omitempty"`
	WorktreeBranch       string            `json:"worktreeBranch,omitempty"`
	DelegationDepth      int               `json:"delegationDepth,omitempty"`
	RoutedCrossMachine   bool              `json:"routedCrossMachine,omitempty"`
	HandoffFromSessionID string            `json:"handoffFromSessionId,omitempty"`
	HandoffUpToSequence  int64             `json:"handoffUpToSequence,omitempty"`
	HandoffMode          string            `json:"handoffMode,omitempty"`
	Role                 string            `json:"role,omitempty"`
	QueuedInboxCount     int               `json:"queuedInboxCount,omitempty"`
	CircuitBroken        bool              `json:"circuitBroken,omitempty"`
	ModelID              string            `json:"modelId,omitempty"`
	ConfigOptions        map[string]string `json:"configOptions,omitempty"`
	ConfigState          string            `json:"configState,omitempty"`
	Cwd                  string            `json:"cwd"`
	Title                string            `json:"title"`
	NativeSessionID      string            `json:"nativeSessionId,omitempty"`
	Capabilities         Capabilities      `json:"capabilities"`
	ContextUsage         *ContextUsage     `json:"contextUsage,omitempty"`
	Error                string            `json:"error,omitempty"`
	CreatedAt            time.Time         `json:"createdAt"`
}

type Session struct {
	ID               string     `json:"id"`
	OwnerID          string     `json:"ownerId,omitempty"`
	ProjectID        string     `json:"projectId,omitempty"`
	MachineID        string     `json:"machineId"`
	HarnessID        string     `json:"harnessId"`
	WorkspaceID      string     `json:"workspaceId,omitempty"`
	ParentSessionID  string     `json:"parentSessionId,omitempty"`
	ResidentID       string     `json:"residentAgentId,omitempty"`
	ResidentEpoch    int64      `json:"residentEpoch,omitempty"`
	Status           string     `json:"status"`
	PlatformArchived bool       `json:"platformArchived,omitempty"`
	ArchiveUpdatedAt *time.Time `json:"archiveUpdatedAt,omitempty"`
	ArchivedAt       *time.Time `json:"archivedAt,omitempty"`
	UpdatedAt        time.Time  `json:"updatedAt"`
	Details
	InstanceID           string `json:"-"`
	WorkerMachineID      string `json:"-"`
	Version              int64  `json:"-"`
	ExecutionEpoch       int64  `json:"-"`
	LastSeq              int64  `json:"-"`
	LastResultSeq        int64  `json:"-"`
	Hibernated           bool   `json:"-"`
	closeFailed          bool
	turnStarted          bool
	AllowNativeIDReset   bool   `json:"-"`
	ExpectedWorktreePath string `json:"-"`
	NeedsArchiveRestore  bool   `json:"-"`
	PortableThrough      int64  `json:"-"`
}

func (s Session) execution() Instance {
	machine := s.MachineID
	if s.WorkerMachineID != "" {
		machine = s.WorkerMachineID
	}
	return Instance{machine, s.InstanceID}
}

type sessionMeta struct {
	CloseFailed          bool      `json:"closeFailed,omitempty"`
	AutomationScopes     *[]string `json:"automationScopes,omitempty"`
	Session              Details   `json:"session"`
	Hibernated           bool      `json:"hibernated"`
	TurnStarted          bool      `json:"turnStarted"`
	AllowNativeIDReset   bool      `json:"allowNativeIdReset"`
	ExpectedWorktreePath string    `json:"expectedWorktreePath,omitempty"`
	NeedsArchiveRestore  bool      `json:"needsArchiveRestore"`
	PortableThrough      int64     `json:"portableThrough,omitempty"`
}

const sessionColumns = `id,owner_id,project_id,machine_id,harness_id,workspace_id,coalesce(parent_session_id,''),coalesce(resident_id,''),
    resident_epoch,status,archive_updated_at,archived_at,updated_at,instance_id,coalesce(worker_machine_id,''),
    version,execution_epoch,last_seq,last_result_seq,meta`

func scanSession(row pgx.Row) (Session, error) {
	var s Session
	var meta sessionMeta
	err := row.Scan(&s.ID, &s.OwnerID, &s.ProjectID, &s.MachineID, &s.HarnessID, &s.WorkspaceID, &s.ParentSessionID, &s.ResidentID,
		&s.ResidentEpoch, &s.Status, &s.ArchiveUpdatedAt, &s.ArchivedAt, &s.UpdatedAt, &s.InstanceID, &s.WorkerMachineID, &s.Version,
		&s.ExecutionEpoch, &s.LastSeq, &s.LastResultSeq, &meta)
	s.Details, s.Hibernated, s.AllowNativeIDReset, s.NeedsArchiveRestore = meta.Session, meta.Hibernated, meta.AllowNativeIDReset, meta.NeedsArchiveRestore
	s.closeFailed = meta.CloseFailed
	s.turnStarted = meta.TurnStarted
	s.PlatformArchived = s.ArchiveUpdatedAt != nil
	s.ExpectedWorktreePath, s.PortableThrough = meta.ExpectedWorktreePath, meta.PortableThrough
	s.AutomationScopes = meta.AutomationScopes
	// Workspace rebuild already queries this canonical archive data.
	return s, missingRow(err)
}

func readSession(ctx context.Context, db pgutil.DB, id string, lock bool) (Session, error) {
	query := `SELECT ` + sessionColumns + ` FROM aib_cp_sessions WHERE id=$1`
	if lock {
		query += ` FOR UPDATE`
	}
	return scanSession(db.QueryRow(ctx, query, id))
}

func saveSession(ctx context.Context, tx pgx.Tx, s Session, now time.Time) error {
	meta := sessionMeta{AutomationScopes: s.Details.AutomationScopes, Session: s.Details, Hibernated: s.Hibernated, AllowNativeIDReset: s.AllowNativeIDReset, NeedsArchiveRestore: s.NeedsArchiveRestore, PortableThrough: s.PortableThrough, ExpectedWorktreePath: s.ExpectedWorktreePath}
	meta.CloseFailed = s.closeFailed
	meta.TurnStarted = s.turnStarted && (s.Status == "running" || s.Status == "waiting_permission")
	if s.ArchivedAt != nil || terminal(s.Status) || s.Hibernated {
		if err := clearDeviceGrants(ctx, tx, s.ID); err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx, `UPDATE aib_cp_sessions SET status=$2,last_seq=$3,last_result_seq=$4,meta=meta || $5::jsonb
        || jsonb_build_object('session',$5::jsonb->'session' || jsonb_build_object('archiveUpdatedAt',$6::timestamptz)),
        archive_updated_at=$6,archived_at=$7,version=version+1,updated_at=$8,execution_epoch=$9,
        runtime_token_hash=CASE WHEN $2 IN ('closed','error','interrupted') THEN NULL ELSE runtime_token_hash END WHERE id=$1`,
		s.ID, s.Status, s.LastSeq, s.LastResultSeq, meta, s.ArchiveUpdatedAt, s.ArchivedAt, now, s.ExecutionEpoch)
	return err
}

type Start struct {
	ID, OwnerID, ProjectID, MachineID, HarnessID, WorkspaceID, ParentSessionID string
	ResidentID                                                                 string
	ResidentEpoch                                                              int64
	Target                                                                     Instance
	DeferredCluster                                                            bool
	InitialInbox                                                               *InboxEntry
	OpeningNotice                                                              string
	ExpectedWorktreePath                                                       string
	OpenPayload                                                                map[string]any
	RuntimeEndpoint                                                            string
	Details                                                                    Details
}

// StartTx inserts the aggregate in the caller's authorization transaction.
func (r *Repository) StartTx(ctx context.Context, tx pgx.Tx, in Start, now time.Time) (Session, contract.CommittedChanges, error) {
	if in.ID == "" {
		in.ID = newID("session_")
	}
	if !contract.EntityID(in.ID).Valid() || !contract.EntityID(in.OwnerID).Valid() ||
		!contract.EntityID(in.HarnessID).Valid() || !contract.EntityID(in.MachineID).Valid() ||
		len(in.Details.Title) > 256 || len(in.Details.Cwd) > 4096 ||
		in.Details.Worktree && in.ExpectedWorktreePath == "" {
		return Session{}, nil, invalid("Invalid session identity, title or directory.")
	}
	if in.DeferredCluster {
		if err := reserveClusterOpen(ctx, tx, in.MachineID, in.HarnessID, now); err != nil {
			return Session{}, nil, err
		}
	} else if err := lockTarget(ctx, tx, in.MachineID, in.Target); err != nil {
		return Session{}, nil, err
	}
	s, err := insertSession(ctx, tx, in, now)
	if err != nil {
		return Session{}, nil, err
	}
	changes := sessionChanges(s)
	if in.DeferredCluster {
		if _, err := tx.Exec(ctx, `INSERT INTO aib_cp_cluster_session_queue(session_id,cluster_id,payload,endpoint,queued_at) VALUES($1,$2,$3,$4,$5)`,
			s.ID, s.MachineID, in.OpenPayload, in.RuntimeEndpoint, now); err != nil {
			return Session{}, nil, err
		}
	} else if in.OpenPayload != nil {
		command := Command{ID: newID("command_"), MachineID: in.Target.MachineID, SessionID: s.ID, Type: "open", Payload: in.OpenPayload, CreatedAt: now}
		if err := insertCommand(ctx, tx, in.Target, command, s.ExecutionEpoch, now); err != nil {
			return Session{}, nil, err
		}
		if in.RuntimeEndpoint != "" {
			if err := r.setRuntimeToken(ctx, tx, s.ID, command.ID, in.RuntimeEndpoint); err != nil {
				return Session{}, nil, err
			}
		}
		changes = append(changes, commandChange(command)...)
	}
	if in.OpeningNotice != "" {
		event := contract.IncomingEvent{EventID: newID("event_"), Type: "notice", Text: in.OpeningNotice, Data: map[string]any{"kind": "case_takeover", "caseId": s.CaseID}}
		batch, err := prepareEvents(Ingest{Events: []contract.IncomingEvent{event}})
		if err != nil {
			return Session{}, nil, err
		}
		added, err := appendTx(ctx, tx, &s, batch, nil, now)
		if err != nil {
			return Session{}, nil, err
		}
		changes = append(changes, added.Changes...)
	}
	if in.InitialInbox != nil {
		_, added, err := r.EnqueueInboxTx(ctx, tx, s.ID, s.ID, *in.InitialInbox, now)
		if err != nil {
			return Session{}, nil, err
		}
		changes = append(changes, added...)
	}
	return s, changes, nil
}

func insertSession(ctx context.Context, tx pgx.Tx, in Start, now time.Time) (Session, error) {
	in.Details.CreatedAt = now
	worker := ""
	if in.Target.MachineID != in.MachineID {
		worker = in.Target.MachineID
	}
	meta := sessionMeta{AutomationScopes: in.Details.AutomationScopes, Session: in.Details, ExpectedWorktreePath: in.ExpectedWorktreePath}
	return scanSession(tx.QueryRow(ctx, `INSERT INTO aib_cp_sessions(id,owner_id,project_id,machine_id,harness_id,workspace_id,parent_session_id,
        resident_id,resident_epoch,status,instance_id,worker_machine_id,meta,updated_at,handoff_from_session_id)
        VALUES($1,$2,$3,$4,$5,$6,nullif($7,''),nullif($8,''),$9,'opening',$10,nullif($11,''),$12,$13,nullif($14,''))
        RETURNING `+sessionColumns, in.ID, in.OwnerID, in.ProjectID, in.MachineID, in.HarnessID, in.WorkspaceID, in.ParentSessionID,
		in.ResidentID, in.ResidentEpoch, in.Target.InstanceID, worker, meta, now, in.Details.HandoffFromSessionID))
}

func lockMachines(ctx context.Context, tx pgx.Tx, machines []string) error {
	rows, err := tx.Query(ctx, `SELECT id FROM aib_cp_machines WHERE id=ANY($1) ORDER BY id FOR UPDATE`, machines)
	if err != nil {
		return err
	}
	_, err = pgx.CollectRows(rows, pgx.RowTo[string])
	return err
}

func queueCloseIfCurrent(ctx context.Context, tx pgx.Tx, previous Session, epoch int64, now time.Time) (contract.CommittedChanges, bool, error) {
	if previous.Hibernated || terminal(previous.Status) || previous.InstanceID == "" {
		return nil, false, nil
	}
	target := previous.execution()
	var online bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_machines WHERE id=$1 AND instance_id=$2 AND NOT revoked)`,
		target.MachineID, target.InstanceID).Scan(&online)
	if err != nil || !online {
		return nil, false, err
	}
	cmd := Command{ID: newID("command_"), MachineID: target.MachineID, SessionID: previous.ID, Type: "close", Payload: map[string]any{}, CreatedAt: now}
	if err := insertCommand(ctx, tx, target, cmd, epoch, now); err != nil {
		return nil, false, err
	}
	return commandChange(cmd), true, nil
}

func lockTarget(ctx context.Context, tx pgx.Tx, logical string, i Instance) error {
	var id string
	err := tx.QueryRow(ctx, `SELECT id FROM aib_cp_machines WHERE id=$1 AND instance_id=$2 AND instance_id<>'' AND NOT revoked
        AND (id=$3 OR cluster_id=$3) FOR UPDATE`, i.MachineID, i.InstanceID, logical).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return instanceChanged()
	}
	return err
}

func lockInstance(ctx context.Context, tx pgx.Tx, i Instance) error {
	var id string
	err := tx.QueryRow(ctx, `SELECT id FROM aib_cp_machines WHERE id=$1 AND instance_id=$2 AND instance_id<>'' AND NOT revoked FOR SHARE`,
		i.MachineID, i.InstanceID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return instanceChanged()
	}
	return err
}

func authorizeNode(ctx context.Context, tx pgx.Tx, node Node, lock bool) error {
	var instance string
	sql := `SELECT instance_id FROM aib_cp_machines WHERE id=$1 AND token_hash=$2 AND NOT revoked`
	if lock {
		sql += ` FOR SHARE`
	}
	err := tx.QueryRow(ctx, sql, node.MachineID, digest([]byte(node.Token))).Scan(&instance)
	if errors.Is(err, pgx.ErrNoRows) {
		return contract.NewProblem(401, "UNAUTHORIZED", "A current Node credential is required.")
	}
	if err != nil {
		return err
	}
	if node.InstanceID == "" || instance != node.InstanceID {
		return instanceChanged()
	}
	return nil
}

func checkExecution(s Session, i Instance) error {
	if s.execution().MachineID != i.MachineID {
		return contract.NewProblem(403, "SESSION_FORBIDDEN", "This session belongs to another machine.")
	}
	if s.InstanceID != i.InstanceID {
		return instanceChanged()
	}
	return nil
}

func sessionChanges(s Session) contract.CommittedChanges {
	return contract.CommittedChanges{{Kind: "session", ID: contract.EntityID(s.ID), MachineID: contract.EntityID(s.execution().MachineID)}}
}

func terminal(status string) bool {
	return status == "closed" || status == "error" || status == "interrupted"
}

func validStatus(status string) bool {
	switch status {
	case "opening", "idle", "running", "waiting_permission", "closing", "closed", "error", "interrupted", "disconnected":
		return true
	}
	return false
}

func missingRow(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return missing()
	}
	return err
}
func missing() error {
	return contract.NewProblem(404, "NOT_FOUND", "The requested session record was not found.")
}
func invalid(message string) error { return contract.NewProblem(400, "INVALID_REQUEST", message) }
func conflict(code contract.ErrorCode, message string) error {
	return contract.NewProblem(409, code, message)
}
func instanceChanged() error {
	return conflict("INSTANCE_CHANGED", "The Node instance or session execution is no longer current.")
}
func newID(prefix string) string {
	var bytes [16]byte
	rand.Read(bytes[:])
	return prefix + hex.EncodeToString(bytes[:])
}
func digest(data []byte) string {
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:])
}
