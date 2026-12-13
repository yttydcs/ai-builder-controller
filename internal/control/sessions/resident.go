package sessions

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

type Resident struct {
	ID              string `json:"id"`
	Scope           string `json:"scope"`
	OwnerID         string `json:"ownerId"`
	ProjectID       string `json:"projectId"`
	MachineID       string `json:"machineId"`
	Epoch           int64  `json:"epoch"`
	ActiveSessionID string `json:"activeSessionId"`
	Details         ResidentDetails
}
type ResidentDevice struct {
	DeviceID string    `json:"deviceId"`
	Mode     string    `json:"mode"`
	OwnerID  string    `json:"ownerId,omitempty"`
	AddedAt  time.Time `json:"addedAt"`
}

type ResidentDetails struct {
	AutomationScopes *[]string         `json:"automationScopes,omitempty"`
	BoundDevices     []ResidentDevice  `json:"boundDevices,omitempty"`
	RoleKind         string            `json:"roleKind,omitempty"`
	ParentAgentID    string            `json:"parentAgentId,omitempty"`
	SortOrder        int               `json:"sortOrder,omitempty"`
	DefaultWorktree  bool              `json:"defaultWorktree,omitempty"`
	ConfigOptions    map[string]string `json:"configOptions,omitempty"`

	Name         string `json:"name"`
	Description  string `json:"description,omitempty"`
	Instructions string `json:"instructions,omitempty"`
	HarnessID    string `json:"harnessId"`
	Cwd          string `json:"cwd"`
	ModelID      string `json:"modelId,omitempty"`
	Enabled      bool   `json:"enabled"`
}

type ResidentChange struct {
	ID                string `json:"id"`
	AgentID           string `json:"agentId"`
	Epoch             int64  `json:"epoch"`
	PreviousSessionID string `json:"previousSessionId,omitempty"`
	SessionID         string `json:"sessionId,omitempty"`
	DeletedAgentID    string `json:"deletedAgentId,omitempty"`
	Ord               int64  `json:"-"`
}

const residentColumns = `id,owner_id,project_id,machine_id,epoch,active_session_id,record`

func readResident(ctx context.Context, tx pgx.Tx, id string, lock bool) (Resident, error) {
	q := `SELECT ` + residentColumns + ` FROM aib_cp_resident_agents WHERE id=$1`
	if lock {
		q += ` FOR UPDATE`
	}
	var a Resident
	var raw json.RawMessage
	err := tx.QueryRow(ctx, q, id).Scan(&a.ID, &a.OwnerID, &a.ProjectID, &a.MachineID, &a.Epoch, &a.ActiveSessionID, &raw)
	if err != nil {
		return Resident{}, missingRow(err)
	}
	var description struct {
		ResidentDetails
		Scope string `json:"scope"`
	}
	if err := json.Unmarshal(raw, &description); err != nil {
		return Resident{}, err
	}
	a.Scope, a.Details = description.Scope, description.ResidentDetails
	return a, nil
}

func (r *Repository) CreateResidentTx(ctx context.Context, tx pgx.Tx, a Resident, now time.Time) (Resident, contract.CommittedChanges, error) {
	if a.ID == "" {
		a.ID = newID("agt_")
	}
	if !strings.HasPrefix(a.ID, "agt_") || !contract.EntityID(a.ID).Valid() || !contract.EntityID(a.OwnerID).Valid() ||
		a.MachineID != "" && !contract.EntityID(a.MachineID).Valid() || a.Details.HarnessID != "" && !contract.EntityID(a.Details.HarnessID).Valid() ||
		strings.TrimSpace(a.Details.Name) == "" || len(a.Details.Name) > 128 ||
		a.Scope != "system" && a.Scope != "personal" && a.Scope != "project" || a.Scope == "project" && !contract.EntityID(a.ProjectID).Valid() {
		return Resident{}, nil, invalid("Invalid Resident slot identity or scope.")
	}
	a.Epoch, a.ActiveSessionID = 0, ""
	_, err := tx.Exec(ctx, `INSERT INTO aib_cp_resident_agents(id,owner_id,project_id,machine_id,record,updated_at)
        VALUES($1,$2,$3,$4,$5::jsonb || jsonb_build_object('scope',$6::text),$7)`, a.ID, a.OwnerID, a.ProjectID, a.MachineID, a.Details, a.Scope, now)
	if err != nil {
		return Resident{}, nil, err
	}
	return a, residentChanges(a), nil
}

func (r *Repository) Resident(ctx context.Context, id string) (Resident, error) {
	var result Resident
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		var err error
		result, err = readResident(ctx, tx, id, false)
		return err
	})
	return result, err
}

func (r *Repository) LockResident(ctx context.Context, tx pgx.Tx, id string) (Resident, error) {
	return readResident(ctx, tx, id, true)
}

type Rollover struct {
	AutomationScopes                                   *[]string
	AgentID                                            string
	OwnerID                                            string
	ExpectedEpoch                                      int64
	Target                                             Instance
	SessionID                                          string
	Note                                               string
	OpenPayload                                        map[string]any
	RuntimeEndpoint, WorkspaceID, ExpectedWorktreePath string
}

type Rolled struct {
	Resident          Resident
	Session           Session
	PreviousSessionID string
	Changes           contract.CommittedChanges
}

func (r *Repository) Rollover(ctx context.Context, in Rollover, now time.Time) (Rolled, error) {
	var result Rolled
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		var err error
		result, err = r.RolloverTx(ctx, tx, in, now)
		return err
	})
	if err != nil {
		return Rolled{}, err
	}
	return result, nil
}

func (r *Repository) RolloverTx(ctx context.Context, tx pgx.Tx, in Rollover, now time.Time) (Rolled, error) {
	if in.ExpectedEpoch < 0 || len(in.Note) > 8192 {
		return Rolled{}, invalid("Invalid Resident rollover epoch or note.")
	}
	var oldMachine string
	err := tx.QueryRow(ctx, `SELECT coalesce(s.worker_machine_id,s.machine_id,'') FROM aib_cp_resident_agents a
        LEFT JOIN aib_cp_sessions s ON s.id=a.active_session_id WHERE a.id=$1 AND a.owner_id=$2`, in.AgentID, in.OwnerID).Scan(&oldMachine)
	if err != nil {
		return Rolled{}, missingRow(err)
	}
	if err := lockMachines(ctx, tx, []string{oldMachine, in.Target.MachineID}); err != nil {
		return Rolled{}, err
	}
	if err := lockInstance(ctx, tx, in.Target); err != nil {
		return Rolled{}, err
	}
	a, err := readResident(ctx, tx, in.AgentID, true)
	if err != nil {
		return Rolled{}, err
	}
	if a.OwnerID != in.OwnerID {
		return Rolled{}, missing()
	}
	if err := lockTarget(ctx, tx, a.MachineID, in.Target); err != nil {
		return Rolled{}, err
	}
	if a.Epoch != in.ExpectedEpoch {
		return Rolled{}, conflict("EPOCH_CHANGED", "The Resident slot has already changed.")
	}
	if !a.Details.Enabled {
		return Rolled{}, conflict("AGENT_DISABLED", "The Resident slot is disabled.")
	}
	before := a.ActiveSessionID
	a.Epoch++
	if in.SessionID == "" {
		in.SessionID = newID("session_")
	}
	if !contract.EntityID(in.SessionID).Valid() {
		return Rolled{}, invalid("Invalid replacement session identity.")
	}
	s, err := insertSession(ctx, tx, Start{ID: in.SessionID, OwnerID: a.OwnerID, ProjectID: a.ProjectID, MachineID: a.MachineID,
		HarnessID: a.Details.HarnessID, WorkspaceID: in.WorkspaceID, ResidentID: a.ID, ResidentEpoch: a.Epoch, Target: in.Target, ExpectedWorktreePath: in.ExpectedWorktreePath, Details: Details{
			AutomationScopes: in.AutomationScopes, Title: a.Details.Name, Cwd: a.Details.Cwd, ModelID: a.Details.ModelID, ResidentScope: a.Scope, HandoffFromSessionID: before, ConfigOptions: a.Details.ConfigOptions, Worktree: in.ExpectedWorktreePath != "",
		}}, now)
	if err != nil {
		return Rolled{}, err
	}
	a.ActiveSessionID = s.ID
	out := Rolled{Resident: a, Session: s, PreviousSessionID: before}
	if before != "" {
		old, err := readSession(ctx, tx, before, true)
		if err != nil {
			return Rolled{}, err
		}
		prior := old
		if !terminal(old.Status) && old.ArchivedAt == nil {
			changes, err := interrupt(ctx, tx, &old, in.Note, now)
			if err != nil {
				return Rolled{}, err
			}
			out.Changes = append(out.Changes, changes...)
		}
		if _, err := tx.Exec(ctx, `UPDATE aib_cp_commands SET retired=true,updated_at=$2 WHERE session_id=$1 AND result IS NULL AND NOT retired`, before, now); err != nil {
			return Rolled{}, err
		}
		if err := moveInbox(ctx, tx, before, s.ID); err != nil {
			return Rolled{}, err
		}
		closeChanges, _, err := queueCloseIfCurrent(ctx, tx, prior, old.ExecutionEpoch, now)
		if err != nil {
			return Rolled{}, err
		}
		out.Changes = append(out.Changes, closeChanges...)
	}
	if in.OpenPayload != nil {
		command := Command{ID: newID("command_"), MachineID: in.Target.MachineID, SessionID: s.ID, Type: "open", Payload: in.OpenPayload, CreatedAt: now}
		if err := insertCommand(ctx, tx, in.Target, command, s.ExecutionEpoch, now); err != nil {
			return Rolled{}, err
		}
		if in.RuntimeEndpoint != "" {
			if err := r.setRuntimeToken(ctx, tx, s.ID, command.ID, in.RuntimeEndpoint); err != nil {
				return Rolled{}, err
			}
		}
		out.Changes = append(out.Changes, commandChange(command)...)
	}
	if _, err := tx.Exec(ctx, `UPDATE aib_cp_resident_agents SET active_session_id=$2,epoch=$3,updated_at=$4 WHERE id=$1`,
		a.ID, s.ID, a.Epoch, now); err != nil {
		return Rolled{}, err
	}
	change := ResidentChange{ID: fmt.Sprintf("%s:%d:rollover", a.ID, a.Epoch), AgentID: a.ID, Epoch: a.Epoch, PreviousSessionID: before, SessionID: s.ID}
	if err := putResidentChange(ctx, tx, change); err != nil {
		return Rolled{}, err
	}
	out.Changes = append(out.Changes, sessionChanges(s)...)
	out.Changes = append(out.Changes, residentChanges(a)...)
	if before != "" {
		out.Changes = append(out.Changes, contract.Change{Kind: "resident_session_replaced", ID: contract.EntityID(before)})
	}
	return out, nil
}

func moveInbox(ctx context.Context, tx pgx.Tx, old, next string) error {
	for _, sql := range []string{
		`UPDATE aib_cp_session_inbox SET session_id=$2,command_id=NULL WHERE session_id=$1`,
		`UPDATE aib_cp_session_receipts SET session_id=$2 WHERE session_id=$1 AND kind='inbox'`,
		`UPDATE aib_cp_session_watches SET session_id=$2 WHERE session_id=$1`,
		`UPDATE aib_cp_session_watches SET watcher_session_id=$2,
            record=record || jsonb_build_object('watcherSessionId',$2::text) WHERE watcher_session_id=$1`,
	} {
		if _, err := tx.Exec(ctx, sql, old, next); err != nil {
			return err
		}
	}
	return nil
}

func residentChanges(a Resident) contract.CommittedChanges {
	return contract.CommittedChanges{{Kind: "resident", ID: contract.EntityID(a.ID), MachineID: contract.EntityID(a.MachineID)}}
}

func putResidentChange(ctx context.Context, tx pgx.Tx, v ResidentChange) error {
	_, err := tx.Exec(ctx, `INSERT INTO aib_cp_resident_message_changes(change_id,agent_id,epoch,record)
        VALUES($1,$2,$3,$4) ON CONFLICT(change_id) DO NOTHING`, v.ID, v.AgentID, v.Epoch, v)
	return err
}

func (r *Repository) QueueResidentChangeTx(ctx context.Context, tx pgx.Tx, v ResidentChange) error {
	if v.ID == "" || v.AgentID == "" || v.Epoch < 0 {
		return invalid("A Resident change needs an identity and epoch.")
	}
	return putResidentChange(ctx, tx, v)
}

func (r *Repository) PendingResidentChanges(ctx context.Context, limit int) ([]ResidentChange, error) {
	if limit < 1 || limit > 512 {
		return nil, invalid("Invalid Resident outbox page size.")
	}
	rows, err := r.pool.Query(ctx, `SELECT ord,change_id,agent_id,epoch,record FROM aib_cp_resident_message_changes
        WHERE acknowledged_at IS NULL ORDER BY ord LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (ResidentChange, error) {
		var v ResidentChange
		var ord, epoch int64
		var id, agent string
		err := row.Scan(&ord, &id, &agent, &epoch, &v)
		v.Ord, v.Epoch, v.ID, v.AgentID = ord, epoch, id, agent
		return v, err
	})
}

func (r *Repository) AcknowledgeResidentChange(ctx context.Context, id string, now time.Time) (bool, error) {
	var matched string
	err := r.pool.QueryRow(ctx, `UPDATE aib_cp_resident_message_changes SET acknowledged_at=$2
        WHERE change_id=$1 AND acknowledged_at IS NULL RETURNING change_id`, id, now).Scan(&matched)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}
