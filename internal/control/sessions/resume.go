package sessions

import (
	"context"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/jackc/pgx/v5"
)

type Resume struct {
	SessionID       string
	OwnerID         string
	ExpectedEpoch   int64
	Target          Instance
	OpenPayload     map[string]any
	RuntimeEndpoint string
}

// ResumeTx explicitly rebinds a stopped, resumable execution to the current
// Node and queues its open command without rehydrating event history.
func (r *Repository) ResumeTx(ctx context.Context, tx pgx.Tx, in Resume, now time.Time) (Session, contract.CommittedChanges, error) {
	if err := lockInstance(ctx, tx, in.Target); err != nil {
		return Session{}, nil, err
	}
	s, err := readSession(ctx, tx, in.SessionID, true)
	if err != nil {
		return Session{}, nil, err
	}
	if s.OwnerID != in.OwnerID {
		return Session{}, nil, missing()
	}
	if s.ExecutionEpoch != in.ExpectedEpoch {
		return Session{}, nil, instanceChanged()
	}
	if !terminal(s.Status) && !s.Hibernated || s.ArchivedAt != nil || s.NativeSessionID == "" || !s.Capabilities.Resume {
		return Session{}, nil, conflict("SESSION_NOT_RESUMABLE", "This execution is not eligible for resume.")
	}
	if err := lockTarget(ctx, tx, s.MachineID, in.Target); err != nil {
		return Session{}, nil, err
	}
	worker := ""
	if s.MachineID != in.Target.MachineID {
		worker = in.Target.MachineID
	}
	if _, err := tx.Exec(ctx, `UPDATE aib_cp_sessions SET instance_id=$2,worker_machine_id=nullif($3,''),runtime_token_hash=NULL
        WHERE id=$1`, s.ID, in.Target.InstanceID, worker); err != nil {
		return Session{}, nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE aib_cp_commands SET retired=true,updated_at=$2 WHERE session_id=$1 AND result IS NULL AND NOT retired`,
		s.ID, now); err != nil {
		return Session{}, nil, err
	}
	s.WorkerMachineID, s.InstanceID, s.Status, s.Hibernated = worker, in.Target.InstanceID, "opening", false
	s.ExecutionEpoch++
	s.NeedsArchiveRestore = s.PlatformArchived
	s.Error = ""
	if err := saveSession(ctx, tx, s, now); err != nil {
		return Session{}, nil, err
	}
	payload := make(map[string]any, len(in.OpenPayload)+1)
	for k, v := range in.OpenPayload {
		payload[k] = v
	}
	payload["resumeSessionId"] = s.NativeSessionID
	cmd := Command{ID: newID("command_"), MachineID: in.Target.MachineID, SessionID: s.ID, Type: "open", Payload: payload, CreatedAt: now}
	if err := insertCommand(ctx, tx, in.Target, cmd, s.ExecutionEpoch, now); err != nil {
		return Session{}, nil, err
	}
	if in.RuntimeEndpoint != "" {
		if err := r.setRuntimeToken(ctx, tx, s.ID, cmd.ID, in.RuntimeEndpoint); err != nil {
			return Session{}, nil, err
		}
	}
	return s, append(sessionChanges(s), commandChange(cmd)...), nil
}
