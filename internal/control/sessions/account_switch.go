package sessions

import (
	"context"
	"errors"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/jackc/pgx/v5"
)

type AccountSwitch struct {
	OperationID, SessionID, CloseCommandID string
	ExpectedEpoch                          int64
	Target                                 Instance
	ResumePayload                          map[string]any
	FailedCommandID, RuntimeEndpoint       string
	Continuation                           map[string]any
}

func (r *Repository) ReserveAccountSwitchTx(ctx context.Context, tx pgx.Tx, in AccountSwitch, now time.Time) error {
	s, err := readSession(ctx, tx, in.SessionID, true)
	if err != nil {
		return err
	}
	if err := checkExecution(s, in.Target); err != nil {
		return err
	}
	if s.ExecutionEpoch != in.ExpectedEpoch || s.ArchivedAt != nil {
		return staleACK()
	}
	if in.CloseCommandID != "" {
		tag, err := tx.Exec(ctx, `UPDATE aib_cp_commands c SET depends_on=$2 WHERE c.id=$1 AND c.kind='account_sync'
            AND c.instance_id=$4 AND c.machine_id=$5 AND EXISTS(
              SELECT 1 FROM aib_cp_commands d WHERE d.id=$2 AND d.session_id=$3 AND d.kind='close'
                AND NOT d.retired AND d.machine_id=c.machine_id AND d.instance_id=c.instance_id
                AND d.session_epoch=$6 AND (d.result IS NULL OR d.result->>'ok'='true'))`,
			in.OperationID, in.CloseCommandID, s.ID, in.Target.InstanceID, in.Target.MachineID, in.ExpectedEpoch)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return staleACK()
		}
	} else if s.Status != "idle" && !s.Hibernated {
		return conflict("SESSION_BUSY", "A running session requires a close command before account switching.")
	}
	if in.ResumePayload == nil {
		in.ResumePayload = map[string]any{}
	}
	record := accountResume{Payload: in.ResumePayload, Endpoint: in.RuntimeEndpoint, Continuation: in.Continuation}
	tag, err := tx.Exec(ctx, `INSERT INTO aib_cp_session_account_switches(operation_id,session_id,machine_id,instance_id,
        execution_epoch,close_command_id,status,resume_payload,updated_at)
        VALUES($1,$2,$3,$4,$5,nullif($6,''),'pending',$7,$8) ON CONFLICT DO NOTHING`,
		in.OperationID, s.ID, in.Target.MachineID, in.Target.InstanceID, s.ExecutionEpoch, in.CloseCommandID, record, now)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return conflict("ACCOUNT_SWITCH_PENDING", "This session already has a pending account switch.")
	}
	return nil
}

func (r *Repository) FinishAccountSwitchTx(ctx context.Context, tx pgx.Tx, operation string, target Instance, ok bool, now time.Time) (contract.CommittedChanges, error) {
	var id string
	err := tx.QueryRow(ctx, `SELECT session_id FROM aib_cp_session_account_switches WHERE operation_id=$1 AND status='pending'
        AND machine_id=$2 AND instance_id=$3`, operation, target.MachineID, target.InstanceID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	s, err := readSession(ctx, tx, id, true)
	if err != nil {
		return nil, err
	}
	var epoch int64
	var resumeState accountResume
	err = tx.QueryRow(ctx, `SELECT execution_epoch,resume_payload FROM aib_cp_session_account_switches
        WHERE operation_id=$1 AND status='pending' FOR UPDATE`, operation).Scan(&epoch, &resumeState)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	status := "failed"
	if s.execution() != target || s.ExecutionEpoch != epoch || s.ArchivedAt != nil {
		status = "interrupted"
	} else if ok {
		status = "succeeded"
	}
	if _, err := tx.Exec(ctx, `UPDATE aib_cp_session_account_switches SET status=$2,updated_at=$3 WHERE operation_id=$1`,
		operation, status, now); err != nil {
		return nil, err
	}
	if status != "succeeded" {
		return sessionChanges(s), nil
	}
	s.Status, s.Hibernated, s.Error = "opening", false, ""
	s.AllowNativeIDReset = true
	s.ExecutionEpoch++
	if err := saveSession(ctx, tx, s, now); err != nil {
		return nil, err
	}
	resume := Command{ID: newID("command_"), MachineID: target.MachineID, SessionID: s.ID, Type: "open", Payload: resumeState.Payload, CreatedAt: now}
	if err := insertCommand(ctx, tx, target, resume, s.ExecutionEpoch, now); err != nil {
		return nil, err
	}
	changes := append(sessionChanges(s), commandChange(resume)...)
	if resumeState.Endpoint != "" {
		if err := r.setRuntimeToken(ctx, tx, s.ID, resume.ID, resumeState.Endpoint); err != nil {
			return nil, err
		}
	}
	if resumeState.Continuation != nil {
		message := Command{ID: newID("command_"), MachineID: target.MachineID, SessionID: s.ID, Type: "message", Payload: resumeState.Continuation, CreatedAt: now}
		if err := insertCommand(ctx, tx, target, message, s.ExecutionEpoch, now); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, `UPDATE aib_cp_commands SET depends_on=$2 WHERE id=$1`, message.ID, resume.ID); err != nil {
			return nil, err
		}
		changes = append(changes, commandChange(message)...)
	}
	return changes, nil
}

func closeAccountSwitch(ctx context.Context, tx pgx.Tx, command string, ok bool, now time.Time) error {
	if ok {
		return nil
	}
	_, err := tx.Exec(ctx, `UPDATE aib_cp_session_account_switches SET status='failed',updated_at=$2
        WHERE close_command_id=$1 AND status='pending'`, command, now)
	return err
}

type accountResume struct {
	Payload      map[string]any `json:"payload"`
	Endpoint     string         `json:"endpoint,omitempty"`
	Continuation map[string]any `json:"continuation,omitempty"`
}

type AccountFailure struct {
	Kind              string `json:"kind"`
	Code              string `json:"code,omitempty"`
	Message           string `json:"message"`
	TurnHadProgress   bool   `json:"turnHadProgress,omitempty"`
	RetryAfterSeconds int64  `json:"retryAfterSeconds,omitempty"`
}

func (a AccountFailure) Valid() bool {
	return (a.Kind == "quota_exhausted" || a.Kind == "auth_required") && len(a.Message) > 0 && len(a.Message) <= 2048 && len(a.Code) <= 128 &&
		a.RetryAfterSeconds >= 0 && a.RetryAfterSeconds <= int64((1<<63-1)/time.Second)
}

func (r *Repository) RecordAccountFailureTx(ctx context.Context, tx pgx.Tx, s Session, c Command, failure AccountFailure, now time.Time) error {
	_, err := tx.Exec(ctx, `INSERT INTO aib_cp_account_failures(command_id,session_id,machine_id,instance_id,execution_epoch,turn_had_progress,kind,retry_after_seconds,created_at)
        VALUES($1,$2,$3,$4,$5, $6 OR EXISTS(SELECT 1 FROM aib_cp_session_events WHERE session_id=$2 AND (event_json->>'createdAt')::timestamptz >= $7
            AND event_json->>'type' IN ('assistant_delta','assistant_message','tool_call','tool_result')), $8,$9,$10)`,
		c.ID, s.ID, c.MachineID, s.InstanceID, s.ExecutionEpoch, failure.TurnHadProgress, c.CreatedAt, failure.Kind, failure.RetryAfterSeconds, now)
	return err
}

func (r *Repository) PrepareAccountSwitchTx(ctx context.Context, tx pgx.Tx, in AccountSwitch, now time.Time) (AccountSwitch, contract.CommittedChanges, error) {
	s, err := readSession(ctx, tx, in.SessionID, true)
	if err != nil {
		return in, nil, err
	}
	if checkExecution(s, in.Target) != nil || s.ExecutionEpoch != in.ExpectedEpoch || s.ArchivedAt != nil || s.Status == "closed" || s.Status == "closing" || s.Status == "interrupted" {
		return in, nil, staleACK()
	}
	closeCmd := Command{ID: newID("command_"), MachineID: in.Target.MachineID, SessionID: s.ID, Type: "close", Payload: map[string]any{}, CreatedAt: now}
	if err := insertCommand(ctx, tx, in.Target, closeCmd, s.ExecutionEpoch, now); err != nil {
		return in, nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE aib_cp_commands SET retired=true,updated_at=$2 WHERE session_id=$1 AND result IS NULL AND kind IN ('open','message')`, s.ID, now); err != nil {
		return in, nil, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM aib_cp_session_inbox WHERE session_id=$1 AND command_id=$2`, s.ID, in.FailedCommandID); err != nil {
		return in, nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE aib_cp_sessions SET runtime_token_hash=NULL WHERE id=$1`, s.ID); err != nil {
		return in, nil, err
	}
	s.Status = "closing"
	if err := saveSession(ctx, tx, s, now); err != nil {
		return in, nil, err
	}
	in.CloseCommandID = closeCmd.ID
	return in, append(sessionChanges(s), commandChange(closeCmd)...), nil
}
