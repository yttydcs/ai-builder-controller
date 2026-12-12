package scripts

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/jackc/pgx/v5"
	"log/slog"
	"slices"
	"strings"
	"unicode/utf8"
)

type NodeEvent struct {
	InstanceID   string          `json:"instanceId"`
	Seq          int             `json:"seq"`
	Type         string          `json:"type"`
	Stream       string          `json:"stream,omitempty"`
	Chunk        string          `json:"chunk,omitempty"`
	Status       string          `json:"status,omitempty"`
	ExitCode     *int            `json:"exitCode,omitempty"`
	ErrorMessage string          `json:"errorMessage,omitempty"`
	CommitSHA    string          `json:"commitSha,omitempty"`
	Progress     json.RawMessage `json:"progress,omitempty"`
}

func (s *Store) ScriptCommands(ctx context.Context, machine, instance string) ([]NodeCommand, error) {
	rows, err := s.pg.Query(ctx, `SELECT id,status,dispatched_at,case_binding FROM aib_script_runs
		WHERE worker_machine_id=$1 AND instance_id=$2 AND (status='starting' OR status='canceling' AND NOT cancel_ack)
		ORDER BY (status='canceling') DESC,dispatched_at,id LIMIT 256`, machine, instance)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (cmd NodeCommand, err error) {
		var id, status string
		var binding *caseBinding
		err = row.Scan(&id, &status, &cmd.CreatedAt, &binding)
		cmd.MachineID = machine
		cmd.Type, cmd.ID = "script_start", id+"_start"
		if status == "canceling" {
			cmd.Type, cmd.ID = "script_cancel", id+"_cancel"
		}
		cmd.Payload = map[string]any{"runId": id}
		if binding != nil {
			cmd.Payload["caseExecution"] = binding.Execution
		}
		return
	})
}

func ScriptCommandRunID(id string) (string, bool) {
	for _, suffix := range []string{"_start", "_cancel"} {
		if run, ok := strings.CutSuffix(id, suffix); ok && ValidScriptID(run, "srun_") {
			return run, true
		}
	}
	return "", false
}

func (s *Store) ScriptCommandResult(ctx context.Context, machine, id, commandID string, raw []byte) (int, any, error) {
	var input struct {
		OK    *bool  `json:"ok"`
		Error string `json:"error,omitempty"`
	}
	if err := s.control.Decode(raw, &input); err != nil {
		return 0, nil, err
	}
	if input.OK == nil {
		return 0, nil, invalid("A script command receipt requires ok.")
	}
	run, err := LoadRun(ctx, s.pg, id, false)
	if err != nil {
		return 0, nil, DBError(err)
	}
	if run.WorkerMachineID != machine {
		return 0, nil, problem(403, "COMMAND_FORBIDDEN", "This command belongs to another machine.")
	}
	if strings.HasSuffix(commandID, "_cancel") && *input.OK {
		_, err = s.pg.Exec(ctx, "UPDATE aib_script_runs SET cancel_ack=true WHERE id=$1", id)
		if err != nil {
			return 0, nil, DBError(err)
		}
	}
	return 200, map[string]bool{"ok": true}, nil
}

func (s *Store) ScriptPayload(ctx context.Context, rt Runtime, machine, instance, id string) (any, error) {
	if !ValidScriptID(id, "srun_") {
		return nil, missing()
	}
	db := s.pg
	r, err := LoadRun(ctx, db, id, false)
	if err != nil {
		return nil, err
	}
	if r.WorkerMachineID != machine || r.Instance != instance {
		return nil, problem(403, "SCRIPT_NODE_FORBIDDEN", "This Node instance does not own the run.")
	}
	cancelled := func(reason string) (any, error) {
		if !Done(r.Status) {
			if err := s.CancelScripts(ctx, db, nil, "id=$2", reason, r.ID); err != nil {
				return nil, err
			}
		}
		return map[string]any{"canceled": true, "cancelReason": reason}, nil
	}
	if !scriptExecutionsActive(r.Status) || r.Status == "canceling" {
		reason := r.cancelReason
		if reason == "" {
			reason = "canceled"
		}
		return cancelled(reason)
	}
	if !rt.Authorized(r) {
		return cancelled("canceled")
	}
	if r.Deadline == nil || !s.now().Before(*r.Deadline) {
		return cancelled("timed_out")
	}
	var def ScriptDetail
	if err = json.Unmarshal(r.Definition, &def); err != nil {
		return nil, err
	}
	workspace, ok := rt.Workspace(def, r, machine)
	if !ok {
		return cancelled("canceled")
	}
	env := map[string]string{}
	secrets := []string{}
	token := s.ScriptToken(r)
	for _, entry := range def.EnvVars {
		switch {
		case entry.IsSecret && len(entry.SecretValueSealed) > 0:
			plaintext, err := s.control.Unseal(entry.SecretValueSealed)
			if err != nil {
				return nil, err
			}
			env[entry.Name] = string(plaintext)
			secrets = append(secrets, string(plaintext))
		case !entry.IsSecret && entry.Value != nil:
			env[entry.Name] = *entry.Value
		}
	}
	env["AIB_SCRIPT_RUN_ID"] = r.ID
	endpoint := rt.Endpoint(machine)
	payload := map[string]any{
		"runId": r.ID, "projectId": r.ProjectID, "runtime": def.Runtime, "execMode": def.ExecMode, "code": def.Code,
		"branch": r.branch, "deadline": r.Deadline, "timeoutSeconds": def.TimeoutSeconds,
		"env": env, "secrets": secrets, "sessionToken": token, "runtimeEndpoint": endpoint,
		"input": r.InputPayload, "hopCount": r.HopCount, "cwd": workspace.Cwd,
		"locationMode": workspace.LocationMode, "repoManifest": workspace.RepoManifest,
	}
	if r.binding != nil {
		if err := currentCase(ctx, db, r); err != nil {
			return nil, err
		}
		payload["caseExecution"] = r.binding.Execution
		if r.binding.Candidate != "" {
			payload["candidateCommit"] = r.binding.Candidate
			payload["cwd"] = r.binding.Cwd
		}
	} else if def.ExecMode == "repo" && workspace.LocationMode == "managed" {
		if err = rt.GitCredentials(r.ProjectID, machine, payload); err != nil {
			return nil, err
		}
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	if len(encoded) > 1<<20 {
		return nil, problem(413, "SCRIPT_PAYLOAD_TOO_LARGE", "Reduce the script, environment or event input to fit the Node's 1 MiB payload.")
	}
	if _, err = db.Exec(ctx, "UPDATE aib_script_runs SET payload_sent=true WHERE id=$1", id); err != nil {
		return nil, err
	}
	return json.RawMessage(encoded), nil
}

func (s *Store) ApplyScriptEvent(ctx context.Context, rt Runtime, machine string, id string, in NodeEvent) error {
	db := s.pg
	released := false
	var activity ScriptRun
	err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		run, err := LoadRun(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if run.WorkerMachineID != machine || run.Instance != in.InstanceID {
			return problem(403, "SCRIPT_NODE_FORBIDDEN", "This Node instance does not own the run.")
		}
		if run.binding != nil && run.Status != "canceling" {
			if err := currentCase(ctx, tx, run); err != nil {
				return err
			}
		}
		if Done(run.Status) || in.Seq <= run.eventSeq {
			return nil
		}
		if in.Seq != run.eventSeq+1 || !scriptExecutionsActive(run.Status) {
			return conflict("Script events must arrive in run order.")
		}
		now := s.now().UTC()
		if in.CommitSHA != "" && !scriptCommitSHA.MatchString(in.CommitSHA) {
			return invalid("Invalid Git commit SHA.")
		}
		switch in.Type {
		case "started":
			if !run.payloadSent || run.StartedAt != nil {
				return conflict("The script run cannot start again.")
			}
			_, err = tx.Exec(ctx, `UPDATE aib_script_runs SET status=CASE WHEN status='canceling' THEN status ELSE 'running' END,
				started_at=$2,commit_sha=$3,event_seq=$4 WHERE id=$1`, id, now, in.CommitSHA, in.Seq)
		case "log":
			if in.Stream != "stdout" && in.Stream != "stderr" && in.Stream != "system" || len(in.Chunk) > 32<<10 || !utf8.ValidString(in.Chunk) {
				return invalid("Invalid script log chunk.")
			}
			chunk, stream := in.Chunk, in.Stream
			if chunk != scriptLogTrailer || stream != "system" {
				chunk, err = s.redactScriptEvent(run, chunk)
				if err != nil {
					return err
				}
			}
			if !run.logTruncated {
				if chunk == scriptLogTrailer && stream == "system" || len(chunk) > scriptLogLimit-len(scriptLogTrailer)-int(run.LogBytes) {
					run.logTruncated = true
					chunk, stream = scriptLogTrailer, "system"
				}
				if chunk != "" {
					if _, err = tx.Exec(ctx, "INSERT INTO aib_script_run_logs(run_id,seq,stream,chunk,created_at) VALUES($1,$2,$3,$4,$5)", id, in.Seq, stream, chunk, now); err != nil {
						return err
					}
					run.LogBytes += int64(len(chunk))
				}
			}
			_, err = tx.Exec(ctx, "UPDATE aib_script_runs SET event_seq=$2,log_bytes=$3,log_truncated=$4 WHERE id=$1", id, in.Seq, run.LogBytes, run.logTruncated)
		case "progress":
			// Progress is advisory. A malformed stdout update must not block
			// the next durable event (in particular, the exit report).
			if run.Status != "canceling" {
				var update scriptProgressUpdate
				update, err = s.decodeScriptProgress(run, in.Progress)
				if err == nil {
					run.Progress, err = mergeScriptProgress(run.Progress, update, now)
				}
				if err != nil {
					var api *apiError
					if !errors.As(err, &api) || api.Status != 400 {
						return err
					}
					slog.Warn("ignored invalid script stdout progress", "runId", id)
				} else {
					activity = run
					if _, err = tx.Exec(ctx, "UPDATE aib_script_runs SET progress=$2 WHERE id=$1", id, run.Progress); err != nil {
						return err
					}
				}
			}
			_, err = tx.Exec(ctx, "UPDATE aib_script_runs SET event_seq=$2 WHERE id=$1", id, in.Seq)
		case "finished":
			if !Done(in.Status) || !bounded(in.ErrorMessage, 2048) ||
				in.Status == "succeeded" && (in.ExitCode == nil || *in.ExitCode != 0) {
				return invalid("Invalid script terminal result.")
			}
			if run.cancelReason == "timed_out" && in.Status == "canceled" {
				in.Status = "timed_out"
			}
			var message string
			message, err = s.redactScriptEvent(run, in.ErrorMessage)
			if err != nil {
				return err
			}
			if in.CommitSHA == "" {
				in.CommitSHA = run.CommitSHA
			}
			if err = rt.Failure(ctx, tx, run, in.Status, message); err != nil {
				return err
			}
			run.Status, run.ExitCode, run.FinishedAt = in.Status, in.ExitCode, &now
			run.Progress = finishScriptProgress(run.Progress, run.Status, now)
			_, err = tx.Exec(ctx, `UPDATE aib_script_runs SET status=$2,exit_code=$3,error_message=$4,commit_sha=$5,finished_at=$6,
				event_seq=$7,progress=$8,definition=NULL WHERE id=$1`, id, in.Status, in.ExitCode, message, in.CommitSHA, now, in.Seq, run.Progress)
			activity, released = run, err == nil
		default:
			return invalid("Use started, log, progress or finished script events.")
		}
		return err
	})
	if err == nil {
		s.emitScriptRunActivity(activity)
	}
	if err == nil && released {
		d := s
		d.slotsMu.Lock()
		d.active[machine] = max(0, d.active[machine]-1)
		d.slotsMu.Unlock()
		rt.Touch(machine, s.now().UTC())
		d.Signal()
		s.control.RunFinished()
	}
	return err
}

func (s *Store) redactScriptEvent(run ScriptRun, text string) (string, error) {
	if text == "" {
		return "", nil
	}
	secrets, err := s.scriptEventSecrets(run)
	if err != nil {
		return "", err
	}
	return redactScriptText(text, secrets), nil
}

func (s *Store) scriptEventSecrets(run ScriptRun) ([]string, error) {
	var d ScriptDetail
	if err := json.Unmarshal(run.Definition, &d); err != nil {
		return nil, err
	}
	secrets := []string{s.ScriptToken(run)}
	for _, entry := range d.EnvVars {
		if len(entry.SecretValueSealed) > 0 {
			raw, err := s.control.Unseal(entry.SecretValueSealed)
			if err != nil {
				return nil, err
			}
			if len(raw) > 0 {
				secrets = append(secrets, string(raw))
			}
		}
	}
	slices.SortFunc(secrets, func(a, b string) int { return len(b) - len(a) })
	return secrets, nil
}

func redactScriptText(text string, secrets []string) string {
	for _, entry := range secrets {
		text = strings.ReplaceAll(text, entry, "[redacted]")
	}
	return strings.ReplaceAll(text, "\x00", "�")
}
