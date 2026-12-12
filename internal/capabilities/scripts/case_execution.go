package scripts

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"slices"
	"strings"

	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

type CaseExecution struct {
	CaseID     string `json:"caseId"`
	Attempt    int64  `json:"attempt"`
	LeaseEpoch int64  `json:"leaseEpoch"`
	NodeID     string `json:"nodeId"`
}

type ExecDispatch struct {
	RunID                                                                   string
	Execution                                                               CaseExecution
	ScriptID, Scope, ProjectID, RunAs, ReservationID, MachineID, InstanceID string
	ScriptVersion                                                           int64
	RunOn, WorkspaceID, WorktreeSessionID, CandidateCommit                  string
	TimeoutSeconds                                                          int
	ApprovedInput                                                           bool
	Input                                                                   json.RawMessage
	Scopes                                                                  []string
}

type caseBinding struct {
	Execution                                      CaseExecution
	MachineID, InstanceID, Cwd, Candidate, Purpose string
	Metrics                                        []string
}

type ExecutionBinding struct {
	RunID     string
	Execution CaseExecution
}

type ScriptObservation struct {
	ScriptID, RunID, Status, Commit string
	Version                         int64
	ExitCode                        *int
	Metrics                         map[string]float64
}

// ApproveCaseScriptTx pins the owner's trusted output schema to one script version.
func (s *Store) ApproveCaseScriptTx(ctx context.Context, tx pgx.Tx, owner, id string, version int64, purpose string, metrics []string) error {
	if purpose != "read_only" && purpose != "isolated_write" && purpose != "scoped_write" || len(metrics) > 32 {
		return invalid("Invalid Case script policy.")
	}
	for i, name := range metrics {
		if !safeID(name) || slices.Contains(metrics[:i], name) {
			return invalid("Invalid metric name.")
		}
	}
	tag, err := tx.Exec(ctx, `INSERT INTO aib_script_case_approvals(script_id,version,purpose,metrics,approved_by)
 SELECT id,version,$4,coalesce($5::text[],'{}'),owner_id FROM aib_scripts WHERE id=$1 AND version=$2 AND owner_id=$3 FOR SHARE`, id, version, owner, purpose, metrics)
	if err == nil && tag.RowsAffected() == 0 {
		return missing()
	}
	return err
}

func (s *Store) EnqueueTx(ctx context.Context, tx pgx.Tx, d ExecDispatch) (ExecutionBinding, error) {
	var empty ExecutionBinding
	pinned := problem(422, "PINNED_ASSET_UNAVAILABLE", "The exact approved script version is required.")
	def, err := Load(ctx, tx, d.ScriptID, true)
	if err != nil {
		return empty, err
	}
	if def.Version != d.ScriptVersion || def.Scope != d.Scope || def.ProjectID != d.ProjectID || def.Scope == "personal" && def.OwnerID != d.RunAs || def.MachineID != "" && def.MachineID != d.MachineID {
		return empty, pinned
	}
	b := caseBinding{Execution: d.Execution, MachineID: d.MachineID, InstanceID: d.InstanceID, Candidate: d.CandidateCommit}
	err = tx.QueryRow(ctx, `SELECT purpose,metrics FROM aib_script_case_approvals WHERE script_id=$1 AND version=$2 AND approved_by=$3 FOR SHARE`, def.ID, def.Version, def.OwnerID).Scan(&b.Purpose, &b.Metrics)
	if err == pgx.ErrNoRows {
		return empty, pinned
	}
	if err != nil {
		return empty, err
	}
	if d.TimeoutSeconds < 1 || d.TimeoutSeconds > 86400 || d.RunAs == "" || b.Purpose == "scoped_write" && (!d.ApprovedInput || def.ProjectID == "") || def.ConcurrencyPolicy == "cancel_previous" {
		return empty, invalid("Invalid Case timeout, approval or concurrency policy.")
	}
	def.TimeoutSeconds = min(def.TimeoutSeconds, d.TimeoutSeconds)
	x := d.Execution
	switch d.RunOn {
	case "workspace":
		if !scriptCommitSHA.MatchString(b.Candidate) || d.WorkspaceID == "" {
			return empty, invalid("A pinned workspace candidate is required.")
		}
		err = tx.QueryRow(ctx, `SELECT meta#>>'{session,cwd}' FROM aib_cp_sessions WHERE id=$1 AND workspace_id=$2 AND project_id=$3
 AND instance_id=$4 AND coalesce(worker_machine_id,machine_id)=$5 AND meta#>>'{session,caseExecution,caseId}'=$6
 AND meta#>>'{session,worktreeBranch}'='aib/case-'||$6 AND meta#>>'{session,worktree}'='true' FOR SHARE`, d.WorktreeSessionID, d.WorkspaceID, d.ProjectID, d.InstanceID, d.MachineID, x.CaseID).Scan(&b.Cwd)
		if err == pgx.ErrNoRows {
			return empty, pinned
		}
		if err != nil {
			return empty, err
		}
	case "fleet":
		if def.ExecMode != "inline" || b.Candidate != "" || b.Purpose == "isolated_write" {
			return empty, invalid("Fleet execution requires a workspace-independent script.")
		}
	default:
		return empty, invalid("Unknown Case script location.")
	}
	run, err := s.EnqueueScript(ctx, tx, def, RunInput{Input: d.Input, MachineID: d.MachineID}, Origin{caseRunID: d.RunID, User: d.RunAs, Kind: "case", Scopes: append([]string{}, d.Scopes...)}, nil)
	if err != nil {
		return empty, err
	}
	tag, err := tx.Exec(ctx, `UPDATE aib_cp_case_placement SET state='dispatched',external_id=$1 WHERE reservation_id=$2 AND machine_id=$3 AND instance_id=$4 AND case_id=$5 AND attempt=$6 AND lease_epoch=$7 AND node_id=$8 AND state='preparing' AND harness_id IS NULL`, run.ID, d.ReservationID, d.MachineID, d.InstanceID, x.CaseID, x.Attempt, x.LeaseEpoch, x.NodeID)
	if err != nil {
		return empty, err
	}
	if tag.RowsAffected() != 1 {
		return empty, staleExecution()
	}
	_, err = tx.Exec(ctx, `UPDATE aib_script_runs SET case_binding=$2 WHERE id=$1`, run.ID, b)
	return ExecutionBinding{run.ID, x}, err
}

func staleExecution() error { return problem(409, "CASE_LEASE_STALE", "Stale Case script execution.") }
func currentCase(ctx context.Context, db pgutil.DB, r ScriptRun) error {
	b := r.binding
	x := b.Execution
	var valid bool
	err := db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_case_placement p JOIN aib_cp_machines m ON m.id=p.machine_id AND m.instance_id=p.instance_id WHERE external_id=$1 AND p.machine_id=$2 AND p.instance_id=$3 AND case_id=$4 AND attempt=$5 AND lease_epoch=$6 AND node_id=$7 AND state='dispatched' AND NOT m.revoked)`, r.ID, b.MachineID, b.InstanceID, x.CaseID, x.Attempt, x.LeaseEpoch, x.NodeID).Scan(&valid)
	if err == nil && !valid {
		return staleExecution()
	}
	return err
}

// Stopped checks the terminal report even when the lease has already
// expired. Dispatch and cancellation ACKs alone do not prove termination.
func (s *Store) Stopped(ctx context.Context, b ExecutionBinding) (bool, error) {
	r, e := LoadRun(ctx, pgutil.Executor(ctx, s.pg), b.RunID, false)
	if e != nil {
		return false, e
	}
	if r.binding == nil || r.binding.Execution != b.Execution {
		return false, staleExecution()
	}
	return Done(r.Status), nil
}

func (s *Store) Cancel(ctx context.Context, b ExecutionBinding) error {
	return pgutil.Transact(ctx, s.pg, func(tx pgx.Tx) error {
		r, err := LoadRun(ctx, tx, b.RunID, true)
		if err != nil {
			return err
		}
		if r.binding == nil || r.binding.Execution != b.Execution {
			return staleExecution()
		}
		return s.CancelScripts(ctx, tx, nil, "id=$2", "canceled", b.RunID)
	})
}

func (s *Store) Result(ctx context.Context, b ExecutionBinding) (ScriptObservation, error) {
	var out ScriptObservation
	db := pgutil.Executor(ctx, s.pg)
	r, err := LoadRun(ctx, db, b.RunID, false)
	if err != nil {
		return out, err
	}
	if r.binding == nil || r.binding.Execution != b.Execution {
		return out, staleExecution()
	}
	if err = currentCase(ctx, db, r); err != nil {
		return out, err
	}
	out = ScriptObservation{RunID: r.ID, ScriptID: r.ScriptID, Version: r.ScriptVersion, Status: r.Status, Commit: r.CommitSHA}
	if !Done(r.Status) || !r.payloadSent || r.StartedAt == nil || r.ExitCode == nil || r.Status != "succeeded" && *r.ExitCode == 0 {
		return out, nil
	}
	if r.binding.Candidate != "" && r.CommitSHA != r.binding.Candidate {
		return out, staleExecution()
	}
	out.ExitCode = r.ExitCode
	if len(r.binding.Metrics) == 0 || r.Status != "succeeded" {
		return out, nil
	}
	if r.logTruncated || r.LogBytes > 65536 {
		return out, invalid("Incomplete or oversized Case metrics.")
	}
	var stdout string
	if err = db.QueryRow(ctx, `SELECT coalesce(string_agg(chunk,'' ORDER BY seq),'') FROM aib_script_run_logs WHERE run_id=$1 AND stream='stdout'`, r.ID).Scan(&stdout); err != nil {
		return out, err
	}
	out.Metrics, err = parseMetrics(stdout, r.binding.Metrics)
	return out, err
}

// The entire stdout must be one flat object of approved numeric metrics.
func parseMetrics(stdout string, names []string) (map[string]float64, error) {
	bad := errors.New("invalid or unapproved Case script metrics")
	dec := json.NewDecoder(strings.NewReader(stdout))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, bad
	}
	values := map[string]float64{}
	for dec.More() {
		key, err := dec.Token()
		name, ok := key.(string)
		if err != nil || !ok || !slices.Contains(names, name) {
			return nil, bad
		}
		if _, dup := values[name]; dup {
			return nil, bad
		}
		v, err := dec.Token()
		n, ok := v.(float64)
		if err != nil || !ok || math.Abs(n) > 1e15 {
			return nil, bad
		}
		values[name] = n
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') || len(values) != len(names) {
		return nil, bad
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, bad
	}
	return values, nil
}
