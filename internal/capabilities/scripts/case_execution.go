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
	PreparedCwd                                                             string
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
	FailureReason                   string
	Version                         int64
	ExitCode                        *int
	Metrics                         map[string]float64
}

func (s *Store) EnqueueTx(ctx context.Context, tx pgx.Tx, d ExecDispatch) (ExecutionBinding, error) {
	var empty ExecutionBinding
	var def ScriptDetail
	err := tx.QueryRow(ctx, `SELECT d.id,d.scope,d.project_id,d.owner_id,d.name,d.max_parallel,d.allowed_scopes,d.milestones,
 v.version,v.runtime,v.exec_mode,v.code,v.repo_branch,v.machine_id,v.concurrency_policy,v.timeout_seconds,v.env_vars,v.case_purpose,v.case_metrics,v.authorized_by
 FROM aib_scripts d JOIN aib_script_versions v ON v.script_id=d.id
 WHERE d.id=$1 AND v.version=$2 AND d.scope=$3 AND d.project_id=$4 AND ($3<>'personal' OR d.owner_id=$5) AND v.case_purpose<>'' FOR UPDATE OF d`,
		d.ScriptID, d.ScriptVersion, d.Scope, d.ProjectID, d.RunAs).Scan(&def.ID, &def.Scope, &def.ProjectID, &def.OwnerID, &def.Name, &def.MaxParallel, &def.allowedScopes, &def.Milestones,
		&def.Version, &def.Runtime, &def.ExecMode, &def.Code, &def.RepoBranch, &def.MachineID, &def.ConcurrencyPolicy, &def.TimeoutSeconds, &def.EnvVars, &def.CasePurpose, &def.CaseMetrics, &def.AuthorizedBy)
	if err == pgx.ErrNoRows {
		return empty, problem(422, "PINNED_ASSET_UNAVAILABLE", "Script version missing or casePurpose is empty.")
	}
	if err != nil {
		return empty, err
	}
	if def.MachineID != "" && def.MachineID != d.MachineID {
		return empty, problem(409, "SCRIPT_MACHINE_UNAVAILABLE", "Script requires machine "+def.MachineID)
	}
	b := caseBinding{Execution: d.Execution, MachineID: d.MachineID, InstanceID: d.InstanceID, Candidate: d.CandidateCommit, Purpose: def.CasePurpose, Metrics: def.CaseMetrics}
	if d.TimeoutSeconds < 1 || d.TimeoutSeconds > 86400 || d.RunAs == "" || b.Purpose == "scoped_write" && !d.ApprovedInput || def.ConcurrencyPolicy == "cancel_previous" {
		return empty, invalid("Invalid Case timeout, approval or concurrency policy.")
	}
	def.TimeoutSeconds = min(def.TimeoutSeconds, d.TimeoutSeconds)
	x := d.Execution
	switch d.RunOn {
	case "workspace":
		if !scriptCommitSHA.MatchString(b.Candidate) || d.WorkspaceID == "" {
			return empty, invalid("A pinned workspace candidate is required.")
		}
		if d.PreparedCwd != "" {
			b.Cwd = d.PreparedCwd
			break
		}
		err = tx.QueryRow(ctx, `SELECT meta#>>'{session,cwd}' FROM aib_cp_sessions WHERE id=$1 AND workspace_id=$2 AND project_id=$3
 AND instance_id=$4 AND coalesce(worker_machine_id,machine_id)=$5 AND meta#>>'{session,caseExecution,caseId}'=$6
 AND meta#>>'{session,worktreeBranch}'='aib/case-'||$6 AND meta#>>'{session,worktree}'='true' FOR SHARE`, d.WorktreeSessionID, d.WorkspaceID, d.ProjectID, d.InstanceID, d.MachineID, x.CaseID).Scan(&b.Cwd)
		if err == pgx.ErrNoRows {
			return empty, problem(409, "SCRIPT_MACHINE_UNAVAILABLE", "Worktree unavailable on selected machine.")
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
	if r.logTruncated {
		out.FailureReason = "case_metrics_truncated"
		return out, nil
	}
	if r.LogBytes > 65536 {
		out.FailureReason = "case_metrics_too_large"
		return out, nil
	}
	var stdout string
	if err = db.QueryRow(ctx, `SELECT coalesce(string_agg(chunk,'' ORDER BY seq),'') FROM aib_script_run_logs WHERE run_id=$1 AND stream='stdout'`, r.ID).Scan(&stdout); err != nil {
		return out, err
	}
	out.Metrics, err = parseMetrics(stdout, r.binding.Metrics)
	if err != nil {
		out.FailureReason = err.Error()
	}
	return out, nil
}

// Accept a final JSON line after logs, or a single pretty-printed object.
// Only declared numeric fields become facts. Never include stdout in failure reasons.
func parseMetrics(stdout string, names []string) (map[string]float64, error) {
	bad := errors.New("invalid_case_metrics")
	stdout = strings.TrimSpace(stdout)
	if last := strings.TrimSpace(stdout[strings.LastIndexByte(stdout, '\n')+1:]); strings.HasPrefix(last, "{") {
		stdout = last
	}
	dec := json.NewDecoder(strings.NewReader(stdout))
	dec.UseNumber()
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, bad
	}
	values := map[string]float64{}
	seen := map[string]bool{}
	for dec.More() {
		key, err := dec.Token()
		name, ok := key.(string)
		if err != nil || !ok || seen[name] {
			return nil, bad
		}
		seen[name] = true
		v, err := dec.Token()
		if _, nested := v.(json.Delim); err != nil || nested {
			return nil, bad
		}
		if !slices.Contains(names, name) {
			continue
		}
		number, ok := v.(json.Number)
		if !ok {
			return nil, errors.New("invalid_case_metric_value")
		}
		n, err := number.Float64()
		if err != nil || math.Abs(n) > 1e15 {
			return nil, errors.New("invalid_case_metric_value")
		}
		values[name] = n
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return nil, bad
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, bad
	}
	if len(values) != len(names) {
		return nil, errors.New("missing_case_metrics")
	}
	return values, nil
}
