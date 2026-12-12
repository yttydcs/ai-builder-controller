package messaging

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/jackc/pgx/v5"
	"strings"
)

func (s *Store) Runs(ctx context.Context, a Actor, r Request, snapshot BatchSnapshot) (int, any, error) {
	db, id, pattern, raw := s.Pool, r.ID, r.Pattern, r.Body
	switch pattern {
	case "GET /api/v1/messages/runs":
		project := r.Query.Get("projectId")
		scope, err := MessageScope(r.Query.Get("scope"), project)
		if err != nil {
			return 0, nil, err
		}
		if err := a.CheckScope(scope, project); err != nil {
			return 0, nil, err
		}
		if a.Role(scope, a.UserID, project) == "" {
			return 0, nil, Forbidden()
		}
		rows, err := db.Query(ctx, "SELECT "+BatchRunFields+BatchCounts+` WHERE r.project_id=$1 AND r.scope=$3 AND ($3<>'personal' OR r.owner_id=$2)
 ORDER BY r.created_at DESC,r.id LIMIT $4`, project, a.UserID, scope, messageLimit(r.Query.Get("limit")))
		if err != nil {
			return 0, nil, err
		}
		runs, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (MessageBatchRun, error) { return ScanBatchRun(row, true) })
		return 200, map[string]any{"runs": runs}, err
	case "POST /api/v1/messages/runs":
		var in MessageBatchInput
		if err := s.control.Decode(raw, &in); err != nil {
			return 0, nil, err
		}
		run, err := s.createMessageRun(ctx, a, in, snapshot)
		return 201, map[string]any{"run": run}, err
	case "GET /api/v1/messages/runs/{id}":
		var run MessageBatchRun
		var items []MessageWorkItem
		err := pgx.BeginTxFunc(ctx, db, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
			var err error
			run, err = LoadMessageRun(ctx, tx, id)
			if err != nil {
				return err
			}
			rows, err := tx.Query(ctx, "SELECT "+MessageWorkItemFields+" FROM aib_work_items WHERE run_id=$1 ORDER BY item_key,id", id)
			if err != nil {
				return err
			}
			items, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (MessageWorkItem, error) { return ScanMessageWorkItem(row) })
			return err
		})
		if err != nil {
			return 0, nil, err
		}
		if err := a.CheckScope(run.Scope, run.ProjectID); err != nil {
			return 0, nil, err
		}
		if a.Role(run.Scope, run.OwnerID, run.ProjectID) == "" {
			return 0, nil, missing()
		}
		return 200, map[string]any{"run": run, "items": items}, nil
	}
	run, err := LoadMessageRun(ctx, db, id)
	if err != nil {
		return 0, nil, err
	}
	if err := a.CheckScope(run.Scope, run.ProjectID); err != nil {
		return 0, nil, err
	}
	role := a.Role(run.Scope, run.OwnerID, run.ProjectID)
	if role == "" {
		return 0, nil, missing()
	}
	if !editable(role) || a.UserID != run.OwnerID && !manageable(role) {
		return 0, nil, Forbidden()
	}
	action := pattern[strings.LastIndexByte(pattern, '/')+1:]
	run, retried, err := s.changeMessageRun(ctx, id, action)
	result := map[string]any{"run": run}
	if action == "retry-failed" {
		result["retried"] = retried
	}
	return 200, result, err
}

func (s *Store) createMessageRun(ctx context.Context, a Actor, in MessageBatchInput, snapshot BatchSnapshot) (MessageBatchRun, error) {
	scope, err := MessageScope(in.Scope, in.ProjectID)
	if err != nil {
		return MessageBatchRun{}, err
	}
	if err := a.CheckScope(scope, in.ProjectID); err != nil {
		return MessageBatchRun{}, err
	}
	if !editable(a.Role(scope, a.UserID, in.ProjectID)) || !contract.AllowsModule(a.Scopes, "scripts") {
		return MessageBatchRun{}, Forbidden()
	}
	in.Name = strings.TrimSpace(in.Name)
	if !label(in.Name, 200) || in.TargetKind != "script" || !safeID(in.TargetID) {
		return MessageBatchRun{}, invalid("Provide a run name and a valid script target.")
	}
	if in.MaxConcurrency == 0 {
		in.MaxConcurrency = 1
	}
	if in.MaxConcurrency < 1 || in.MaxConcurrency > 50 {
		return MessageBatchRun{}, invalid("maxConcurrency must be between 1 and 50.")
	}
	db := s.Pool
	script, err := s.control.Script(ctx, db, in.TargetID, false)
	if err != nil {
		return MessageBatchRun{}, err
	}
	if script.Scope != scope || script.ProjectID != in.ProjectID || !editable(a.Role(script.Scope, script.OwnerID, script.ProjectID)) {
		return MessageBatchRun{}, Forbidden()
	}
	if script.Scope == "system" && !s.control.ScriptAuthorized(a.UserID, script) {
		return MessageBatchRun{}, Forbidden()
	}
	if script.ConcurrencyPolicy == "cancel_previous" {
		return MessageBatchRun{}, invalid("Batch targets require a script concurrency policy that preserves queued items.")
	}
	if in.SummaryRouteID != "" {
		route, err := s.LoadRoute(ctx, db, in.SummaryRouteID)
		if err != nil {
			return MessageBatchRun{}, err
		}
		if route.Scope != scope || route.ProjectID != in.ProjectID || !editable(a.Role(route.Scope, route.OwnerID, route.ProjectID)) {
			return MessageBatchRun{}, Forbidden()
		}
	}
	run := MessageBatchRun{Scope: scope, ProjectID: in.ProjectID, OwnerID: a.UserID, Name: in.Name, SourceKind: in.SourceKind,
		SourceRef: in.SourceRef, TargetKind: in.TargetKind, TargetID: script.ID, TargetName: script.Name, Status: "running",
		MaxConcurrency: in.MaxConcurrency, WritebackConfig: in.WritebackConfig, SummaryRouteID: in.SummaryRouteID, AllowedScopes: a.Scopes}
	var items []MessageWorkItem
	switch in.SourceKind {
	case "manual_items":
		if in.WritebackConfig.Enabled || len(in.ManualItems) < 1 || len(in.ManualItems) > MessageRunItemLimit {
			return MessageBatchRun{}, invalid("Manual batches require 1 to 500 items and cannot write back to a table.")
		}
		seen := map[string]bool{}
		for _, in := range in.ManualItems {
			if !label(in.ItemKey, 256) || seen[in.ItemKey] || len(in.Input) > 256<<10 {
				return MessageBatchRun{}, invalid("Every manual item requires a unique bounded itemKey and input JSON of at most 256 KiB.")
			}
			seen[in.ItemKey] = true
			if len(in.Input) == 0 {
				in.Input = json.RawMessage("{}")
			}
			items = append(items, MessageWorkItem{ItemKey: in.ItemKey, InputSnapshot: in.Input})
		}
		run.SourceName = "Manual items"
	case "table_view":
		if !contract.AllowsModule(a.Scopes, "tables") {
			return MessageBatchRun{}, Forbidden()
		}
		in.Scope = scope
		run.SourceName, items, err = snapshot(ctx, in)
		if err != nil {
			return MessageBatchRun{}, err
		}
	default:
		return MessageBatchRun{}, invalid("sourceKind must be table_view or manual_items.")
	}
	run.ID, err = newID("mrun_")
	if err != nil {
		return MessageBatchRun{}, err
	}
	now := s.now()
	run.CreatedAt, run.UpdatedAt = now, now
	run.TotalItems, run.PendingItems = len(items), len(items)
	err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO aib_runs
 (id,scope,project_id,owner_id,name,source_kind,source_ref,source_name,target_kind,target_id,target_name,status,max_concurrency,
 writeback_config,summary_route_id,allowed_scopes,created_at,updated_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$17)`,
			run.ID, run.Scope, run.ProjectID, run.OwnerID, run.Name, run.SourceKind, run.SourceRef, run.SourceName,
			run.TargetKind, run.TargetID, run.TargetName, run.Status, run.MaxConcurrency, run.WritebackConfig, run.SummaryRouteID, run.AllowedScopes, now)
		if err != nil {
			return err
		}
		batch := &pgx.Batch{}
		for _, item := range items {
			id, err := newID("mitem_")
			if err != nil {
				return err
			}
			batch.Queue(`INSERT INTO aib_work_items(id,run_id,item_key,status,input_snapshot,input_version,created_at,updated_at)
 VALUES($1,$2,$3,'pending',$4,$5,$6,$6)`, id, run.ID, item.ItemKey, item.InputSnapshot, item.InputVersion, now)
		}
		return tx.SendBatch(ctx, batch).Close()
	})
	if err == nil {
		s.SignalBatch()
	}
	return run, err
}

func (s *Store) changeMessageRun(ctx context.Context, id, action string) (run MessageBatchRun, retried int64, err error) {
	err = pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		current, err := ScanBatchRun(tx.QueryRow(ctx, "SELECT "+BatchRunFields+" FROM aib_runs r WHERE r.id=$1 FOR UPDATE", id), false)
		if err != nil {
			return err
		}
		now, status := s.now(), current.Status
		completed := false
		finished := current.FinishedAt
		switch action {
		case "pause":
			if status != "running" && status != "paused" {
				return conflict("Only active runs can be paused.")
			}
			status = "paused"
		case "resume":
			if status != "paused" && status != "running" {
				return conflict("Only paused runs can be resumed.")
			}
			status = "running"
		case "cancel":
			if status == "completed" || status == "completed_with_errors" {
				return conflict("This run already finished.")
			}
			if status != "canceled" {
				if err := s.cancelBatchScripts(ctx, tx, id); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `UPDATE aib_work_items SET status='canceled',result_ref=script_run_id,updated_at=$2
 WHERE run_id=$1 AND status IN ('pending','running')`, id, now); err != nil {
					return err
				}
				status, finished, completed = "canceled", &now, true
			}
		case "retry-failed":
			if status == "canceled" {
				return conflict("Canceled runs cannot retry items.")
			}
			tag, err := tx.Exec(ctx, `UPDATE aib_work_items SET status='pending',script_run_id='',result_ref='',output_summary='',
 writeback_status='none',last_error='',updated_at=$2 WHERE run_id=$1 AND status='failed'`, id, now)
			if err != nil {
				return err
			}
			retried = tag.RowsAffected()
			if retried > 0 && status != "paused" {
				status, finished = "running", nil
			}
		default:
			return missing()
		}
		var version int64
		err = tx.QueryRow(ctx, `UPDATE aib_runs SET status=$2,updated_at=$3,finished_at=$4,
 completion_version=completion_version+CASE WHEN $5 THEN 1 ELSE 0 END WHERE id=$1 RETURNING completion_version`,
			id, status, now, finished, completed).Scan(&version)
		if err != nil {
			return err
		}
		run, err = LoadMessageRun(ctx, tx, id)
		if err == nil && completed {
			err = s.EmitMessageRunSummary(ctx, tx, run, version)
		}
		return err
	})
	if err == nil {
		s.SignalBatch()
		s.Signal()
		s.SignalBulk()
	}
	return
}
func (s *Store) cancelBatchScripts(ctx context.Context, tx pgx.Tx, id string) error {
	rows, err := tx.Query(ctx, "SELECT script_run_id FROM aib_work_items WHERE run_id=$1 AND status='running'", id)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	return s.control.CancelScripts(ctx, tx, ids)
}

func (s *Store) advanceMessageBatchCandidate(ctx context.Context, candidate MessageBatchCandidate) (bool, error) {
	// Read authority before acquiring any SQL row locks. Script edits and the
	// runner can acquire SQL locks while holding the runtime lock.
	db := s.Pool
	var api *apiError
	worked := false
	script, err := s.control.Script(ctx, db, candidate.TargetID, false)
	if err != nil && (!errors.As(err, &api) || api.Status != 404) {
		return false, err
	}
	allowed := false
	if err == nil && script.Scope == candidate.Scope && script.ProjectID == candidate.ProjectID && script.ConcurrencyPolicy != "cancel_previous" {
		allowed = s.control.ScriptAuthorized(candidate.OwnerID, script)
	}
	err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		run, err := ScanBatchRun(tx.QueryRow(ctx, "SELECT "+BatchRunFields+` FROM aib_runs r WHERE r.id=$1 AND r.status IN ('running','paused')
 FOR UPDATE OF r SKIP LOCKED`, candidate.Id), false)
		if errors.As(err, &api) && api.Status == 404 {
			return nil
		}
		if err != nil {
			return err
		}
		var running int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM aib_work_items WHERE run_id=$1 AND status='running'", run.ID).Scan(&running); err != nil {
			return err
		}
		if running >= run.MaxConcurrency {
			return nil
		}
		if run.Status == "paused" {
			var pending bool
			if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM aib_work_items WHERE run_id=$1 AND status='pending')", run.ID).Scan(&pending); err != nil {
				return err
			}
			if pending || running != 0 {
				return nil
			}
			worked = true
			return s.CompleteMessageRun(ctx, tx, run.ID)
		}
		worked = true
		item, err := ScanMessageWorkItem(tx.QueryRow(ctx, "SELECT "+MessageWorkItemFields+` FROM aib_work_items
 WHERE run_id=$1 AND status='pending' ORDER BY attempts,created_at,item_key LIMIT 1 FOR UPDATE`, run.ID))
		if errors.Is(err, pgx.ErrNoRows) {
			return s.CompleteMessageRun(ctx, tx, run.ID)
		}
		if err != nil {
			return err
		}
		now := s.now()
		current, err := s.control.Script(ctx, tx, run.TargetID, true)
		if err != nil && (!errors.As(err, &api) || api.Status != 404) {
			return err
		}
		if err == nil && current.Version != script.Version {
			// Re-read the script and its live authority on the next pass.
			worked = false
			return nil
		}
		allowed = allowed && err == nil
		if !allowed {
			_, err := tx.Exec(ctx, `UPDATE aib_work_items SET status='failed',attempts=attempts+1,
 last_error='The script is unavailable, no longer authorized, or configured to cancel previous runs.',updated_at=$2
 WHERE id=$1`, item.ID, now)
			return err
		}
		var realtimeWaiting bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (`+MessageBatchRealtimeWork+`) FROM aib_runs r WHERE r.id=$2`,
			now, run.ID).Scan(&realtimeWaiting); err != nil {
			return err
		}
		if realtimeWaiting {
			worked = false
			return nil
		}
		queued, _, err := current.Enqueue(ctx, tx, ScriptLaunch{User: run.OwnerID, Kind: "batch", Scopes: run.AllowedScopes, Bulk: true, Input: item.InputSnapshot})
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE aib_work_items SET status='running',attempts=attempts+1,script_run_id=$2,updated_at=$3 WHERE id=$1`,
			item.ID, queued, now); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "UPDATE aib_runs SET updated_at=$2 WHERE id=$1", run.ID, now)
		return err
	})
	if worked && err == nil {
		s.control.WakeScripts()
		s.Signal()
		s.SignalBulk()
	}
	return worked, err
}

func LockRunningItem(ctx context.Context, tx pgx.Tx, runID string, item MessageWorkItem) error {
	var status string
	err := tx.QueryRow(ctx, `SELECT w.status FROM aib_runs r JOIN aib_work_items w ON w.run_id=r.id
 WHERE r.id=$1 AND w.id=$2 AND w.script_run_id=$3 FOR UPDATE OF r,w`, runID, item.ID, item.ScriptRunID).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && status != "running" {
		return ErrMessageItemChanged
	}
	if err != nil {
		return err
	}

	return nil
}
