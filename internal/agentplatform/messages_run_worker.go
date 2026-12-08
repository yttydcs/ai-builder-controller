package agentplatform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

var errMessageItemChanged = errors.New("batch work item changed before writeback")

func (s *Server) runMessageBatches(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for ctx.Err() == nil {
		job, cancel := context.WithTimeout(ctx, 15*time.Second)
		worked, err := s.advanceMessageBatch(job)
		cancel()
		if worked && err == nil {
			continue
		}
		if err != nil && ctx.Err() == nil {
			log.Print("could not advance message batch")
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-s.messages.batchWake:
		}
	}
}

const messageBatchRealtimeWork = `
 SELECT 1 FROM aib_event_deliveries d WHERE d.lane='realtime' AND d.target_kind='script' AND d.target_id=r.target_id
 AND d.status IN ('pending','delivering') AND (d.status='delivering' OR d.next_retry_at<=$1)
 UNION ALL
 SELECT 1 FROM aib_script_runs sr WHERE sr.script_id=r.target_id AND sr.status='queued' AND sr.queue_priority=0
 AND sr.triggered_by_kind NOT IN ('batch','bulk')`

func (s *Server) advanceMessageBatch(ctx context.Context) (bool, error) {
	worked, err := s.finishNextMessageItem(ctx)
	if worked || err != nil {
		return worked, err
	}
	db := s.messages.pg
	rows, err := db.Query(ctx, `SELECT r.id,r.target_id,r.scope,r.project_id,r.owner_id FROM aib_runs r
 WHERE (r.status='running' AND (SELECT count(*) FROM aib_work_items WHERE run_id=r.id AND status='running') < r.max_concurrency
  AND EXISTS (SELECT 1 FROM aib_work_items WHERE run_id=r.id AND status='pending')
  AND NOT EXISTS (`+messageBatchRealtimeWork+`))
 OR (r.status IN ('running','paused') AND NOT EXISTS (SELECT 1 FROM aib_work_items WHERE run_id=r.id AND status IN ('pending','running')))
 ORDER BY r.updated_at,r.id`, s.now())
	if err != nil {
		return false, err
	}
	candidates, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (candidate messageBatchCandidate, err error) {
		err = row.Scan(&candidate.id, &candidate.targetID, &candidate.scope, &candidate.projectID, &candidate.ownerID)
		return
	})
	if err != nil {
		return false, err
	}
	for _, candidate := range candidates {
		worked, err := s.advanceMessageBatchCandidate(ctx, candidate)
		if worked || err != nil {
			return worked, err
		}
	}
	return false, nil
}

type messageBatchCandidate struct {
	id, targetID, scope, projectID, ownerID string
}

func (s *Server) advanceMessageBatchCandidate(ctx context.Context, candidate messageBatchCandidate) (bool, error) {
	// Read authority before acquiring any SQL row locks. Script edits and the
	// runner can acquire SQL locks while holding the runtime lock.
	db := s.messages.pg
	var api *apiError
	worked := false
	script, err := loadScript(ctx, db, candidate.targetID, false)
	if err != nil && (!errors.As(err, &api) || api.status != 404) {
		return false, err
	}
	allowed := false
	if err == nil && script.Scope == candidate.scope && script.ProjectID == candidate.projectID && script.ConcurrencyPolicy != "cancel_previous" {
		s.store.mu.Lock()
		allowed = scriptRunAuthority(&s.store.state, ScriptRun{Scope: script.Scope, ProjectID: candidate.projectID, TriggeredByUser: candidate.ownerID,
			ownerID: script.OwnerID, authorizedBy: script.AuthorizedBy})
		s.store.mu.Unlock()
	}
	err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		run, err := scanBatchRun(tx.QueryRow(ctx, "SELECT "+batchRunFields+` FROM aib_runs r WHERE r.id=$1 AND r.status IN ('running','paused')
 FOR UPDATE OF r SKIP LOCKED`, candidate.id), false)
		if errors.As(err, &api) && api.status == 404 {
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
			return s.completeMessageRun(ctx, tx, run.ID)
		}
		worked = true
		item, err := scanMessageWorkItem(tx.QueryRow(ctx, "SELECT "+messageWorkItemFields+` FROM aib_work_items
 WHERE run_id=$1 AND status='pending' ORDER BY attempts,created_at,item_key LIMIT 1 FOR UPDATE`, run.ID))
		if errors.Is(err, pgx.ErrNoRows) {
			return s.completeMessageRun(ctx, tx, run.ID)
		}
		if err != nil {
			return err
		}
		now := s.now()
		current, err := loadScript(ctx, tx, run.TargetID, true)
		if err != nil && (!errors.As(err, &api) || api.status != 404) {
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
		if err := tx.QueryRow(ctx, `SELECT EXISTS (`+messageBatchRealtimeWork+`) FROM aib_runs r WHERE r.id=$2`,
			now, run.ID).Scan(&realtimeWaiting); err != nil {
			return err
		}
		if realtimeWaiting {
			worked = false
			return nil
		}
		queued, err := s.enqueueScript(ctx, tx, current, scriptRunInput{Input: item.InputSnapshot},
			scriptRunOrigin{user: run.OwnerID, kind: "batch", scopes: run.allowedScopes, bulk: true}, "", "", nil)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE aib_work_items SET status='running',attempts=attempts+1,script_run_id=$2,updated_at=$3 WHERE id=$1`,
			item.ID, queued.ID, now); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "UPDATE aib_runs SET updated_at=$2 WHERE id=$1", run.ID, now)
		return err
	})
	if worked && err == nil {
		s.scripts.signal()
		s.messages.signal()
		s.messages.signalBulk()
	}
	return worked, err
}

func (s *Server) finishNextMessageItem(ctx context.Context) (bool, error) {
	db := s.messages.pg
	item, err := scanMessageWorkItem(db.QueryRow(ctx, "SELECT "+messageWorkItemFields+` FROM aib_work_items
 WHERE id=(SELECT w.id FROM aib_work_items w LEFT JOIN aib_script_runs sr ON sr.id=w.script_run_id
 WHERE w.status='running' AND (sr.id IS NULL OR sr.status IN ('succeeded','failed','timed_out','canceled'))
 ORDER BY w.updated_at,w.id LIMIT 1)`))
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	run, err := loadMessageRun(ctx, db, item.RunID)
	if err != nil {
		return true, err
	}
	var state, errorMessage string
	err = db.QueryRow(ctx, "SELECT status,error_message FROM aib_script_runs WHERE id=$1", item.scriptRunID).Scan(&state, &errorMessage)
	if errors.Is(err, pgx.ErrNoRows) {
		state, errorMessage = "failed", "The associated script run is no longer available."
	} else if err != nil {
		return true, err
	}
	item.ResultRef, item.Status, item.LastError = item.scriptRunID, state, errorMessage
	if item.Status == "timed_out" || item.Status == "canceled" {
		item.Status = "failed"
		if item.LastError == "" {
			item.LastError = "Script run " + state + "."
		}
	}
	err = db.QueryRow(ctx, `SELECT coalesce(string_agg(chunk,'' ORDER BY seq),'') FROM (
 SELECT seq,left(chunk,8000) AS chunk FROM aib_script_run_logs
 WHERE run_id=$1 AND stream='stdout' ORDER BY seq DESC LIMIT 8) log`, item.scriptRunID).Scan(&item.OutputSummary)
	if err != nil {
		return true, err
	}
	item.OutputSummary, _ = truncateUTF8Bytes(strings.TrimSpace(item.OutputSummary), 8000)
	if run.SourceKind == "table_view" && run.WritebackConfig.Enabled && run.Status != "canceled" {
		err = s.writeBackMessageItem(ctx, run, item)
		if err == nil || errors.Is(err, errMessageItemChanged) {
			return true, nil
		}
		var api *apiError
		if !errors.As(err, &api) || api.status >= 500 && api.code != "DATA_STORE_UNCONFIGURED" {
			return true, err
		}
		item.LastError = api.message
		if api.code == "ROW_CHANGED" {
			item.Status, item.WritebackStatus = "conflict", "conflict"
		} else {
			item.Status, item.WritebackStatus = "failed", "failed"
		}
	}
	return true, s.finishMessageItem(ctx, db, item)
}

func (s *Server) finishMessageItem(ctx context.Context, db tableDB, item MessageWorkItem) error {
	_, err := db.Exec(ctx, `UPDATE aib_work_items SET status=$3,result_ref=$4,output_summary=$5,writeback_status=$6,last_error=$7,updated_at=$8
 WHERE id=$1 AND script_run_id=$2 AND status='running'`, item.ID, item.scriptRunID, item.Status, item.ResultRef,
		item.OutputSummary, item.WritebackStatus, item.LastError, s.now())
	return err
}

func (s *Server) completeMessageRun(ctx context.Context, tx pgx.Tx, id string) error {
	run, err := loadMessageRun(ctx, tx, id)
	if err != nil || run.PendingItems > 0 || run.RunningItems > 0 {
		return err
	}
	run.Status = "completed"
	if run.FailedItems > 0 || run.ConflictItems > 0 || run.CanceledItems > 0 {
		run.Status = "completed_with_errors"
	}
	now := s.now()
	var version int64
	if err := tx.QueryRow(ctx, `UPDATE aib_runs SET status=$2,updated_at=$3,finished_at=$3,completion_version=completion_version+1
 WHERE id=$1 RETURNING completion_version`, id, run.Status, now).Scan(&version); err != nil {
		return err
	}
	run.FinishedAt, run.UpdatedAt = &now, now
	return s.emitMessageRunSummary(ctx, tx, run, version)
}

func (s *Server) emitMessageRunSummary(ctx context.Context, tx pgx.Tx, run MessageBatchRun, version int64) error {
	tableRef, scriptRef := "", ""
	if run.SourceKind == "table_view" && s.messages.hasScopedConsumer(run.Scope, "table", run.SourceRef, run.ProjectID, run.OwnerID, "batch.run.completed") {
		tableRef = run.SourceRef
	}
	if s.messages.hasScopedConsumer(run.Scope, "script", run.TargetID, run.ProjectID, run.OwnerID, "batch.run.completed") {
		scriptRef = run.TargetID
	}
	if (run.SummaryRouteID == "" && tableRef == "" && scriptRef == "") || !allowsModule(run.allowedScopes, "messages") {
		return nil
	}
	source, err := ensureAssetMessageSource(ctx, tx, run.Scope, run.ProjectID, run.OwnerID, "run", run.ID, run.Name, "batch", run.UpdatedAt)
	if err != nil {
		return err
	}
	body, err := json.Marshal(run)
	if err != nil {
		return err
	}
	_, _, err = s.emitEventTx(ctx, tx, source, eventEmitInput{EventType: "batch.run.completed", Summary: run.Name + " · " + run.Status,
		Payload: body, DedupKey: fmt.Sprintf("run:%s:%d:completed", run.ID, version), routeID: run.SummaryRouteID,
		subjectKind: "run", subjectID: run.ID, routeSourceKind: "table", routeSourceRef: tableRef, routeScriptRef: scriptRef, allowedScopes: run.allowedScopes}, 0, "", run.UpdatedAt)
	return err
}
