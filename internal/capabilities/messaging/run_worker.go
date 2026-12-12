package messaging

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

var ErrMessageItemChanged = errors.New("batch work item changed before writeback")

func (s *Store) runMessageBatches(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for ctx.Err() == nil {
		job, cancel := context.WithTimeout(ctx, 15*time.Second)
		worked, err := s.AdvanceMessageBatch(job)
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
		case <-s.batchWake:
		}
	}
}

const MessageBatchRealtimeWork = `
 SELECT 1 FROM aib_event_deliveries d WHERE d.lane='realtime' AND d.target_kind='script' AND d.target_id=r.target_id
 AND d.status IN ('pending','delivering') AND (d.status='delivering' OR d.next_retry_at<=$1)
 UNION ALL
 SELECT 1 FROM aib_script_runs sr WHERE sr.script_id=r.target_id AND sr.status='queued' AND sr.queue_priority=0
 AND sr.triggered_by_kind NOT IN ('batch','bulk')`

func (s *Store) AdvanceMessageBatch(ctx context.Context) (bool, error) {
	worked, err := s.finishNextMessageItem(ctx)
	if worked || err != nil {
		return worked, err
	}
	db := s.Pool
	rows, err := db.Query(ctx, `SELECT r.id,r.target_id,r.scope,r.project_id,r.owner_id FROM aib_runs r
 WHERE (r.status='running' AND (SELECT count(*) FROM aib_work_items WHERE run_id=r.id AND status='running') < r.max_concurrency
  AND EXISTS (SELECT 1 FROM aib_work_items WHERE run_id=r.id AND status='pending')
  AND NOT EXISTS (`+MessageBatchRealtimeWork+`))
 OR (r.status IN ('running','paused') AND NOT EXISTS (SELECT 1 FROM aib_work_items WHERE run_id=r.id AND status IN ('pending','running')))
 ORDER BY r.updated_at,r.id`, s.now())
	if err != nil {
		return false, err
	}
	candidates, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (candidate MessageBatchCandidate, err error) {
		err = row.Scan(&candidate.Id, &candidate.TargetID, &candidate.Scope, &candidate.ProjectID, &candidate.OwnerID)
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

type MessageBatchCandidate struct {
	Id, TargetID, Scope, ProjectID, OwnerID string
}

func (s *Store) finishNextMessageItem(ctx context.Context) (bool, error) {
	db := s.Pool
	item, err := ScanMessageWorkItem(db.QueryRow(ctx, "SELECT "+MessageWorkItemFields+` FROM aib_work_items
 WHERE id=(SELECT w.id FROM aib_work_items w LEFT JOIN aib_script_runs sr ON sr.id=w.script_run_id
 WHERE w.status='running' AND (sr.id IS NULL OR sr.status IN ('succeeded','failed','timed_out','canceled'))
 ORDER BY w.updated_at,w.id LIMIT 1)`))
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	run, err := LoadMessageRun(ctx, db, item.RunID)
	if err != nil {
		return true, err
	}
	state, errorMessage, err := s.control.ScriptOutcome(ctx, item.ScriptRunID)
	if errors.Is(err, pgx.ErrNoRows) {
		state, errorMessage = "failed", "The associated script run is no longer available."
	} else if err != nil {
		return true, err
	}
	item.ResultRef, item.Status, item.LastError = item.ScriptRunID, state, errorMessage
	if item.Status == "timed_out" || item.Status == "canceled" {
		item.Status = "failed"
		if item.LastError == "" {
			item.LastError = "Script run " + state + "."
		}
	}
	item.OutputSummary, err = s.control.ScriptStdout(ctx, item.ScriptRunID, 8, 8000)
	if err != nil {
		return true, err
	}
	item.OutputSummary, _ = truncateUTF8Bytes(strings.TrimSpace(item.OutputSummary), 8000)
	if run.SourceKind == "table_view" && run.WritebackConfig.Enabled && run.Status != "canceled" {
		err = s.control.WriteBack(ctx, run, item)
		if err == nil || errors.Is(err, ErrMessageItemChanged) {
			return true, nil
		}
		var api *apiError
		if !errors.As(err, &api) || api.Status >= 500 && api.Code != "DATA_STORE_UNCONFIGURED" {
			return true, err
		}
		item.LastError = api.Message
		if api.Code == "ROW_CHANGED" {
			item.Status, item.WritebackStatus = "conflict", "conflict"
		} else {
			item.Status, item.WritebackStatus = "failed", "failed"
		}
	}
	return true, s.FinishMessageItem(ctx, db, item)
}

func (s *Store) FinishMessageItem(ctx context.Context, db pgutil.DB, item MessageWorkItem) error {
	_, err := db.Exec(ctx, `UPDATE aib_work_items SET status=$3,result_ref=$4,output_summary=$5,writeback_status=$6,last_error=$7,updated_at=$8
 WHERE id=$1 AND script_run_id=$2 AND status='running'`, item.ID, item.ScriptRunID, item.Status, item.ResultRef,
		item.OutputSummary, item.WritebackStatus, item.LastError, s.now())
	return err
}

func (s *Store) CompleteMessageRun(ctx context.Context, tx pgx.Tx, id string) error {
	run, err := LoadMessageRun(ctx, tx, id)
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
	return s.EmitMessageRunSummary(ctx, tx, run, version)
}

func (s *Store) EmitMessageRunSummary(ctx context.Context, tx pgx.Tx, run MessageBatchRun, version int64) error {
	tableRef, scriptRef := "", ""
	if run.SourceKind == "table_view" && s.HasScopedConsumer(run.Scope, "table", run.SourceRef, run.ProjectID, run.OwnerID, "batch.run.completed") {
		tableRef = run.SourceRef
	}
	if s.HasScopedConsumer(run.Scope, "script", run.TargetID, run.ProjectID, run.OwnerID, "batch.run.completed") {
		scriptRef = run.TargetID
	}
	if (run.SummaryRouteID == "" && tableRef == "" && scriptRef == "") || !contract.AllowsModule(run.AllowedScopes, "messages") {
		return nil
	}
	source, err := EnsureAssetMessageSource(ctx, tx, run.Scope, run.ProjectID, run.OwnerID, "run", run.ID, run.Name, "batch", run.UpdatedAt)
	if err != nil {
		return err
	}
	body, err := json.Marshal(run)
	if err != nil {
		return err
	}
	_, _, err = s.EmitEventTx(ctx, tx, source, EventInput{EventType: "batch.run.completed", Summary: run.Name + " · " + run.Status,
		Payload: body, DedupKey: fmt.Sprintf("run:%s:%d:completed", run.ID, version), routeID: run.SummaryRouteID,
		SubjectKind: "run", SubjectID: run.ID, routeSourceKind: "table", routeSourceRef: tableRef, routeScriptRef: scriptRef, AllowedScopes: run.AllowedScopes}, 0, "", run.UpdatedAt)
	return err
}
