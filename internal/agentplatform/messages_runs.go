package agentplatform

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const messageRunItemLimit = 500

type MessageWritebackConfig struct {
	Enabled        bool   `json:"enabled"`
	StatusColumnID string `json:"statusColumnId"`
	OutputColumnID string `json:"outputColumnId"`
	ErrorColumnID  string `json:"errorColumnId"`
}

type MessageBatchRun struct {
	ID              string                 `json:"id"`
	Scope           string                 `json:"scope"`
	ProjectID       string                 `json:"projectId"`
	OwnerID         string                 `json:"ownerId"`
	Name            string                 `json:"name"`
	SourceKind      string                 `json:"sourceKind"`
	SourceRef       string                 `json:"sourceRef"`
	SourceName      string                 `json:"sourceName"`
	TargetKind      string                 `json:"targetKind"`
	TargetID        string                 `json:"targetId"`
	TargetName      string                 `json:"targetName"`
	Status          string                 `json:"status"`
	MaxConcurrency  int                    `json:"maxConcurrency"`
	TotalItems      int                    `json:"totalItems"`
	PendingItems    int                    `json:"pendingItems"`
	RunningItems    int                    `json:"runningItems"`
	SucceededItems  int                    `json:"succeededItems"`
	ConflictItems   int                    `json:"conflictItems"`
	FailedItems     int                    `json:"failedItems"`
	CanceledItems   int                    `json:"canceledItems"`
	WritebackConfig MessageWritebackConfig `json:"writebackConfig"`
	SummaryRouteID  string                 `json:"summaryRouteId"`
	CreatedAt       time.Time              `json:"createdAt"`
	UpdatedAt       time.Time              `json:"updatedAt"`
	FinishedAt      *time.Time             `json:"finishedAt"`
	allowedScopes   []string
}

type MessageWorkItem struct {
	ID              string          `json:"id"`
	RunID           string          `json:"runId"`
	ItemKey         string          `json:"itemKey"`
	Status          string          `json:"status"`
	Attempts        int             `json:"attempts"`
	InputSnapshot   json.RawMessage `json:"inputSnapshot"`
	ResultRef       string          `json:"resultRef"`
	OutputSummary   string          `json:"outputSummary"`
	WritebackStatus string          `json:"writebackStatus"`
	LastError       string          `json:"lastError"`
	CreatedAt       time.Time       `json:"createdAt"`
	UpdatedAt       time.Time       `json:"updatedAt"`
	inputVersion    int64
	scriptRunID     string
}

type messageBatchInput struct {
	Scope, ProjectID, Name, SourceKind, SourceRef, TargetKind, TargetID, SummaryRouteID string
	SourceConfig                                                                        struct {
		ViewID string
		RowIDs []string
		Limit  int
	}
	ManualItems []struct {
		ItemKey string
		Input   json.RawMessage
	}
	MaxConcurrency  int
	WritebackConfig MessageWritebackConfig
}

const batchRunFields = `r.id,r.scope,r.project_id,r.owner_id,r.name,r.source_kind,r.source_ref,r.source_name,
 r.target_kind,r.target_id,r.target_name,r.status,r.max_concurrency,r.writeback_config,r.summary_route_id,
 r.created_at,r.updated_at,r.finished_at,r.allowed_scopes`

const batchCounts = `,counts.total,counts.pending,counts.running,counts.succeeded,counts.failed,counts.conflict,counts.canceled
 FROM aib_runs r CROSS JOIN LATERAL (
 SELECT count(*) AS total, count(*) FILTER (WHERE status='pending') AS pending,
 count(*) FILTER (WHERE status='running') AS running, count(*) FILTER (WHERE status='succeeded') AS succeeded,
 count(*) FILTER (WHERE status='failed') AS failed,
 count(*) FILTER (WHERE status='conflict') AS conflict,
 count(*) FILTER (WHERE status='canceled') AS canceled FROM aib_work_items WHERE run_id=r.id
 ) counts`

const messageWorkItemFields = `id,run_id,item_key,status,attempts,input_snapshot,result_ref,output_summary,
 writeback_status,last_error,created_at,updated_at,input_version,script_run_id`

func scanBatchRun(row pgx.Row, withCounts bool) (run MessageBatchRun, err error) {
	fields := []any{&run.ID, &run.Scope, &run.ProjectID, &run.OwnerID, &run.Name, &run.SourceKind, &run.SourceRef,
		&run.SourceName, &run.TargetKind, &run.TargetID, &run.TargetName, &run.Status, &run.MaxConcurrency, &run.WritebackConfig,
		&run.SummaryRouteID, &run.CreatedAt, &run.UpdatedAt, &run.FinishedAt, &run.allowedScopes}
	if withCounts {
		fields = append(fields, &run.TotalItems, &run.PendingItems, &run.RunningItems, &run.SucceededItems, &run.FailedItems, &run.ConflictItems, &run.CanceledItems)
	}
	err = row.Scan(fields...)
	if errors.Is(err, pgx.ErrNoRows) {
		err = missing()
	}
	return
}

func loadMessageRun(ctx context.Context, db tableDB, id string) (MessageBatchRun, error) {
	return scanBatchRun(db.QueryRow(ctx, "SELECT "+batchRunFields+batchCounts+" WHERE r.id=$1", id), true)
}

func scanMessageWorkItem(row pgx.Row) (item MessageWorkItem, err error) {
	err = row.Scan(&item.ID, &item.RunID, &item.ItemKey, &item.Status, &item.Attempts, &item.InputSnapshot, &item.ResultRef,
		&item.OutputSummary, &item.WritebackStatus, &item.LastError, &item.CreatedAt, &item.UpdatedAt, &item.inputVersion, &item.scriptRunID)
	return
}

func (s *Server) messageRunsAPI(r *http.Request, a moduleIdentity, pattern string, raw []byte) (int, any, error) {
	ctx, db, id := r.Context(), s.messages.pg, r.PathValue("id")
	switch pattern {
	case "GET /api/v1/messages/runs":
		project := r.URL.Query().Get("projectId")
		scope, err := messageScope(r.URL.Query().Get("scope"), project)
		if err != nil {
			return 0, nil, err
		}
		if err := s.authorizeMessageScope(a, scope, project); err != nil {
			return 0, nil, err
		}
		if s.messageRole(a, scope, a.userID, project) == "" {
			return 0, nil, messageForbidden()
		}
		rows, err := db.Query(ctx, "SELECT "+batchRunFields+batchCounts+` WHERE r.project_id=$1 AND r.scope=$3 AND ($3<>'personal' OR r.owner_id=$2)
 ORDER BY r.created_at DESC,r.id LIMIT $4`, project, a.userID, scope, messageLimit(r))
		if err != nil {
			return 0, nil, err
		}
		runs, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (MessageBatchRun, error) { return scanBatchRun(row, true) })
		return 200, map[string]any{"runs": runs}, err
	case "POST /api/v1/messages/runs":
		var in messageBatchInput
		if err := decodeBody(raw, &in); err != nil {
			return 0, nil, err
		}
		run, err := s.createMessageRun(ctx, a, in)
		return 201, map[string]any{"run": run}, err
	case "GET /api/v1/messages/runs/{id}":
		var run MessageBatchRun
		var items []MessageWorkItem
		err := pgx.BeginTxFunc(ctx, db, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
			var err error
			run, err = loadMessageRun(ctx, tx, id)
			if err != nil {
				return err
			}
			rows, err := tx.Query(ctx, "SELECT "+messageWorkItemFields+" FROM aib_work_items WHERE run_id=$1 ORDER BY item_key,id", id)
			if err != nil {
				return err
			}
			items, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (MessageWorkItem, error) { return scanMessageWorkItem(row) })
			return err
		})
		if err != nil {
			return 0, nil, err
		}
		if err := s.authorizeMessageScope(a, run.Scope, run.ProjectID); err != nil {
			return 0, nil, err
		}
		if s.messageRole(a, run.Scope, run.OwnerID, run.ProjectID) == "" {
			return 0, nil, missing()
		}
		return 200, map[string]any{"run": run, "items": items}, nil
	}
	run, err := loadMessageRun(ctx, db, id)
	if err != nil {
		return 0, nil, err
	}
	if err := s.authorizeMessageScope(a, run.Scope, run.ProjectID); err != nil {
		return 0, nil, err
	}
	role := s.messageRole(a, run.Scope, run.OwnerID, run.ProjectID)
	if role == "" {
		return 0, nil, missing()
	}
	if !editable(role) || a.userID != run.OwnerID && !manageable(role) {
		return 0, nil, messageForbidden()
	}
	action := pattern[strings.LastIndexByte(pattern, '/')+1:]
	run, retried, err := s.changeMessageRun(ctx, id, action)
	result := map[string]any{"run": run}
	if action == "retry-failed" {
		result["retried"] = retried
	}
	return 200, result, err
}

func (s *Server) createMessageRun(ctx context.Context, a moduleIdentity, in messageBatchInput) (MessageBatchRun, error) {
	scope, err := messageScope(in.Scope, in.ProjectID)
	if err != nil {
		return MessageBatchRun{}, err
	}
	if err := s.authorizeMessageScope(a, scope, in.ProjectID); err != nil {
		return MessageBatchRun{}, err
	}
	if !editable(s.messageRole(a, scope, a.userID, in.ProjectID)) || !allowsModule(a.allowedScopes(), "scripts") {
		return MessageBatchRun{}, messageForbidden()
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
	db := s.messages.pg
	script, err := loadScript(ctx, db, in.TargetID, false)
	if err != nil {
		return MessageBatchRun{}, err
	}
	if script.Scope != scope || script.ProjectID != in.ProjectID || !editable(s.messageRole(a, script.Scope, script.OwnerID, script.ProjectID)) {
		return MessageBatchRun{}, messageForbidden()
	}
	if script.Scope == "system" {
		s.store.mu.Lock()
		authorized := scriptRunAuthority(&s.store.state, ScriptRun{Scope: script.Scope, ProjectID: script.ProjectID,
			TriggeredByUser: a.userID, ownerID: script.OwnerID, authorizedBy: script.AuthorizedBy})
		s.store.mu.Unlock()
		if !authorized {
			return MessageBatchRun{}, messageForbidden()
		}
	}
	if script.ConcurrencyPolicy == "cancel_previous" {
		return MessageBatchRun{}, invalid("Batch targets require a script concurrency policy that preserves queued items.")
	}
	if in.SummaryRouteID != "" {
		route, err := s.loadRoute(ctx, db, in.SummaryRouteID)
		if err != nil {
			return MessageBatchRun{}, err
		}
		if route.Scope != scope || route.ProjectID != in.ProjectID || !editable(s.messageRole(a, route.Scope, route.OwnerID, route.ProjectID)) {
			return MessageBatchRun{}, messageForbidden()
		}
	}
	run := MessageBatchRun{Scope: scope, ProjectID: in.ProjectID, OwnerID: a.userID, Name: in.Name, SourceKind: in.SourceKind,
		SourceRef: in.SourceRef, TargetKind: in.TargetKind, TargetID: script.ID, TargetName: script.Name, Status: "running",
		MaxConcurrency: in.MaxConcurrency, WritebackConfig: in.WritebackConfig, SummaryRouteID: in.SummaryRouteID, allowedScopes: a.allowedScopes()}
	var items []MessageWorkItem
	switch in.SourceKind {
	case "manual_items":
		if in.WritebackConfig.Enabled || len(in.ManualItems) < 1 || len(in.ManualItems) > messageRunItemLimit {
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
		if !allowsModule(a.allowedScopes(), "tables") {
			return MessageBatchRun{}, messageForbidden()
		}
		in.Scope = scope
		run.SourceName, items, err = s.snapshotMessageTable(ctx, a, in)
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
			run.TargetKind, run.TargetID, run.TargetName, run.Status, run.MaxConcurrency, run.WritebackConfig, run.SummaryRouteID, run.allowedScopes, now)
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
 VALUES($1,$2,$3,'pending',$4,$5,$6,$6)`, id, run.ID, item.ItemKey, item.InputSnapshot, item.inputVersion, now)
		}
		return tx.SendBatch(ctx, batch).Close()
	})
	if err == nil {
		s.messages.signalBatch()
	}
	return run, err
}

func (s *Server) changeMessageRun(ctx context.Context, id, action string) (run MessageBatchRun, retried int64, err error) {
	err = pgx.BeginFunc(ctx, s.messages.pg, func(tx pgx.Tx) error {
		current, err := scanBatchRun(tx.QueryRow(ctx, "SELECT "+batchRunFields+" FROM aib_runs r WHERE r.id=$1 FOR UPDATE", id), false)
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
				if err := s.cancelScripts(ctx, tx, nil, "id IN (SELECT script_run_id FROM aib_work_items WHERE run_id=$2 AND status='running')", "canceled", id); err != nil {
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
		run, err = loadMessageRun(ctx, tx, id)
		if err == nil && completed {
			err = s.emitMessageRunSummary(ctx, tx, run, version)
		}
		return err
	})
	if err == nil {
		s.messages.signalBatch()
		s.messages.signal()
		s.messages.signalBulk()
	}
	return
}
