package messaging

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

const MessageRunItemLimit = 500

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
	AllowedScopes   []string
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
	InputVersion    int64           `json:"-"`
	ScriptRunID     string          `json:"-"`
}

type MessageBatchInput struct {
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

const BatchRunFields = `r.id,r.scope,r.project_id,r.owner_id,r.name,r.source_kind,r.source_ref,r.source_name,
 r.target_kind,r.target_id,r.target_name,r.status,r.max_concurrency,r.writeback_config,r.summary_route_id,
 r.created_at,r.updated_at,r.finished_at,r.allowed_scopes`

const BatchCounts = `,counts.total,counts.pending,counts.running,counts.succeeded,counts.failed,counts.conflict,counts.canceled
 FROM aib_runs r CROSS JOIN LATERAL (
 SELECT count(*) AS total, count(*) FILTER (WHERE status='pending') AS pending,
 count(*) FILTER (WHERE status='running') AS running, count(*) FILTER (WHERE status='succeeded') AS succeeded,
 count(*) FILTER (WHERE status='failed') AS failed,
 count(*) FILTER (WHERE status='conflict') AS conflict,
 count(*) FILTER (WHERE status='canceled') AS canceled FROM aib_work_items WHERE run_id=r.id
 ) counts`

const MessageWorkItemFields = `id,run_id,item_key,status,attempts,input_snapshot,result_ref,output_summary,
 writeback_status,last_error,created_at,updated_at,input_version,script_run_id`

func ScanBatchRun(row pgx.Row, withCounts bool) (run MessageBatchRun, err error) {
	fields := []any{&run.ID, &run.Scope, &run.ProjectID, &run.OwnerID, &run.Name, &run.SourceKind, &run.SourceRef,
		&run.SourceName, &run.TargetKind, &run.TargetID, &run.TargetName, &run.Status, &run.MaxConcurrency, &run.WritebackConfig,
		&run.SummaryRouteID, &run.CreatedAt, &run.UpdatedAt, &run.FinishedAt, &run.AllowedScopes}
	if withCounts {
		fields = append(fields, &run.TotalItems, &run.PendingItems, &run.RunningItems, &run.SucceededItems, &run.FailedItems, &run.ConflictItems, &run.CanceledItems)
	}
	err = row.Scan(fields...)
	if errors.Is(err, pgx.ErrNoRows) {
		err = missing()
	}
	return
}

func LoadMessageRun(ctx context.Context, db pgutil.DB, id string) (MessageBatchRun, error) {
	return ScanBatchRun(db.QueryRow(ctx, "SELECT "+BatchRunFields+BatchCounts+" WHERE r.id=$1", id), true)
}

func ScanMessageWorkItem(row pgx.Row) (item MessageWorkItem, err error) {
	err = row.Scan(&item.ID, &item.RunID, &item.ItemKey, &item.Status, &item.Attempts, &item.InputSnapshot, &item.ResultRef,
		&item.OutputSummary, &item.WritebackStatus, &item.LastError, &item.CreatedAt, &item.UpdatedAt, &item.InputVersion, &item.ScriptRunID)
	return
}
