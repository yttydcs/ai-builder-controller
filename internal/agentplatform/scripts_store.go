package agentplatform

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed scripts_schema.sql
var scriptDDL string

const scriptActiveStates = "('starting','running','canceling')"
const scriptLogLimit = 4 << 20
const scriptLogTrailer = "[log truncated at 4 MiB]"

type scriptStore struct {
	pg      *pgxpool.Pool
	ownPool bool
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	wake    chan struct{}
	// Slot and demand projections are protected by Server.store.mu.
	active  map[string]int
	waiting map[string]int
}

type ScriptDetail struct {
	ID                string               `json:"id"`
	Scope             string               `json:"scope"`
	ProjectID         string               `json:"projectId,omitempty"`
	OwnerID           string               `json:"ownerId"`
	Name              string               `json:"name"`
	Description       string               `json:"description"`
	Runtime           string               `json:"runtime"`
	ExecMode          string               `json:"execMode"`
	Code              string               `json:"code"`
	RepoBranch        string               `json:"repoBranch,omitempty"`
	MachineID         string               `json:"machineId,omitempty"`
	ConcurrencyPolicy string               `json:"concurrencyPolicy"`
	MaxParallel       int                  `json:"maxParallel"`
	TimeoutSeconds    int                  `json:"timeoutSeconds"`
	EnvVars           []scriptEnv          `json:"envVars"`
	Milestones        []ScriptMilestoneDef `json:"milestones,omitempty"`
	CronEnabled       bool                 `json:"cronEnabled"`
	CronExpr          string               `json:"cronExpr"`
	CronTZ            string               `json:"cronTz"`
	NextFireAt        *time.Time           `json:"nextFireAt,omitempty"`
	AuthorizedBy      string               `json:"authorizedBy"`
	OnFailureSourceID string               `json:"onFailureSourceId,omitempty"`
	Version           int64                `json:"version"`
	CreatedAt         time.Time            `json:"createdAt"`
	UpdatedAt         time.Time            `json:"updatedAt"`
	allowedScopes     []string
}

type scriptEnv struct {
	Name              string  `json:"name"`
	Value             *string `json:"value,omitempty"`
	SecretValueSealed []byte  `json:"secretValueSealed,omitempty"`
	SecretOwner       string  `json:"secretOwner,omitempty"`
	IsSecret          bool    `json:"isSecret"`
	HasValue          bool    `json:"hasValue,omitempty"`
}

type ScriptRun struct {
	Scope                                                         string             `json:"scope"`
	ID                                                            string             `json:"id"`
	ScriptID                                                      string             `json:"scriptId"`
	ScriptVersion                                                 int64              `json:"scriptVersion"`
	ProjectID                                                     string             `json:"projectId,omitempty"`
	TriggeredByKind                                               string             `json:"triggeredByKind"`
	RootEventID                                                   string             `json:"rootEventId,omitempty"`
	TriggeredByUser                                               string             `json:"triggeredByUser"`
	TriggerEventID                                                string             `json:"triggerEventId,omitempty"`
	HopCount                                                      int                `json:"hopCount"`
	MachineID                                                     string             `json:"machineId,omitempty"`
	WorkerMachineID                                               string             `json:"workerMachineId,omitempty"`
	MachineName                                                   string             `json:"machineName,omitempty"`
	Status                                                        string             `json:"status"`
	ExitCode                                                      *int               `json:"exitCode"`
	ErrorMessage                                                  string             `json:"errorMessage,omitempty"`
	CommitSHA                                                     string             `json:"commitSha,omitempty"`
	InputPayload                                                  json.RawMessage    `json:"inputPayload,omitempty"`
	LogBytes                                                      int64              `json:"logBytes"`
	CreatedAt                                                     time.Time          `json:"createdAt"`
	StartedAt                                                     *time.Time         `json:"startedAt,omitempty"`
	FinishedAt                                                    *time.Time         `json:"finishedAt,omitempty"`
	Progress                                                      *ScriptRunProgress `json:"progress,omitempty"`
	TriggeredBySessionID                                          string             `json:"-"`
	queuePriority                                                 int
	enqueued                                                      bool
	ownerID, authorizedBy                                         string
	definition                                                    json.RawMessage
	requestedMachine, branch, instance, cancelReason, requestHash string
	dispatched, deadline                                          *time.Time
	eventSeq                                                      int
	cancelAck, logTruncated, payloadSent                          bool
	allowedScopes                                                 []string
}

type ScriptLogChunk struct {
	Seq       int       `json:"seq"`
	Stream    string    `json:"stream"`
	Chunk     string    `json:"chunk"`
	CreatedAt time.Time `json:"createdAt"`
}

const scriptFields = "id,scope,project_id,owner_id,name,description,runtime,exec_mode,code,repo_branch,machine_id,concurrency_policy,max_parallel,timeout_seconds,env_vars,cron_enabled,cron_expr,cron_tz,next_fire_at,authorized_by,on_failure_source_id,version,created_at,updated_at,allowed_scopes,milestones"
const scriptRunFields = "id,script_id,script_version,project_id,triggered_by_kind,triggered_by_user,trigger_event_id,hop_count,machine_id,worker_machine_id,machine_name,status,exit_code,error_message,commit_sha,input_payload,log_bytes,created_at,started_at,finished_at,owner_id,authorized_by,definition,requested_machine,branch,instance_id,dispatched_at,deadline_at,event_seq,cancel_ack,cancel_reason,log_truncated,request_hash,payload_sent,allowed_scopes,root_event_id,progress,triggered_by_session_id,queue_priority,scope"

var scriptRunMetadataFields = strings.Replace(strings.Replace(scriptRunFields, ",input_payload,", ",NULL::jsonb,", 1), ",definition,", ",NULL::jsonb,", 1)

func scanScript(row pgx.Row) (d ScriptDetail, err error) {
	err = row.Scan(&d.ID, &d.Scope, &d.ProjectID, &d.OwnerID, &d.Name, &d.Description, &d.Runtime, &d.ExecMode, &d.Code, &d.RepoBranch, &d.MachineID,
		&d.ConcurrencyPolicy, &d.MaxParallel, &d.TimeoutSeconds, &d.EnvVars, &d.CronEnabled, &d.CronExpr, &d.CronTZ, &d.NextFireAt, &d.AuthorizedBy,
		&d.OnFailureSourceID, &d.Version, &d.CreatedAt, &d.UpdatedAt, &d.allowedScopes, &d.Milestones)
	return
}

func scanScriptRun(row pgx.Row) (r ScriptRun, err error) {
	err = row.Scan(&r.ID, &r.ScriptID, &r.ScriptVersion, &r.ProjectID, &r.TriggeredByKind, &r.TriggeredByUser, &r.TriggerEventID, &r.HopCount,
		&r.MachineID, &r.WorkerMachineID, &r.MachineName, &r.Status, &r.ExitCode, &r.ErrorMessage, &r.CommitSHA, &r.InputPayload, &r.LogBytes,
		&r.CreatedAt, &r.StartedAt, &r.FinishedAt, &r.ownerID, &r.authorizedBy, &r.definition, &r.requestedMachine, &r.branch, &r.instance,
		&r.dispatched, &r.deadline, &r.eventSeq, &r.cancelAck, &r.cancelReason, &r.logTruncated, &r.requestHash, &r.payloadSent, &r.allowedScopes, &r.RootEventID, &r.Progress, &r.TriggeredBySessionID, &r.queuePriority, &r.Scope)
	if r.Scope == "" {
		r.Scope = defaultMessageScope(r.ProjectID)
	}
	return
}

func loadScript(ctx context.Context, db tableDB, id string, lock bool) (ScriptDetail, error) {
	q := "SELECT " + scriptFields + " FROM aib_scripts WHERE id=$1"
	if lock {
		q += " FOR UPDATE"
	}
	d, err := scanScript(db.QueryRow(ctx, q, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return d, missing()
	}
	return d, err
}

func loadScriptRun(ctx context.Context, db tableDB, id string, lock bool) (ScriptRun, error) {
	q := "SELECT " + scriptRunFields + " FROM aib_script_runs WHERE id=$1"
	if lock {
		q += " FOR UPDATE"
	}
	r, err := scanScriptRun(db.QueryRow(ctx, q, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return r, missing()
	}
	return r, err
}

func scriptExecutionsActive(status string) bool {
	return status == "starting" || status == "running" || status == "canceling"
}

func scriptDone(status string) bool {
	return status == "succeeded" || status == "failed" || status == "canceled" || status == "timed_out"
}

func openScriptStore(cfg Config, tables *tableStore) (*scriptStore, error) {
	if cfg.PostgresDSN == "" {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	d := &scriptStore{wake: make(chan struct{}, 1), active: map[string]int{}, waiting: map[string]int{}}
	if tables != nil {
		d.pg = tables.pg
	} else if cfg.pgPool != nil {
		d.pg = cfg.pgPool
	} else {
		pool, err := pgxpool.ParseConfig(cfg.PostgresDSN)
		if err != nil {
			return nil, errors.New("invalid script PostgreSQL configuration")
		}
		pg, err := pgxpool.NewWithConfig(ctx, pool)
		if err != nil {
			return nil, errors.New("could not initialize script PostgreSQL pool")
		}
		d.pg, d.ownPool = pg, true
	}
	if err := pgx.BeginFunc(ctx, d.pg, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(716405122)"); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, scriptDDL, pgx.QueryExecModeSimpleProtocol)
		return err
	}); err != nil {
		d.close()
		return nil, errors.New("could not initialize the fixed script PostgreSQL schema")
	}
	return d, nil
}

func (d *scriptStore) close() {
	if d == nil {
		return
	}
	if d.cancel != nil {
		d.cancel()
		d.wg.Wait()
	}
	if d.ownPool {
		d.pg.Close()
	}
}

func (d *scriptStore) signal() {
	if d != nil {
		select {
		case d.wake <- struct{}{}:
		default:
		}
	}
}

func scriptsUnconfigured() error {
	return problem(503, "DATA_STORE_UNCONFIGURED", "Configure PostgreSQL to enable hosted scripts.")
}

func scriptDBError(err error) error {
	var api *apiError
	if errors.As(err, &api) {
		return err
	}
	return problem(503, "DATA_STORE_UNAVAILABLE", "The script data store could not complete the request.")
}

func (s *Server) scriptActiveSlots(id string) int {
	if s.scripts == nil {
		return 0
	}
	return s.scripts.active[id]
}
func (s *Server) scriptPendingSlots(id string) int {
	if s.scripts == nil {
		return 0
	}
	return s.scripts.waiting[id]
}
