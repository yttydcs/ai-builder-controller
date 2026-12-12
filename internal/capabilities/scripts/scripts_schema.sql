CREATE TABLE IF NOT EXISTS aib_scripts (
    id TEXT PRIMARY KEY, scope TEXT NOT NULL, project_id TEXT NOT NULL DEFAULT '',
    owner_id TEXT NOT NULL, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
    runtime TEXT NOT NULL, exec_mode TEXT NOT NULL, code TEXT NOT NULL,
    repo_branch TEXT NOT NULL DEFAULT '', machine_id TEXT NOT NULL DEFAULT '',
    concurrency_policy TEXT NOT NULL DEFAULT 'queue', max_parallel INT NOT NULL DEFAULT 4,
    timeout_seconds INT NOT NULL DEFAULT 300, env_vars JSONB NOT NULL DEFAULT '[]',
    cron_enabled BOOLEAN NOT NULL DEFAULT FALSE, cron_expr TEXT NOT NULL DEFAULT '',
    cron_tz TEXT NOT NULL DEFAULT 'Asia/Shanghai', next_fire_at TIMESTAMPTZ,
    authorized_by TEXT NOT NULL, on_failure_source_id TEXT NOT NULL DEFAULT '',
    allowed_scopes TEXT[], milestones JSONB NOT NULL DEFAULT '[]',
    version BIGINT NOT NULL DEFAULT 1, created_at TIMESTAMPTZ NOT NULL, updated_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_aib_scripts_scope ON aib_scripts (scope,project_id,owner_id);
CREATE INDEX IF NOT EXISTS idx_aib_scripts_due ON aib_scripts (next_fire_at,id) WHERE cron_enabled;
CREATE TABLE IF NOT EXISTS aib_script_runs (
    id TEXT PRIMARY KEY, script_id TEXT NOT NULL, script_version BIGINT NOT NULL,
    project_id TEXT NOT NULL DEFAULT '', triggered_by_kind TEXT NOT NULL, triggered_by_user TEXT NOT NULL,
    trigger_event_id TEXT NOT NULL DEFAULT '', hop_count INT NOT NULL DEFAULT 0,
    machine_id TEXT NOT NULL DEFAULT '', worker_machine_id TEXT NOT NULL DEFAULT '', machine_name TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL, exit_code INT, error_message TEXT NOT NULL DEFAULT '', commit_sha TEXT NOT NULL DEFAULT '',
    input_payload JSONB, log_bytes BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL, started_at TIMESTAMPTZ, finished_at TIMESTAMPTZ,
    owner_id TEXT NOT NULL, authorized_by TEXT NOT NULL, definition JSONB,
    requested_machine TEXT NOT NULL DEFAULT '', branch TEXT NOT NULL DEFAULT '',
    instance_id TEXT NOT NULL DEFAULT '', dispatched_at TIMESTAMPTZ, deadline_at TIMESTAMPTZ,
    event_seq INT NOT NULL DEFAULT 0, cancel_ack BOOLEAN NOT NULL DEFAULT FALSE,
    cancel_reason TEXT NOT NULL DEFAULT '', log_truncated BOOLEAN NOT NULL DEFAULT FALSE,
    enqueue_seq BIGSERIAL, payload_sent BOOLEAN NOT NULL DEFAULT FALSE,
    allowed_scopes TEXT[], root_event_id TEXT NOT NULL DEFAULT '', progress JSONB,
    triggered_by_session_id TEXT NOT NULL DEFAULT '', queue_priority SMALLINT NOT NULL DEFAULT 0, scope TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_aib_script_runs_history ON aib_script_runs (script_id,created_at DESC,id);
CREATE INDEX IF NOT EXISTS idx_aib_script_runs_scope ON aib_script_runs (project_id,owner_id,created_at DESC,id);
CREATE INDEX IF NOT EXISTS idx_aib_script_runs_queue ON aib_script_runs (script_id,enqueue_seq) WHERE status='queued';
CREATE INDEX IF NOT EXISTS idx_aib_script_runs_worker ON aib_script_runs (worker_machine_id,instance_id) WHERE status IN ('starting','running','canceling');
CREATE TABLE IF NOT EXISTS aib_script_run_logs (
    run_id TEXT NOT NULL, seq INT NOT NULL, stream TEXT NOT NULL, chunk TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL, PRIMARY KEY (run_id,seq)
);

CREATE INDEX IF NOT EXISTS aib_script_runs_queued_priority ON aib_script_runs(script_id,queue_priority DESC,enqueue_seq) WHERE status='queued';

ALTER TABLE aib_script_runs ADD COLUMN IF NOT EXISTS case_binding jsonb;
CREATE TABLE IF NOT EXISTS aib_script_case_approvals (
 script_id text NOT NULL, version bigint NOT NULL CHECK(version>0),
 purpose text NOT NULL CHECK(purpose IN ('read_only','isolated_write','scoped_write')),
 metrics text[] NOT NULL, approved_by text NOT NULL,
 PRIMARY KEY(script_id,version)
);
