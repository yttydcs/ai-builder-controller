CREATE TABLE aib_cp_account_failures (
    command_id text PRIMARY KEY REFERENCES aib_cp_commands(id) ON DELETE CASCADE,
    session_id text NOT NULL REFERENCES aib_cp_sessions(id) ON DELETE CASCADE,
    machine_id text NOT NULL REFERENCES aib_cp_machines(id) ON DELETE CASCADE,
    instance_id text NOT NULL,
    execution_epoch bigint NOT NULL,
    turn_had_progress boolean NOT NULL,
    kind text NOT NULL CHECK (kind IN ('auth_required','quota_exhausted')),
    retry_after_seconds bigint NOT NULL CHECK (retry_after_seconds>=0),
    created_at timestamptz NOT NULL,
    handled boolean NOT NULL DEFAULT false
);
CREATE INDEX idx_aib_cp_account_failure_ready ON aib_cp_account_failures(created_at,command_id) WHERE NOT handled;
