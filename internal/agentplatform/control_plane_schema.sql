CREATE TABLE IF NOT EXISTS aib_cp_crypto_keys (
    key_id      TEXT PRIMARY KEY,
    version     INTEGER NOT NULL,
    salt        TEXT NOT NULL,
    wrapped_dek TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL,
    rotated_at  TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS aib_cp_meta (
    id                    SMALLINT PRIMARY KEY CHECK (id = 1),
    version               INTEGER NOT NULL,
    bootstrap_user_id     TEXT NOT NULL DEFAULT '',
    catalog_seq           BIGINT NOT NULL DEFAULT 0,
    system_settings       JSONB,
    remote_state          JSONB,
    migrated_from_file_at TIMESTAMPTZ,
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS aib_cp_users (
    id         TEXT PRIMARY KEY,
    record     JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS aib_cp_account_sessions (
    token_hash TEXT PRIMARY KEY,
    record     JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS aib_cp_projects (
    id         TEXT PRIMARY KEY,
    record     JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS aib_cp_locations (
    id         TEXT PRIMARY KEY,
    record     JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS aib_cp_invitations (
    id         TEXT PRIMARY KEY,
    record     JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS aib_cp_workspaces (
    id         TEXT PRIMARY KEY,
    record     JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS aib_cp_machines (
    id         TEXT PRIMARY KEY,
    record     JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS aib_cp_sessions (
    id          TEXT PRIMARY KEY,
    owner_id    TEXT NOT NULL DEFAULT '',
    project_id  TEXT NOT NULL DEFAULT '',
    machine_id  TEXT NOT NULL DEFAULT '',
    archived_at TIMESTAMPTZ,
    status      TEXT NOT NULL DEFAULT '',
    meta        JSONB NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_aib_cp_sessions_owner_archived
    ON aib_cp_sessions (owner_id, archived_at);

CREATE INDEX IF NOT EXISTS idx_aib_cp_sessions_project
    ON aib_cp_sessions (project_id) WHERE project_id <> '';

CREATE TABLE IF NOT EXISTS aib_cp_session_events (
    session_id   TEXT NOT NULL REFERENCES aib_cp_sessions(id) ON DELETE CASCADE,
    sequence     BIGINT NOT NULL,
    event_id     TEXT NOT NULL,
    payload_hash TEXT NOT NULL DEFAULT '',
    event_json   JSONB NOT NULL,
    PRIMARY KEY (session_id, sequence)
);

CREATE TABLE IF NOT EXISTS aib_cp_session_shares (
    id         TEXT PRIMARY KEY,
    record     JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS aib_cp_resident_agents (
    id         TEXT PRIMARY KEY,
    record     JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS aib_cp_resident_message_changes (
    ord    BIGINT PRIMARY KEY,
    record JSONB NOT NULL
);

CREATE TABLE IF NOT EXISTS aib_cp_catalog_records (
    id         TEXT PRIMARY KEY,
    record     JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS aib_cp_account_bindings (
    id         TEXT PRIMARY KEY,
    record     JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS aib_cp_account_sync (
    id         TEXT PRIMARY KEY,
    record     JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS aib_cp_configuration_sync (
    id         TEXT PRIMARY KEY,
    record     JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS aib_cp_machine_settings (
    id         TEXT PRIMARY KEY,
    record     JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS aib_cp_operations (
    id         TEXT PRIMARY KEY,
    record     JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS aib_cp_resource_sync (
    id         TEXT PRIMARY KEY,
    record     JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS aib_cp_enrollments (
    id         TEXT PRIMARY KEY,
    record     JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS aib_cp_commands (
    id         TEXT PRIMARY KEY,
    ord        BIGINT NOT NULL,
    machine_id TEXT NOT NULL DEFAULT '',
    session_id TEXT NOT NULL DEFAULT '',
    retired    BOOLEAN NOT NULL DEFAULT FALSE,
    record     JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_aib_cp_commands_ord ON aib_cp_commands (ord);
CREATE INDEX IF NOT EXISTS idx_aib_cp_commands_session ON aib_cp_commands (session_id) WHERE session_id <> '';

CREATE TABLE IF NOT EXISTS aib_cp_replays (
    replay_key   TEXT PRIMARY KEY,
    owner_id     TEXT NOT NULL DEFAULT '',
    request_hash TEXT NOT NULL,
    status       INTEGER NOT NULL,
    response     BYTEA NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_aib_cp_replays_created ON aib_cp_replays (created_at);

-- Unified Storage Registry (migrated from registry.json)
CREATE TABLE IF NOT EXISTS aib_storage_registry (
    id                    SMALLINT PRIMARY KEY CHECK (id = 1),
    registry              JSONB NOT NULL,
    migrated_from_file_at TIMESTAMPTZ,
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Unified Shared Memory / Knowledge Base (migrated from state.json.memories/)
CREATE TABLE IF NOT EXISTS aib_mem_meta (
    id                    SMALLINT PRIMARY KEY CHECK (id = 1),
    version               INTEGER NOT NULL,
    migrated_from_file_at TIMESTAMPTZ,
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS aib_mem_libraries (
    id         TEXT PRIMARY KEY,
    record     JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS aib_mem_items (
    id         TEXT PRIMARY KEY,
    record     JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS aib_mem_tokens (
    id         TEXT PRIMARY KEY,
    record     JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS aib_mem_replays (
    replay_key TEXT PRIMARY KEY,
    record     JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS aib_mem_blobs (
    id         TEXT PRIMARY KEY,
    ciphertext BYTEA NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Unified Personal Resources / Account Pools / Credentials (migrated from state.json.resources/)
CREATE TABLE IF NOT EXISTS aib_res_meta (
    id                    SMALLINT PRIMARY KEY CHECK (id = 1),
    version               INTEGER NOT NULL,
    seeded_integrations   JSONB,
    migrated_from_file_at TIMESTAMPTZ,
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS aib_res_records (
    id         TEXT PRIMARY KEY,
    record     JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS aib_res_account_pools (
    id         TEXT PRIMARY KEY,
    record     JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS aib_res_account_health (
    id         TEXT PRIMARY KEY,
    record     JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS aib_res_config_variables (
    id         TEXT PRIMARY KEY,
    record     JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS aib_res_model_pins (
    id         TEXT PRIMARY KEY,
    record     JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS aib_res_replays (
    replay_key TEXT PRIMARY KEY,
    record     JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS aib_res_blobs (
    id         TEXT PRIMARY KEY,
    ciphertext BYTEA NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Unified Storage Virtual Directory Trees (migrated from vdirs/*.json)
CREATE TABLE IF NOT EXISTS aib_storage_vdirs (
    id                    TEXT PRIMARY KEY,
    tree                  JSONB NOT NULL,
    migrated_from_file_at TIMESTAMPTZ,
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
