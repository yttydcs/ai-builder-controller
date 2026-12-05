CREATE TABLE IF NOT EXISTS aib_data_tables (
    id TEXT PRIMARY KEY, scope TEXT NOT NULL, project_id TEXT NOT NULL DEFAULT '',
    owner_id TEXT NOT NULL, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
    primary_col_id TEXT NOT NULL, default_row_height INT NOT NULL DEFAULT 36,
    schema_version BIGINT NOT NULL DEFAULT 1,
    revision BIGINT NOT NULL DEFAULT 0, next_row_seq BIGINT NOT NULL DEFAULT 1,
    row_estimate BIGINT NOT NULL DEFAULT 0, slot_counters JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL, updated_at TIMESTAMPTZ NOT NULL
);
ALTER TABLE aib_data_tables ADD COLUMN IF NOT EXISTS default_row_height INT NOT NULL DEFAULT 36;
ALTER TABLE aib_data_tables ADD COLUMN IF NOT EXISTS es_count_unreliable BOOLEAN NOT NULL DEFAULT false;
CREATE INDEX IF NOT EXISTS idx_aib_data_tables_scope ON aib_data_tables (scope, project_id, owner_id, id);
CREATE TABLE IF NOT EXISTS aib_data_columns (
    table_id TEXT NOT NULL, id TEXT NOT NULL, name TEXT NOT NULL, type TEXT NOT NULL,
    ord INT NOT NULL, unique_flag BOOLEAN NOT NULL DEFAULT FALSE, es_slot TEXT NOT NULL DEFAULT '',
    config JSONB NOT NULL DEFAULT '{}', PRIMARY KEY (table_id, id)
);
CREATE TABLE IF NOT EXISTS aib_data_rows (
    table_id TEXT NOT NULL, row_id TEXT NOT NULL, row_seq BIGINT NOT NULL,
    version BIGINT NOT NULL DEFAULT 1, cells JSONB NOT NULL DEFAULT '{}',
    claim_token TEXT NOT NULL DEFAULT '', claimed_by TEXT NOT NULL DEFAULT '',
    lease_until TIMESTAMPTZ, created_at TIMESTAMPTZ NOT NULL, updated_at TIMESTAMPTZ NOT NULL,
    updated_by TEXT NOT NULL, PRIMARY KEY (table_id,row_id), UNIQUE (table_id,row_seq)
);
CREATE INDEX IF NOT EXISTS idx_aib_data_rows_claim
    ON aib_data_rows (table_id, COALESCE(lease_until, '-infinity'::timestamptz), row_seq);
CREATE TABLE IF NOT EXISTS aib_data_unique_keys (
    table_id TEXT NOT NULL, col_id TEXT NOT NULL, key_value TEXT NOT NULL, row_id TEXT NOT NULL,
    PRIMARY KEY (table_id,col_id,key_value)
);
CREATE INDEX IF NOT EXISTS idx_aib_data_unique_keys_row ON aib_data_unique_keys (table_id,row_id);
CREATE TABLE IF NOT EXISTS aib_data_relations (
    src_table TEXT NOT NULL, src_row TEXT NOT NULL, col_id TEXT NOT NULL,
    dst_table TEXT NOT NULL, dst_row TEXT NOT NULL, ord INT NOT NULL DEFAULT 0,
    PRIMARY KEY (src_table,src_row,col_id,dst_table,dst_row)
);
CREATE INDEX IF NOT EXISTS idx_aib_data_relations_reverse
    ON aib_data_relations (dst_table,dst_row,src_table,col_id,src_row);
-- On a populated store, build this index separately with CREATE INDEX CONCURRENTLY
-- so startup does not block relation writes for the duration of the build.
-- CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_aib_data_relations_preview
--     ON aib_data_relations (src_table,src_row,col_id,ord,dst_row);
DO $$ BEGIN
    IF to_regclass('idx_aib_data_relations_preview') IS NULL
        AND NOT EXISTS (SELECT 1 FROM aib_data_relations LIMIT 1) THEN
        CREATE INDEX idx_aib_data_relations_preview ON aib_data_relations (src_table,src_row,col_id,ord,dst_row);
    END IF;
END $$;
CREATE TABLE IF NOT EXISTS aib_data_outbox (
    seq BIGSERIAL PRIMARY KEY, table_id TEXT NOT NULL, row_id TEXT NOT NULL,
    revision BIGINT NOT NULL, op TEXT NOT NULL, deleted_version BIGINT NOT NULL DEFAULT 0
);
ALTER TABLE aib_data_outbox ADD COLUMN IF NOT EXISTS seq_from BIGINT NOT NULL DEFAULT 0;
ALTER TABLE aib_data_outbox ADD COLUMN IF NOT EXISTS seq_to BIGINT NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS aib_data_write_receipts (
    table_id TEXT NOT NULL, actor_id TEXT NOT NULL, idempotency_key TEXT NOT NULL,
    body_sha256 TEXT NOT NULL, revision BIGINT NOT NULL, inserted INT NOT NULL,
    row_ids TEXT[] NOT NULL, created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (table_id, actor_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_aib_data_write_receipts_created ON aib_data_write_receipts (created_at);
CREATE INDEX IF NOT EXISTS idx_aib_data_outbox_revision ON aib_data_outbox (table_id,revision);
CREATE INDEX IF NOT EXISTS idx_aib_data_outbox_rev_seq ON aib_data_outbox (table_id,revision,seq);
CREATE TABLE IF NOT EXISTS aib_table_shares (
    id TEXT PRIMARY KEY, table_id TEXT NOT NULL, owner_id TEXT NOT NULL, mode TEXT NOT NULL,
    audience TEXT NOT NULL, member_ids TEXT[] NOT NULL DEFAULT '{}', content_mode TEXT NOT NULL,
    snapshot_id TEXT NOT NULL DEFAULT '', permission TEXT NOT NULL, token_hash TEXT NOT NULL DEFAULT '',
    sealed_token TEXT NOT NULL DEFAULT '', permanent BOOLEAN NOT NULL, expires_at TIMESTAMPTZ,
    unlimited_views BOOLEAN NOT NULL, max_views BIGINT NOT NULL DEFAULT 0,
    view_count BIGINT NOT NULL DEFAULT 0, revoked_at TIMESTAMPTZ, created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_aib_table_shares_table ON aib_table_shares (table_id,id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_aib_table_shares_token ON aib_table_shares (token_hash) WHERE token_hash <> '';
CREATE TABLE IF NOT EXISTS aib_table_snapshots (
    id TEXT PRIMARY KEY, table_id TEXT NOT NULL, name TEXT NOT NULL, schema_snapshot JSONB NOT NULL,
    row_count BIGINT NOT NULL, chunk_count INT NOT NULL, created_by TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_aib_table_snapshots_table ON aib_table_snapshots (table_id,id);
CREATE TABLE IF NOT EXISTS aib_table_snapshot_chunks (
    snapshot_id TEXT NOT NULL, chunk_seq INT NOT NULL, row_count INT NOT NULL, gzip_rows BYTEA NOT NULL,
    PRIMARY KEY (snapshot_id,chunk_seq)
);
