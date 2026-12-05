
CREATE TABLE IF NOT EXISTS aib_event_sources (
 id TEXT PRIMARY KEY, scope TEXT NOT NULL, project_id TEXT NOT NULL DEFAULT '', owner_id TEXT NOT NULL,
 name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL, channel_id TEXT NOT NULL DEFAULT '',
 created_at TIMESTAMPTZ NOT NULL, updated_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS aib_event_sources_scope ON aib_event_sources (project_id,owner_id);
CREATE TABLE IF NOT EXISTS aib_channels (
 id TEXT PRIMARY KEY, scope TEXT NOT NULL, project_id TEXT NOT NULL DEFAULT '', owner_id TEXT NOT NULL,
 name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', provider TEXT NOT NULL,
 inbound_enabled BOOL NOT NULL DEFAULT false, outbound_enabled BOOL NOT NULL DEFAULT false,
 source_id TEXT NOT NULL DEFAULT '', webhook_token_hash TEXT NOT NULL DEFAULT '', sealed_config BYTEA,
 status_summary JSONB NOT NULL DEFAULT '{}', enabled BOOL NOT NULL DEFAULT true, version BIGINT NOT NULL DEFAULT 1,
 created_at TIMESTAMPTZ NOT NULL, updated_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS aib_channels_scope ON aib_channels (project_id,owner_id);
CREATE TABLE IF NOT EXISTS aib_events (
 id TEXT PRIMARY KEY, source_id TEXT NOT NULL REFERENCES aib_event_sources(id) ON DELETE CASCADE, scope TEXT NOT NULL,
 project_id TEXT NOT NULL DEFAULT '', dedup_key TEXT NOT NULL, hop_count INT NOT NULL DEFAULT 0,
 root_event_id TEXT NOT NULL DEFAULT '', sender TEXT NOT NULL DEFAULT '', event_type TEXT NOT NULL DEFAULT '', summary TEXT NOT NULL,
 payload JSONB NOT NULL DEFAULT '{}', attachments JSONB NOT NULL DEFAULT '[]', circuit_broken BOOL NOT NULL DEFAULT false,
 created_at TIMESTAMPTZ NOT NULL, UNIQUE(source_id,dedup_key)
);
CREATE INDEX IF NOT EXISTS aib_events_source ON aib_events (source_id,created_at DESC,id);
CREATE TABLE IF NOT EXISTS aib_event_subscriptions (
 id TEXT PRIMARY KEY, source_id TEXT NOT NULL REFERENCES aib_event_sources(id) ON DELETE CASCADE, scope TEXT NOT NULL,
 project_id TEXT NOT NULL DEFAULT '', name TEXT NOT NULL, authorized_by TEXT NOT NULL, enabled BOOL NOT NULL DEFAULT true,
 paused_auth BOOL NOT NULL DEFAULT false, filter JSONB NOT NULL DEFAULT '{}', target_kind TEXT NOT NULL,
 target_id TEXT NOT NULL, target_config JSONB NOT NULL DEFAULT '{}', created_at TIMESTAMPTZ NOT NULL, updated_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS aib_event_subscriptions_source ON aib_event_subscriptions (source_id);
CREATE INDEX IF NOT EXISTS aib_event_subscriptions_author ON aib_event_subscriptions (project_id,authorized_by);
CREATE TABLE IF NOT EXISTS aib_event_deliveries (
 id TEXT PRIMARY KEY, event_id TEXT NOT NULL REFERENCES aib_events(id) ON DELETE CASCADE,
 subscription_id TEXT NOT NULL REFERENCES aib_event_subscriptions(id) ON DELETE CASCADE, source_id TEXT NOT NULL,
 target_kind TEXT NOT NULL, target_id TEXT NOT NULL, status TEXT NOT NULL,
 attempts INT NOT NULL DEFAULT 0, next_retry_at TIMESTAMPTZ NOT NULL, result_ref TEXT NOT NULL DEFAULT '',
 last_error TEXT NOT NULL DEFAULT '', created_at TIMESTAMPTZ NOT NULL, updated_at TIMESTAMPTZ NOT NULL,
 UNIQUE(event_id,subscription_id)
);
CREATE INDEX IF NOT EXISTS aib_event_deliveries_queue ON aib_event_deliveries (next_retry_at,id) WHERE status IN ('pending','delivering');
CREATE INDEX IF NOT EXISTS aib_event_deliveries_session ON aib_event_deliveries (target_id,next_retry_at) WHERE target_kind='session' AND status='pending';
CREATE INDEX IF NOT EXISTS aib_event_deliveries_source ON aib_event_deliveries (source_id,created_at DESC);
CREATE INDEX IF NOT EXISTS aib_event_deliveries_sub ON aib_event_deliveries (subscription_id,created_at DESC);
CREATE TABLE IF NOT EXISTS aib_channel_sends (
 id TEXT PRIMARY KEY, channel_id TEXT NOT NULL REFERENCES aib_channels(id) ON DELETE CASCADE,
 delivery_id TEXT UNIQUE, message_id TEXT NOT NULL DEFAULT '', status TEXT NOT NULL,
 last_error TEXT NOT NULL DEFAULT '', created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS aib_channel_sends_echo ON aib_channel_sends (channel_id,message_id) WHERE message_id <> '';


ALTER TABLE aib_event_subscriptions ADD COLUMN IF NOT EXISTS allowed_scopes TEXT[];
ALTER TABLE aib_events ADD COLUMN IF NOT EXISTS allowed_scopes TEXT[];
ALTER TABLE aib_event_deliveries ADD COLUMN IF NOT EXISTS allowed_scopes TEXT[];
