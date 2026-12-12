CREATE TABLE IF NOT EXISTS aib_http_idempotency (
    namespace TEXT NOT NULL,
    scope TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    request_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    response JSONB NOT NULL,
    expires_at TIMESTAMPTZ,
    payload_bytes INT NOT NULL,
    priority BOOLEAN NOT NULL,
    PRIMARY KEY (namespace, scope, actor_id, request_key)
);
CREATE INDEX IF NOT EXISTS aib_http_idempotency_expiration ON aib_http_idempotency (namespace, expires_at);
