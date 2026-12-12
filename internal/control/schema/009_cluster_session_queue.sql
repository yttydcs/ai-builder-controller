CREATE TABLE aib_cp_cluster_session_queue (
    session_id text PRIMARY KEY REFERENCES aib_cp_sessions(id) ON DELETE CASCADE,
    cluster_id text NOT NULL REFERENCES aib_cp_machines(id),
    payload jsonb NOT NULL,
    endpoint text NOT NULL,
    queued_at timestamptz NOT NULL
);
CREATE INDEX idx_aib_cp_cluster_session_dispatch ON aib_cp_cluster_session_queue(cluster_id,queued_at,session_id);
