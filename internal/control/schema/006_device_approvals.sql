CREATE TABLE aib_cp_device_approvals (
    id text PRIMARY KEY,
    session_id text NOT NULL REFERENCES aib_cp_sessions(id) ON DELETE CASCADE,
    epoch bigint NOT NULL,
    previous_status text NOT NULL,
    status text NOT NULL CHECK (status IN ('pending','allow','deny')),
    expires_at timestamptz NOT NULL
);
CREATE INDEX idx_aib_cp_device_approvals_expiry ON aib_cp_device_approvals(expires_at);
