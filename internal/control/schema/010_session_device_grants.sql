CREATE TABLE aib_cp_session_device_grants (
    session_id text NOT NULL REFERENCES aib_cp_sessions(id) ON DELETE CASCADE,
    device_id text NOT NULL,
    owner_id text NOT NULL,
    execution_epoch bigint NOT NULL,
    PRIMARY KEY (session_id, device_id)
);
