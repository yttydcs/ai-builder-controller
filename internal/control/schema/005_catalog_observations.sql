ALTER TABLE aib_cp_commands ADD COLUMN catalog_generation bigint;
CREATE TABLE aib_cp_catalog_observations (
    session_id text NOT NULL REFERENCES aib_cp_sessions(id) ON DELETE CASCADE,
    event_id text NOT NULL,
    request_hash text NOT NULL,
    PRIMARY KEY (session_id, event_id)
);
