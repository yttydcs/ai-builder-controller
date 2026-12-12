CREATE TABLE aib_cp_session_message_outbox (
    ord bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    session_id text NOT NULL,
    row_key text NOT NULL,
    project_id text NOT NULL,
    owner_id text NOT NULL,
    title text NOT NULL,
    scope text NOT NULL,
    resident_id text NOT NULL,
    payload jsonb NOT NULL,
    UNIQUE(session_id,row_key)
);

