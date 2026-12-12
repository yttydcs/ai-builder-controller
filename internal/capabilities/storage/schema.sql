-- Unified Storage Registry
CREATE TABLE IF NOT EXISTS aib_storage_registry (
    id                    SMALLINT PRIMARY KEY CHECK (id = 1),
    registry              JSONB NOT NULL,
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Unified Storage Virtual Directory Trees
CREATE TABLE IF NOT EXISTS aib_storage_vdirs (
    id                    TEXT PRIMARY KEY,
    tree                  JSONB NOT NULL,
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
