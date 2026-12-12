-- Entity layouts used by the previous PostgreSQL control plane.
CREATE TABLE aib_cp_meta (id smallint PRIMARY KEY CHECK(id=1), version int NOT NULL,
    bootstrap_user_id text NOT NULL DEFAULT '', catalog_seq bigint NOT NULL DEFAULT 0,
    system_settings jsonb, remote_state jsonb, updated_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE aib_cp_users (id text PRIMARY KEY, record jsonb NOT NULL, updated_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE aib_cp_projects (LIKE aib_cp_users INCLUDING ALL);
CREATE TABLE aib_cp_locations (LIKE aib_cp_users INCLUDING ALL);
CREATE TABLE aib_cp_invitations (LIKE aib_cp_users INCLUDING ALL);
CREATE TABLE aib_cp_workspaces (LIKE aib_cp_users INCLUDING ALL);
CREATE TABLE aib_cp_machines (LIKE aib_cp_users INCLUDING ALL);
CREATE TABLE aib_cp_operations (LIKE aib_cp_users INCLUDING ALL);
CREATE TABLE aib_cp_resident_agents (LIKE aib_cp_users INCLUDING ALL);
CREATE TABLE aib_cp_account_sessions (token_hash text PRIMARY KEY, record jsonb NOT NULL, updated_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE aib_cp_sessions (id text PRIMARY KEY, owner_id text NOT NULL DEFAULT '', project_id text NOT NULL DEFAULT '',
    machine_id text NOT NULL DEFAULT '', archived_at timestamptz, status text NOT NULL DEFAULT '', meta jsonb NOT NULL, updated_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE aib_cp_session_events (session_id text NOT NULL REFERENCES aib_cp_sessions(id) ON DELETE CASCADE,
    sequence bigint NOT NULL, event_id text NOT NULL, payload_hash text NOT NULL DEFAULT '', event_json jsonb NOT NULL, PRIMARY KEY(session_id,sequence));
CREATE TABLE aib_cp_commands (id text PRIMARY KEY, ord bigint NOT NULL, machine_id text NOT NULL DEFAULT '', session_id text NOT NULL DEFAULT '',
    retired boolean NOT NULL DEFAULT false, record jsonb NOT NULL, updated_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE aib_mem_tokens (LIKE aib_cp_users INCLUDING ALL);
CREATE TABLE aib_res_records (LIKE aib_cp_users INCLUDING ALL);

INSERT INTO aib_cp_users (id,record) VALUES('first',
    '{"user":{"id":"first","name":"Administrator","email":"first@example.test","isSiteAdmin":true},"passwordHash":"fixture","createdAt":"2026-01-01T00:00:00Z"}');
INSERT INTO aib_cp_account_sessions(token_hash,record) VALUES(
    encode(sha256(convert_to('cookie-secret-for-old-data','UTF8')),'hex'), '{"userId":"first","expiresAt":"2026-02-01T00:00:00Z"}');
INSERT INTO aib_mem_tokens(id,record) VALUES('pat-1',
    jsonb_build_object('hash',encode(sha256(convert_to('amem_fixture-secret-for-old-data','UTF8')),'hex'),
        'ownerId','first','token','{"id":"pat-1","name":"Stored PAT","mode":"read","scopes":["files"],"allScopes":true}'::jsonb));
INSERT INTO aib_cp_projects (id,record) VALUES ('p',
    '{"project":{"id":"p","name":"Project","ownerId":"first","createdAt":"2026-01-01T00:00:00Z"},"members":{"first":{"role":"owner","joinedAt":"2026-01-01T00:00:00Z"}},"boundDevices":[{"deviceId":"device","ownerId":"first","mode":"ask","addedAt":"2026-01-01T00:00:00Z"}]}');
INSERT INTO aib_cp_machines(id,record) VALUES('m','{"machine":{"instanceId":"instance","ownerId":"first","os":"windows"}}');
INSERT INTO aib_cp_locations(id,record) VALUES('location','{"id":"location","projectId":"p","machineId":"m","mode":"managed","cwd":"D:\\repo","createdAt":"2026-01-01T00:00:00Z"}');
INSERT INTO aib_cp_workspaces(id,record) VALUES('w','{"workspace":{"id":"w","name":"Personal","projectId":"","machineId":"m","kind":"main","path":"D:\\aib","isDefault":true,"status":"ready","needsRebuild":true,"createdAt":"2026-01-01T00:00:00Z"},"ownerId":"first","pendingCommandId":"cmd"}');
INSERT INTO aib_cp_invitations(id,record) VALUES('invite','{"invitation":{"id":"invite","projectId":"p","role":"editor","maxUses":2,"usedCount":1,"createdAt":"2026-01-01T00:00:00Z"},"tokenHash":"invitation-hash","tokenCipher":"dGVzdA=="}');
INSERT INTO aib_cp_sessions(id,owner_id,project_id,machine_id,status,meta) VALUES('s','first','p','m','running','{"session":{"workspaceId":"w"},"instanceId":"instance"}');
INSERT INTO aib_cp_session_events VALUES('s',4,'event-4','hash','{"eventId":"event-4","sequence":4}');
INSERT INTO aib_cp_commands (id,ord,machine_id,record) VALUES('cmd',4,'m',
    '{"workspaceId":"w","instanceId":"instance","command":{"id":"cmd","machineId":"m","type":"workspace_prepare","payload":{},"createdAt":"2026-01-01T00:00:00Z"}}');
INSERT INTO aib_cp_commands (id,ord,machine_id,retired,record) VALUES('old-cmd',2,'m',true,
    '{"instanceId":"old-instance","command":{"id":"old-cmd","machineId":"m","type":"inspect","payload":{}}}');
INSERT INTO aib_cp_operations(id,record) VALUES('op','{"ownerId":"first","operation":{"projectId":"p","machineId":"m","status":"pending","expiresAt":"2026-02-01T00:00:00Z"}}');
INSERT INTO aib_cp_resident_agents(id,record) VALUES('resident','{"ownerId":"first","projectId":"p","machineId":"m","epoch":2,"activeSessionId":"s"}');
INSERT INTO aib_res_records(id,record) VALUES('device','{"kind":"device_resource","ownerId":"first"}');
INSERT INTO aib_cp_meta(id,version,bootstrap_user_id,catalog_seq,system_settings,remote_state)
VALUES(1,8,'first',12,'{"version":5,"nodeUpdate":{"channel":"beta","checkIntervalMinutes":45},"updatedAt":"2026-01-01T00:00:00Z"}',
    '{
       "settings":{"device":{"deviceId":"device","version":2,"executorMachineId":"m"}},
       "sessions":{"r":{"session":{"deviceId":"device","executorMachineId":"m","instanceId":"instance","epoch":3,"kind":"ssh","status":"closed",
         "createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-01T00:00:00Z"},"deletedAt":"2026-01-02T00:00:00Z",
         "snapshot":{"ownerId":"first","machineId":"m","instanceId":"instance","relayGeneration":"old"}}},
       "operations":{"o":{"operation":{"deviceId":"device","kind":"scale","status":"pending","createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-01T00:00:00Z"},
         "snapshot":{"ownerId":"first","machineId":"m","instanceId":"instance","relayGeneration":"old"},"expiresAt":"2026-02-01T00:00:00Z"}}
     }');


CREATE TABLE aib_cp_catalog_records (LIKE aib_cp_users INCLUDING ALL);
CREATE TABLE aib_cp_account_bindings (LIKE aib_cp_users INCLUDING ALL);
CREATE TABLE aib_cp_configuration_sync (LIKE aib_cp_users INCLUDING ALL);
INSERT INTO aib_cp_catalog_records(id,record) VALUES('aib_nul_esc_v1:m%00h',
    '{"invalidationGen":2,"lastBaseSeq":11,"revision":3,"snapshot":{"kind":"catalog","models":[{"id":"model","configOptions":[]}]},"lastModelSeq":{"model":10}}');
INSERT INTO aib_cp_account_bindings(id,record) VALUES('aib_nul_esc_v1:m%00h',
    '{"machineId":"m","harnessId":"h","cloudAccountId":"account","cloudAccountVersion":9,"poolId":"pool"}');
INSERT INTO aib_cp_configuration_sync(id,record) VALUES('configuration',
    '{"ownerId":"first","policy":{"resourceId":"configuration","version":6,"scope":"all","autoSync":true},
      "deployments":{"m:h":{"machineId":"m","harnessId":"h","resourceVersion":4,"syncedVersion":3,"instanceId":"instance"}}}');
