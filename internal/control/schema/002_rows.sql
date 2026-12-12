ALTER TABLE aib_cp_users ADD COLUMN email TEXT, ADD COLUMN password_hash TEXT,
    ADD COLUMN is_site_admin BOOLEAN NOT NULL DEFAULT false, ADD COLUMN created_at TIMESTAMPTZ;
UPDATE aib_cp_users SET email=lower(btrim(record#>>'{user,email}')),
    password_hash=record->>'passwordHash', is_site_admin=coalesce((record#>>'{user,isSiteAdmin}')::boolean,false),
    created_at=(record->>'createdAt')::timestamptz, record=(record->'user')-'email'-'isSiteAdmin';
ALTER TABLE aib_cp_users ALTER email SET NOT NULL, ALTER password_hash SET NOT NULL, ALTER created_at SET NOT NULL,
    ADD CONSTRAINT aib_cp_users_normalized_email CHECK (email <> '' AND email = lower(btrim(email))),
    ADD UNIQUE (email);

CREATE TABLE aib_cp_bootstrap (
    id SMALLINT PRIMARY KEY CHECK (id=1),
    user_id TEXT NOT NULL REFERENCES aib_cp_users(id) DEFERRABLE INITIALLY DEFERRED
);
INSERT INTO aib_cp_bootstrap SELECT 1,to_jsonb(m)->>'bootstrap_user_id' FROM aib_cp_meta m
    WHERE to_jsonb(m)->>'bootstrap_user_id' <> '';

CREATE TABLE aib_cp_system_settings (
    id SMALLINT PRIMARY KEY CHECK (id=1),
    version BIGINT NOT NULL CHECK (version > 0),
    node_update JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);
INSERT INTO aib_cp_system_settings
SELECT 1, coalesce((s->>'version')::bigint,1),
    '{"channel":"stable","releaseSourceUrl":"https://api.github.com/repos/yttydcs/ai-builder-node/releases","rolloutMode":"manual","requireIdle":true,"checkIntervalMinutes":30}'::jsonb
        || coalesce(s->'nodeUpdate','{}'::jsonb),
    coalesce((s->>'updatedAt')::timestamptz,now())
FROM (VALUES (1)) seed(id) LEFT JOIN aib_cp_meta m USING (id)
CROSS JOIN LATERAL (SELECT nullif(to_jsonb(m)->'system_settings','null'::jsonb)) settings(s);

ALTER TABLE aib_cp_account_sessions ADD COLUMN user_id TEXT REFERENCES aib_cp_users(id) ON DELETE CASCADE, ADD COLUMN expires_at TIMESTAMPTZ;
UPDATE aib_cp_account_sessions SET user_id=record->>'userId', expires_at=(record->>'expiresAt')::timestamptz;
ALTER TABLE aib_cp_account_sessions ALTER user_id SET NOT NULL, ALTER expires_at SET NOT NULL, DROP COLUMN record;
CREATE INDEX idx_aib_cp_account_sessions_owner ON aib_cp_account_sessions(user_id);
CREATE INDEX idx_aib_cp_account_sessions_expiry ON aib_cp_account_sessions(expires_at);

CREATE TABLE aib_cp_pat_credentials (
    token_hash TEXT PRIMARY KEY,
    id TEXT NOT NULL UNIQUE,
    user_id TEXT NOT NULL,
    scopes TEXT[] NOT NULL,
    expires_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    record JSONB NOT NULL
);
CREATE INDEX idx_aib_cp_pat_credentials_owner ON aib_cp_pat_credentials(user_id);
DO $$
BEGIN
    IF to_regclass('aib_mem_tokens') IS NOT NULL THEN
        INSERT INTO aib_cp_pat_credentials(token_hash,id,user_id,scopes,revoked_at,record)
        SELECT record->>'hash',id,record->>'ownerId',
               ARRAY(SELECT jsonb_array_elements_text(nullif(record#>'{token,scopes}','null'::jsonb))),
               (record#>>'{token,revokedAt}')::timestamptz,(record->'token')-'scopes'-'revokedAt'
        FROM aib_mem_tokens;
    END IF;
END
$$;

ALTER TABLE aib_cp_projects ADD COLUMN owner_id TEXT, ADD COLUMN created_at TIMESTAMPTZ;
CREATE TABLE aib_cp_project_members (
    project_id TEXT NOT NULL REFERENCES aib_cp_projects(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('owner','admin','editor','viewer')),
    joined_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (project_id,user_id)
);
CREATE INDEX idx_aib_cp_project_members_user ON aib_cp_project_members(user_id,project_id);
CREATE UNIQUE INDEX idx_aib_cp_project_members_owner ON aib_cp_project_members(project_id) WHERE role='owner';

CREATE TABLE aib_cp_project_bindings (
    project_id TEXT NOT NULL REFERENCES aib_cp_projects(id) ON DELETE CASCADE,
    device_id TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('read_only','ask','allow')),
    owner_id TEXT NOT NULL,
    record JSONB NOT NULL,
    PRIMARY KEY (project_id,device_id)
);
CREATE INDEX idx_aib_cp_project_bindings_device ON aib_cp_project_bindings(device_id,project_id);
CREATE INDEX idx_aib_cp_project_bindings_owner ON aib_cp_project_bindings(project_id,owner_id);
INSERT INTO aib_cp_project_members
    SELECT id, m.key, m.value->>'role',(m.value->>'joinedAt')::timestamptz
    FROM aib_cp_projects CROSS JOIN LATERAL jsonb_each(nullif(record->'members','null'::jsonb)) m;
INSERT INTO aib_cp_project_bindings
    SELECT id,b->>'deviceId',coalesce(nullif(b->>'mode',''),'ask'),coalesce(b->>'ownerId',''),b-ARRAY['deviceId','mode','ownerId']
    FROM aib_cp_projects CROSS JOIN LATERAL jsonb_array_elements(nullif(record->'boundDevices','null'::jsonb)) b;
UPDATE aib_cp_projects SET owner_id=record#>>'{project,ownerId}', created_at=(record#>>'{project,createdAt}')::timestamptz,
    record=(record->'project')-'id'-'ownerId'-'createdAt'-'updatedAt'-'myRole';
ALTER TABLE aib_cp_projects ALTER owner_id SET NOT NULL, ALTER created_at SET NOT NULL;
CREATE INDEX idx_aib_cp_projects_owner ON aib_cp_projects(owner_id);

ALTER TABLE aib_cp_machines ADD COLUMN owner_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN instance_id TEXT NOT NULL DEFAULT '', ADD COLUMN revoked BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN token_hash TEXT, ADD COLUMN cluster_id TEXT, ADD COLUMN last_seen TIMESTAMPTZ, ADD COLUMN version BIGINT NOT NULL DEFAULT 1;
UPDATE aib_cp_machines SET owner_id=coalesce(record#>>'{machine,ownerId}',''),
    instance_id=coalesce(record#>>'{machine,instanceId}',''), revoked=coalesce((record#>>'{machine,revoked}')::boolean,false),
    token_hash=nullif(record->>'tokenHash',''),cluster_id=nullif(record->>'hiddenClusterId',''),
    last_seen=(record#>>'{machine,lastSeen}')::timestamptz,version=greatest(coalesce((record#>>'{machine,metadataVersion}')::bigint,1),1);
CREATE INDEX idx_aib_cp_machines_owner ON aib_cp_machines(owner_id,id) WHERE NOT revoked;
CREATE UNIQUE INDEX idx_aib_cp_machines_token ON aib_cp_machines(token_hash) WHERE token_hash IS NOT NULL AND NOT revoked;
CREATE INDEX idx_aib_cp_machines_cluster ON aib_cp_machines(cluster_id,id) WHERE cluster_id IS NOT NULL AND NOT revoked;
ALTER TABLE aib_cp_enrollments ADD COLUMN owner_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN target_machine_id TEXT, ADD COLUMN cluster_id TEXT, ADD COLUMN token_hash TEXT,
    ADD COLUMN expires_at TIMESTAMPTZ, ADD COLUMN used BOOLEAN NOT NULL DEFAULT false;
UPDATE aib_cp_enrollments SET owner_id=coalesce(record->>'ownerId',''),
    target_machine_id=nullif(record->>'targetMachineId',''),cluster_id=nullif(record->>'clusterMachineId',''),
    token_hash=nullif(record->>'hash',''),expires_at=(record->>'expiresAt')::timestamptz,used=coalesce((record->>'used')::boolean,false);
CREATE UNIQUE INDEX idx_aib_cp_enrollments_token ON aib_cp_enrollments(token_hash) WHERE NOT used;
CREATE INDEX idx_aib_cp_enrollments_expiry ON aib_cp_enrollments(expires_at);

ALTER TABLE aib_cp_locations ADD COLUMN project_id TEXT, ADD COLUMN machine_id TEXT;
UPDATE aib_cp_locations SET project_id=record->>'projectId', machine_id=record->>'machineId';
ALTER TABLE aib_cp_locations ALTER project_id SET NOT NULL, ALTER machine_id SET NOT NULL;
CREATE INDEX idx_aib_cp_locations_project_machine ON aib_cp_locations(project_id,machine_id);

ALTER TABLE aib_cp_invitations ADD COLUMN project_id TEXT REFERENCES aib_cp_projects(id) ON DELETE CASCADE, ADD COLUMN token_hash TEXT, ADD COLUMN role TEXT,
    ADD COLUMN email TEXT, ADD COLUMN expires_at TIMESTAMPTZ, ADD COLUMN max_uses INTEGER,
    ADD COLUMN used_count INTEGER NOT NULL DEFAULT 0, ADD COLUMN used_at TIMESTAMPTZ, ADD COLUMN revoked_at TIMESTAMPTZ;
UPDATE aib_cp_invitations SET project_id=record#>>'{invitation,projectId}', token_hash=record->>'tokenHash',
    role=record#>>'{invitation,role}', email=nullif(lower(btrim(record#>>'{invitation,email}')),''),
    expires_at=(record#>>'{invitation,expiresAt}')::timestamptz,
    max_uses=CASE WHEN NOT coalesce((record#>>'{invitation,unlimitedUses}')::boolean,false)
        THEN coalesce(nullif((record#>>'{invitation,maxUses}')::int,0),1) END,
    used_count=coalesce((record#>>'{invitation,usedCount}')::int,0),
    used_at=(record#>>'{invitation,usedAt}')::timestamptz, revoked_at=(record#>>'{invitation,revokedAt}')::timestamptz,
    record=(record-'tokenHash') || jsonb_build_object('invitation',(record->'invitation')
        - ARRAY['id','projectId','role','email','expiresAt','maxUses','unlimitedUses','usedCount','usedAt','revokedAt']);
ALTER TABLE aib_cp_invitations ALTER project_id SET NOT NULL, ALTER token_hash SET NOT NULL,
    ALTER role SET NOT NULL, ADD UNIQUE (token_hash), ADD CHECK (max_uses > 0 AND used_count >= 0 AND used_count <= max_uses),
    ADD CHECK (role IN ('admin','editor','viewer'));
CREATE INDEX idx_aib_cp_invitations_project ON aib_cp_invitations(project_id);

ALTER TABLE aib_cp_workspaces ADD COLUMN project_id TEXT NOT NULL DEFAULT '', ADD COLUMN owner_id TEXT,
    ADD COLUMN machine_id TEXT, ADD COLUMN worker_machine_id TEXT,
    ADD COLUMN pending_command_id TEXT, ADD COLUMN parent_workspace_id TEXT, ADD COLUMN worker_instance_id TEXT, ADD COLUMN version BIGINT NOT NULL DEFAULT 1 CHECK (version > 0),
    ADD COLUMN is_default BOOLEAN NOT NULL DEFAULT false, ADD COLUMN needs_rebuild BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN deleted BOOLEAN NOT NULL DEFAULT false, ADD COLUMN status TEXT, ADD COLUMN path TEXT;
UPDATE aib_cp_workspaces SET project_id=coalesce(record#>>'{workspace,projectId}',''),
    owner_id=record->>'ownerId', machine_id=record#>>'{workspace,machineId}', worker_machine_id=nullif(record->>'workerMachineId',''),
    pending_command_id=nullif(record->>'pendingCommandId',''), parent_workspace_id=nullif(record#>>'{workspace,parentWorkspaceId}',''), is_default=coalesce((record#>>'{workspace,isDefault}')::boolean,false),
    needs_rebuild=coalesce((record#>>'{workspace,needsRebuild}')::boolean,false), deleted=coalesce((record->>'deleted')::boolean,false),
    status=record#>>'{workspace,status}', path=record#>>'{workspace,path}',
    record=(record - ARRAY['ownerId','pendingCommandId','workerMachineId','deleted'])
        || jsonb_build_object('workspace',(record->'workspace') - ARRAY['id','projectId','machineId','isDefault','isPersonal','needsRebuild','status','path','updatedAt']);
UPDATE aib_cp_workspaces w SET worker_instance_id=m.instance_id FROM aib_cp_machines m WHERE m.id=w.worker_machine_id;
-- Materialize the previously virtual rows once at cutover; runtime lookups only use aib_cp_workspaces.
WITH attached AS (
    SELECT l.*, m.owner_id, m.record#>>'{machine,os}' AS os,
        p.record->>'name' AS project_name,p.record->'repoManifest' AS manifest,
        row_number() OVER (PARTITION BY l.project_id,l.machine_id ORDER BY l.id) = 1 AS is_default
    FROM aib_cp_locations l JOIN aib_cp_machines m ON m.id=l.machine_id
    JOIN aib_cp_projects p ON p.id=l.project_id
    WHERE NOT m.revoked AND coalesce(l.record->>'mode','') IN ('','attached','managed')
)
INSERT INTO aib_cp_workspaces(id,project_id,owner_id,machine_id,is_default,status,path,record,updated_at)
SELECT 'ws_' || left(encode(sha256(convert_to('workspace-location:' || id, 'UTF8')),'hex'),32),
       project_id,owner_id,machine_id,is_default,'ready',
       CASE WHEN record->>'mode' <> 'managed' OR record->>'mode' IS NULL THEN record->>'cwd'
            WHEN os='windows' THEN rtrim(record->>'cwd',E'/\\') || E'\\base'
            ELSE rtrim(record->>'cwd','/') || '/base' END,
       jsonb_strip_nulls(jsonb_build_object('workspace',jsonb_build_object('sourceLocationId',id,'kind','main','name',
            coalesce(nullif(record->>'name',''),project_name),'createdAt',record->>'createdAt','repos','[]'::jsonb),
            'bootstrapManifest',CASE WHEN record->>'mode'='managed' THEN manifest END)),
       (record->>'createdAt')::timestamptz
FROM attached ON CONFLICT (id) DO NOTHING;
ALTER TABLE aib_cp_workspaces ALTER owner_id SET NOT NULL, ALTER machine_id SET NOT NULL,
    ALTER status SET NOT NULL, ALTER path SET NOT NULL;
CREATE UNIQUE INDEX idx_aib_cp_workspaces_personal_default ON aib_cp_workspaces(owner_id,machine_id)
    WHERE project_id='' AND is_default AND NOT deleted;
CREATE INDEX idx_aib_cp_workspaces_project ON aib_cp_workspaces(project_id,id) WHERE NOT deleted;
CREATE INDEX idx_aib_cp_workspaces_machine ON aib_cp_workspaces(machine_id,id) WHERE NOT deleted;
CREATE INDEX idx_aib_cp_workspaces_worker ON aib_cp_workspaces(worker_machine_id,worker_instance_id) WHERE NOT deleted;
CREATE INDEX idx_aib_cp_workspaces_parent ON aib_cp_workspaces(parent_workspace_id) WHERE NOT deleted;

ALTER TABLE aib_cp_sessions ADD COLUMN instance_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN workspace_id TEXT NOT NULL DEFAULT '', ADD COLUMN version BIGINT NOT NULL DEFAULT 1,
    ADD COLUMN worker_machine_id TEXT, ADD COLUMN runtime_token_hash TEXT,
    ADD COLUMN next_event_sequence BIGINT NOT NULL DEFAULT 1;
UPDATE aib_cp_sessions s SET instance_id=coalesce(meta->>'instanceId',''),
    workspace_id=coalesce(meta#>>'{session,workspaceId}',''),worker_machine_id=nullif(meta->>'workerMachineId',''),
    runtime_token_hash=nullif(meta->>'runtimeTokenHash',''),
    next_event_sequence=coalesce((SELECT max(sequence)+1 FROM aib_cp_session_events WHERE session_id=s.id),1);
CREATE INDEX idx_aib_cp_sessions_machine_status ON aib_cp_sessions(machine_id,status) WHERE archived_at IS NULL;
CREATE INDEX idx_aib_cp_sessions_worker ON aib_cp_sessions(worker_machine_id,status) WHERE worker_machine_id IS NOT NULL;
CREATE UNIQUE INDEX idx_aib_cp_sessions_runtime ON aib_cp_sessions(runtime_token_hash) WHERE runtime_token_hash IS NOT NULL;
CREATE INDEX idx_aib_cp_sessions_workspace ON aib_cp_sessions(workspace_id) WHERE workspace_id <> '' AND archived_at IS NULL;
CREATE UNIQUE INDEX idx_aib_cp_session_events_id ON aib_cp_session_events(session_id,event_id);

CREATE SEQUENCE aib_cp_commands_ord_seq;
SELECT setval('aib_cp_commands_ord_seq',greatest(coalesce(max(ord),0)+1,1),false) FROM aib_cp_commands;
ALTER SEQUENCE aib_cp_commands_ord_seq OWNED BY aib_cp_commands.ord;
ALTER TABLE aib_cp_commands ALTER ord SET DEFAULT nextval('aib_cp_commands_ord_seq'),
    ADD COLUMN workspace_id TEXT, ADD COLUMN instance_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN depends_on TEXT, ADD COLUMN kind TEXT NOT NULL DEFAULT '',
    ADD COLUMN result JSONB, ADD COLUMN workspace_result JSONB;
UPDATE aib_cp_commands SET workspace_id=nullif(record->>'workspaceId',''), instance_id=coalesce(record->>'instanceId',''),
    depends_on=nullif(record->>'workspaceDependsOn',''), kind=record#>>'{command,type}',
    result=nullif(record->'result','null'::jsonb), workspace_result=nullif(record->'workspaceResult','null'::jsonb),
    record=record-ARRAY['instanceId','workspaceId','workspaceDependsOn','result','workspaceResult'];
CREATE INDEX idx_aib_cp_commands_machine_queue ON aib_cp_commands(machine_id,instance_id,ord) WHERE NOT retired AND result IS NULL;
CREATE INDEX idx_aib_cp_commands_workspace ON aib_cp_commands(workspace_id,ord) WHERE workspace_id IS NOT NULL;

ALTER TABLE aib_cp_operations ADD COLUMN owner_id TEXT NOT NULL DEFAULT '', ADD COLUMN project_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN machine_id TEXT NOT NULL DEFAULT '', ADD COLUMN status TEXT NOT NULL DEFAULT '', ADD COLUMN expires_at TIMESTAMPTZ;
UPDATE aib_cp_operations SET owner_id=coalesce(record->>'ownerId',''), project_id=coalesce(record#>>'{operation,projectId}',''),
    machine_id=coalesce(record#>>'{operation,machineId}',''), status=coalesce(record#>>'{operation,status}',''),
    expires_at=(record#>>'{operation,expiresAt}')::timestamptz;
CREATE INDEX idx_aib_cp_operations_owner ON aib_cp_operations(owner_id,expires_at);
CREATE INDEX idx_aib_cp_operations_machine ON aib_cp_operations(machine_id,status);

ALTER TABLE aib_cp_resident_agents ADD COLUMN owner_id TEXT NOT NULL DEFAULT '', ADD COLUMN project_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN machine_id TEXT NOT NULL DEFAULT '', ADD COLUMN epoch BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN active_session_id TEXT NOT NULL DEFAULT '';
UPDATE aib_cp_resident_agents SET owner_id=coalesce(record->>'ownerId',''), project_id=coalesce(record->>'projectId',''),
    machine_id=coalesce(record->>'machineId',''), epoch=coalesce((record->>'epoch')::bigint,0),
    active_session_id=coalesce(record->>'activeSessionId','');
CREATE INDEX idx_aib_cp_residents_project ON aib_cp_resident_agents(project_id,id) WHERE project_id <> '';
CREATE INDEX idx_aib_cp_residents_owner ON aib_cp_resident_agents(owner_id,id);
CREATE INDEX idx_aib_cp_residents_machine ON aib_cp_resident_agents(machine_id) WHERE machine_id <> '';

CREATE TABLE aib_cp_remote_settings (
    device_id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, version BIGINT NOT NULL CHECK (version >= 0),
    executor_machine_id TEXT NOT NULL, ssh_host_key_fingerprint TEXT NOT NULL
);
CREATE TABLE aib_cp_remote_sessions (
    id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, device_id TEXT NOT NULL,
    machine_id TEXT NOT NULL, instance_id TEXT NOT NULL, epoch BIGINT NOT NULL CHECK (epoch > 0),
    version BIGINT NOT NULL DEFAULT 1 CHECK (version > 0),
    status TEXT NOT NULL, expires_at TIMESTAMPTZ NOT NULL, deleted_at TIMESTAMPTZ,
    record JSONB NOT NULL, updated_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_aib_cp_remote_sessions_owner ON aib_cp_remote_sessions(owner_id,id);
CREATE INDEX idx_aib_cp_remote_sessions_expiry ON aib_cp_remote_sessions(expires_at);
CREATE INDEX idx_aib_cp_remote_sessions_relay ON aib_cp_remote_sessions(machine_id,instance_id) WHERE status IN ('connecting','active');
CREATE TABLE aib_cp_remote_operations (
    id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, device_id TEXT NOT NULL,
    machine_id TEXT NOT NULL, instance_id TEXT NOT NULL, epoch BIGINT NOT NULL CHECK (epoch > 0),
    version BIGINT NOT NULL DEFAULT 1 CHECK (version > 0),
    kind TEXT NOT NULL, status TEXT NOT NULL, expires_at TIMESTAMPTZ NOT NULL, record JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_aib_cp_remote_operations_owner ON aib_cp_remote_operations(owner_id,id);
CREATE INDEX idx_aib_cp_remote_operations_expiry ON aib_cp_remote_operations(expires_at);

-- Move only transport metadata. Credential grants and query bodies are runtime-only.
INSERT INTO aib_cp_remote_settings
SELECT s.key,'',(s.value->>'version')::bigint,
    coalesce(s.value->>'executorMachineId',''),coalesce(s.value->>'sshHostKeyFingerprint','')
FROM aib_cp_meta m CROSS JOIN LATERAL jsonb_each(nullif(to_jsonb(m)#>'{remote_state,settings}','null'::jsonb)) s;
DO $$
BEGIN
    IF to_regclass('aib_res_records') IS NOT NULL THEN
        UPDATE aib_cp_remote_settings s SET owner_id=d.record->>'ownerId'
        FROM aib_res_records d WHERE d.id=s.device_id AND d.record->>'kind'='device_resource';
        UPDATE aib_cp_project_bindings b SET owner_id=d.record->>'ownerId'
        FROM aib_res_records d WHERE d.id=b.device_id AND d.record->>'kind'='device_resource';
    END IF;
END
$$;
INSERT INTO aib_cp_remote_sessions(id,owner_id,device_id,machine_id,instance_id,epoch,status,expires_at,deleted_at,record,updated_at)
SELECT s.key,r#>>'{snapshot,ownerId}',v->>'deviceId',v->>'executorMachineId',v->>'instanceId',(v->>'epoch')::bigint,
    v->>'status',coalesce((r->>'deletedAt')::timestamptz,(v->>'updatedAt')::timestamptz)+interval '7 days',
    (r->>'deletedAt')::timestamptz,(r-'replayKey'-'deletedAt') || jsonb_build_object('session',v
        - ARRAY['id','deviceId','executorMachineId','instanceId','epoch','status','updatedAt']),
    (v->>'updatedAt')::timestamptz
FROM aib_cp_meta m CROSS JOIN LATERAL jsonb_each(nullif(to_jsonb(m)#>'{remote_state,sessions}','null'::jsonb)) s(key,r)
CROSS JOIN LATERAL (SELECT r->'session') session(v);
INSERT INTO aib_cp_remote_operations(id,owner_id,device_id,machine_id,instance_id,epoch,kind,status,expires_at,record,updated_at)
SELECT s.key,r#>>'{snapshot,ownerId}',v->>'deviceId',r#>>'{snapshot,machineId}',r#>>'{snapshot,instanceId}',1,
    v->>'kind',v->>'status',(r->>'expiresAt')::timestamptz,(r-'replayKey'-'expiresAt') || jsonb_build_object('operation',v
        - ARRAY['id','deviceId','kind','status','updatedAt','result']),
    (v->>'updatedAt')::timestamptz
FROM aib_cp_meta m CROSS JOIN LATERAL jsonb_each(nullif(to_jsonb(m)#>'{remote_state,operations}','null'::jsonb)) s(key,r)
CROSS JOIN LATERAL (SELECT r->'operation') operation(v);

ALTER TABLE aib_cp_meta DROP COLUMN IF EXISTS bootstrap_user_id, DROP COLUMN IF EXISTS system_settings, DROP COLUMN IF EXISTS remote_state;

