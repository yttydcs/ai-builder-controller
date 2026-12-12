ALTER TABLE aib_cp_machines ADD COLUMN kind TEXT NOT NULL DEFAULT 'node',
    ADD COLUMN settings_version BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN active_sessions TEXT[] NOT NULL DEFAULT '{}',
    ADD COLUMN telemetry JSONB, ADD COLUMN storage_telemetry JSONB,
    ADD COLUMN worker_id TEXT, ADD COLUMN last_active_at TIMESTAMPTZ;
UPDATE aib_cp_machines SET kind=coalesce(nullif(record#>>'{machine,kind}',''),'node'),
    settings_version=coalesce((record#>>'{machine,settingsVersion}')::bigint,0),
    telemetry=nullif(record#>'{machine,resources}','null'::jsonb),
    storage_telemetry=nullif(record#>'{machine,storage}','null'::jsonb),
    worker_id=nullif(record->>'workerId',''),last_active_at=(record->>'lastActiveAt')::timestamptz;
CREATE INDEX idx_aib_cp_machines_presence ON aib_cp_machines(last_seen,id) WHERE NOT revoked;
CREATE UNIQUE INDEX idx_aib_cp_machines_worker ON aib_cp_machines(cluster_id,worker_id)
    WHERE cluster_id IS NOT NULL AND worker_id IS NOT NULL AND NOT revoked;

CREATE TABLE aib_cp_machine_instances (
    machine_id TEXT NOT NULL REFERENCES aib_cp_machines(id) ON DELETE CASCADE,
    instance_id TEXT NOT NULL,
    started_at TIMESTAMPTZ NOT NULL,
    retired_at TIMESTAMPTZ,
    PRIMARY KEY(machine_id,instance_id)
);
CREATE UNIQUE INDEX idx_aib_cp_current_instance ON aib_cp_machine_instances(machine_id) WHERE retired_at IS NULL;
INSERT INTO aib_cp_machine_instances(machine_id,instance_id,started_at,retired_at)
SELECT id,instance_id,coalesce(last_seen,updated_at),CASE WHEN revoked THEN updated_at END
FROM aib_cp_machines WHERE instance_id<>'';
INSERT INTO aib_cp_machine_instances(machine_id,instance_id,started_at,retired_at)
SELECT c.machine_id,c.instance_id,min(c.updated_at),max(c.updated_at)
FROM aib_cp_commands c JOIN aib_cp_machines m ON m.id=c.machine_id
WHERE c.instance_id<>'' AND c.instance_id<>m.instance_id GROUP BY c.machine_id,c.instance_id
ON CONFLICT (machine_id,instance_id) DO NOTHING;

ALTER TABLE aib_cp_enrollments ADD COLUMN worker_id TEXT, ADD COLUMN name TEXT NOT NULL DEFAULT '';
UPDATE aib_cp_enrollments SET worker_id=nullif(record->>'workerId',''),name=coalesce(record->>'name','');
CREATE INDEX idx_aib_cp_enrollments_target ON aib_cp_enrollments(target_machine_id) WHERE NOT used;

CREATE SEQUENCE aib_cp_catalog_observation_seq MAXVALUE 9007199254740991;
SELECT setval('aib_cp_catalog_observation_seq',greatest(coalesce(max(catalog_seq),0)+1,1),false) FROM aib_cp_meta;
ALTER TABLE aib_cp_catalog_records ADD COLUMN machine_id TEXT, ADD COLUMN harness_id TEXT,
    ADD COLUMN generation BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN base_seq BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN revision BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN invalidated BOOLEAN NOT NULL DEFAULT false;
UPDATE aib_cp_catalog_records SET
    machine_id=split_part(substr(id,length('aib_nul_esc_v1:')+1),'%00',1),
    harness_id=split_part(substr(id,length('aib_nul_esc_v1:')+1),'%00',2),
    generation=coalesce((record->>'invalidationGen')::bigint,0),
    base_seq=coalesce((record->>'lastBaseSeq')::bigint,0),
    revision=coalesce((record->>'revision')::bigint,0),
    invalidated=coalesce((record->>'invalidated')::boolean,false);
ALTER TABLE aib_cp_catalog_records ALTER machine_id SET NOT NULL, ALTER harness_id SET NOT NULL,
    ADD UNIQUE(machine_id,harness_id);
CREATE TABLE aib_cp_catalog_models (
    machine_id TEXT NOT NULL,
    harness_id TEXT NOT NULL,
    model_id TEXT NOT NULL,
    observation_seq BIGINT NOT NULL,
    config_options JSONB,
    PRIMARY KEY(machine_id,harness_id,model_id),
    FOREIGN KEY(machine_id,harness_id) REFERENCES aib_cp_catalog_records(machine_id,harness_id) ON DELETE CASCADE
);
INSERT INTO aib_cp_catalog_models(machine_id,harness_id,model_id,observation_seq,config_options)
SELECT c.machine_id,c.harness_id,s.key,s.value::bigint,m.value->'configOptions'
FROM aib_cp_catalog_records c CROSS JOIN LATERAL jsonb_each_text(nullif(c.record->'lastModelSeq','null'::jsonb)) s
LEFT JOIN LATERAL (SELECT value FROM jsonb_array_elements(nullif(c.record#>'{snapshot,models}','null'::jsonb))
    WHERE value->>'id'=s.key LIMIT 1) m ON true;

ALTER TABLE aib_cp_operations ADD COLUMN harness_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN instance_id TEXT NOT NULL DEFAULT '', ADD COLUMN kind TEXT NOT NULL DEFAULT '',
    ADD COLUMN generation BIGINT NOT NULL DEFAULT 0, ADD COLUMN base_seq BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN observation_seq BIGINT NOT NULL DEFAULT 0, ADD COLUMN model_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN command_id TEXT, ADD COLUMN result JSONB;
UPDATE aib_cp_operations o SET harness_id=coalesce(o.record#>>'{operation,harnessId}',''),
    instance_id=coalesce(c.instance_id,''),kind=coalesce(o.record#>>'{operation,kind}',''),
    generation=coalesce((o.record->>'catalogGen')::bigint,0),
    observation_seq=coalesce((o.record->>'catalogSeq')::bigint,0),
    model_id=coalesce(o.record->>'catalogModelId',''),command_id=c.id,result=nullif(o.record#>'{operation,result}','null'::jsonb)
FROM aib_cp_commands c WHERE c.id=o.id;
UPDATE aib_cp_operations SET harness_id=coalesce(record#>>'{operation,harnessId}',''),
    kind=coalesce(record#>>'{operation,kind}',''),result=nullif(record#>'{operation,result}','null'::jsonb)
WHERE command_id IS NULL;

ALTER TABLE aib_cp_configuration_sync ADD COLUMN owner_id TEXT NOT NULL DEFAULT '', ADD COLUMN version BIGINT NOT NULL DEFAULT 0;
UPDATE aib_cp_configuration_sync SET owner_id=coalesce(record->>'ownerId',''),
    version=coalesce((record#>>'{policy,version}')::bigint,0);
CREATE INDEX idx_aib_cp_configuration_sync_owner ON aib_cp_configuration_sync(owner_id,id);

ALTER TABLE aib_cp_account_bindings ADD COLUMN machine_id TEXT, ADD COLUMN harness_id TEXT,
    ADD COLUMN purpose TEXT NOT NULL DEFAULT 'default', ADD COLUMN version BIGINT NOT NULL DEFAULT 1,
    ADD COLUMN owner_id TEXT NOT NULL DEFAULT '', ADD COLUMN account_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN account_version BIGINT NOT NULL DEFAULT 0, ADD COLUMN pool_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN payload_hash TEXT NOT NULL DEFAULT '';
UPDATE aib_cp_account_bindings b SET machine_id=b.record->>'machineId',harness_id=b.record->>'harnessId',
    owner_id=coalesce((SELECT owner_id FROM aib_cp_machines WHERE id=b.record->>'machineId'),''),
    account_id=coalesce(b.record->>'cloudAccountId',''),account_version=coalesce((b.record->>'cloudAccountVersion')::bigint,0),
    pool_id=coalesce(b.record->>'poolId',''),payload_hash=coalesce(b.record->>'syncedPayloadHash','');
ALTER TABLE aib_cp_account_bindings ALTER machine_id SET NOT NULL, ALTER harness_id SET NOT NULL,
    ADD UNIQUE(machine_id,harness_id,purpose);
CREATE INDEX idx_aib_cp_account_bindings_pool ON aib_cp_account_bindings(pool_id,account_id) WHERE pool_id<>'';
CREATE TABLE aib_cp_account_quota (
    machine_id TEXT NOT NULL, harness_id TEXT NOT NULL, purpose TEXT NOT NULL,
    binding_version BIGINT NOT NULL, payload_hash TEXT NOT NULL, observed_at TIMESTAMPTZ NOT NULL,
    record JSONB NOT NULL,
    PRIMARY KEY(machine_id,harness_id,purpose),
    FOREIGN KEY(machine_id,harness_id,purpose)
        REFERENCES aib_cp_account_bindings(machine_id,harness_id,purpose) ON DELETE CASCADE
);

-- Sync targets hold current intent; operation rows retain individually addressable outcomes.
CREATE TABLE aib_cp_fleet_sync_targets (
    domain TEXT NOT NULL CHECK (domain IN ('account','configuration','resource','settings','native')),
    machine_id TEXT NOT NULL REFERENCES aib_cp_machines(id),
    harness_id TEXT NOT NULL, purpose TEXT NOT NULL, resource_id TEXT NOT NULL,
    owner_id TEXT NOT NULL, instance_id TEXT NOT NULL,
    desired_version BIGINT NOT NULL CHECK (desired_version>=0),
    applied_version BIGINT NOT NULL CHECK (applied_version>=0 AND applied_version<=desired_version),
    pending_command_id TEXT,
    desired JSONB NOT NULL, applied JSONB,
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY(domain,machine_id,harness_id,purpose,resource_id)
);
CREATE INDEX idx_aib_cp_fleet_targets_config ON aib_cp_fleet_sync_targets(resource_id,machine_id,harness_id) WHERE domain='configuration';

CREATE TABLE aib_cp_fleet_sync_intents (
    id TEXT PRIMARY KEY,
    domain TEXT NOT NULL,
    machine_id TEXT NOT NULL,
    harness_id TEXT NOT NULL, purpose TEXT NOT NULL, resource_id TEXT NOT NULL,
    owner_id TEXT NOT NULL, instance_id TEXT NOT NULL, version BIGINT NOT NULL,
    action TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('pending','succeeded','failed','superseded','interrupted')),
    expires_at TIMESTAMPTZ NOT NULL, updated_at TIMESTAMPTZ NOT NULL,
    record JSONB NOT NULL, result JSONB, secret BYTEA, result_cipher BYTEA, consumed_by TEXT, policy_version BIGINT,
    captured_account_id TEXT, captured_version BIGINT, captured_hash TEXT,
    CHECK ((captured_account_id IS NULL AND captured_version IS NULL AND captured_hash IS NULL)
        OR (captured_account_id IS NOT NULL AND captured_version IS NOT NULL AND captured_hash IS NOT NULL))
);
CREATE INDEX idx_aib_cp_fleet_intents_pending ON aib_cp_fleet_sync_intents(machine_id,instance_id,expires_at) WHERE status='pending';

INSERT INTO aib_cp_fleet_sync_targets
    (domain,machine_id,harness_id,purpose,resource_id,owner_id,instance_id,desired_version,applied_version,desired,applied,updated_at)
SELECT 'configuration',v->>'machineId',v->>'harnessId','configuration',cfg.id,cfg.record->>'ownerId',coalesce(v->>'instanceId',''),
    greatest(coalesce((v->>'resourceVersion')::bigint,0),coalesce((v->>'syncedVersion')::bigint,0)),
    coalesce((v->>'syncedVersion')::bigint,0),v,v,coalesce((v->>'updatedAt')::timestamptz,cfg.updated_at)
FROM aib_cp_configuration_sync cfg CROSS JOIN LATERAL jsonb_each(nullif(cfg.record->'deployments','null'::jsonb)) d(k,v)
JOIN aib_cp_machines m ON m.id=v->>'machineId';
INSERT INTO aib_cp_fleet_sync_intents
    (id,domain,machine_id,harness_id,purpose,resource_id,owner_id,instance_id,version,action,status,expires_at,updated_at,record,result)
SELECT src.id,src.domain,o->>'machineId',coalesce(o->>'harnessId',''),src.purpose,
    coalesce(nullif(src.record->>'autoResourceId',''),o->>'resourceId',''),coalesce(src.record->>'ownerId',''),
    coalesce(src.record->>'instanceId',o->>'instanceId',''),
    coalesce((o->>'resourceVersion')::bigint,(o->>'accountVersion')::bigint,(src.record->>'expectedVersion')::bigint,0),
    coalesce(o->>'action',src.domain),CASE WHEN o->>'status'='succeeded' THEN 'succeeded'
        WHEN o->>'status'='pending' THEN 'interrupted' ELSE 'failed' END,
    coalesce((o->>'expiresAt')::timestamptz,src.updated_at),src.updated_at,
    src.record,nullif(o->'result','null'::jsonb)
FROM (
    SELECT id,'account' AS domain,'default' AS purpose,record,updated_at FROM aib_cp_account_sync
    UNION ALL SELECT id,'settings','settings',record,updated_at FROM aib_cp_machine_settings
    UNION ALL SELECT id,CASE WHEN record ? 'autoResourceId' THEN 'configuration' ELSE 'resource' END,
        CASE WHEN record ? 'autoResourceId' THEN 'configuration' ELSE coalesce(record#>>'{operation,targetId}','resource') END,
        record,updated_at FROM aib_cp_resource_sync
) src CROSS JOIN LATERAL (SELECT src.record->'operation') op(o);
-- Old in-flight intents require a fresh snapshot and command from the new writer.
UPDATE aib_cp_commands c SET retired=true
WHERE c.result IS NULL AND c.id IN (SELECT id FROM aib_cp_fleet_sync_intents WHERE status='interrupted');

CREATE TABLE aib_cp_cluster_reconcile (
    machine_id TEXT PRIMARY KEY REFERENCES aib_cp_machines(id),
    generation BIGINT NOT NULL DEFAULT 1,
    lease_id TEXT, lease_until TIMESTAMPTZ, enrollment_hash TEXT, enrollment_cipher BYTEA,
    due_at TIMESTAMPTZ NOT NULL,
    status JSONB NOT NULL DEFAULT '{}'
);
CREATE INDEX idx_aib_cp_cluster_reconcile_due ON aib_cp_cluster_reconcile(due_at,machine_id);
INSERT INTO aib_cp_cluster_reconcile(machine_id,generation,due_at,status)
SELECT id,greatest(coalesce((record#>>'{machine,k8sNodeConfig,generation}')::bigint,1),1),updated_at,
    coalesce(nullif(record#>'{machine,clusterStatus}','null'::jsonb),nullif(record#>'{machine,k8sNodeStatus}','null'::jsonb),'{}'::jsonb)
FROM aib_cp_machines WHERE kind IN ('kubernetes_cluster','kubernetes_node');

CREATE TABLE aib_cp_cluster_workers (
    cluster_id TEXT NOT NULL REFERENCES aib_cp_machines(id),
    worker_id TEXT NOT NULL,
    machine_id TEXT REFERENCES aib_cp_machines(id),
    pod_name TEXT NOT NULL,
    phase TEXT NOT NULL CHECK (phase IN ('provisioning','ready','draining','failed','deleted')),
    generation BIGINT NOT NULL,
    enrollment_hash TEXT,
    enrollment_cipher BYTEA,
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY(cluster_id,worker_id)
);
CREATE UNIQUE INDEX idx_aib_cp_cluster_workers_machine ON aib_cp_cluster_workers(machine_id) WHERE machine_id IS NOT NULL;
INSERT INTO aib_cp_cluster_workers(cluster_id,worker_id,machine_id,pod_name,phase,generation,updated_at)
SELECT m.cluster_id,m.worker_id,m.id,coalesce(m.record->>'podName',''),
    CASE WHEN m.revoked THEN 'draining' ELSE 'ready' END,c.generation,m.updated_at
FROM aib_cp_machines m JOIN aib_cp_cluster_reconcile c ON c.machine_id=m.cluster_id
WHERE m.worker_id IS NOT NULL;
INSERT INTO aib_cp_cluster_workers(cluster_id,worker_id,pod_name,phase,generation,enrollment_hash,updated_at)
SELECT p.id,w.key,w.value->>'podName','failed',c.generation,w.value->>'enrollmentHash',p.updated_at
FROM aib_cp_machines p JOIN aib_cp_cluster_reconcile c ON c.machine_id=p.id
CROSS JOIN LATERAL jsonb_each(nullif(p.record->'clusterProvisioning','null'::jsonb)) w
ON CONFLICT(cluster_id,worker_id) DO NOTHING;
UPDATE aib_cp_enrollments SET used=true WHERE (cluster_id IS NOT NULL OR target_machine_id IS NOT NULL) AND NOT used;

CREATE TABLE aib_cp_node_update_jobs (
    command_id TEXT PRIMARY KEY REFERENCES aib_cp_commands(id) ON DELETE CASCADE,
    machine_id TEXT NOT NULL REFERENCES aib_cp_machines(id),
    instance_id TEXT NOT NULL, release_version TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending','downloading','restarting','succeeded','failed')),
    updated_at TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX idx_aib_cp_node_updates_active ON aib_cp_node_update_jobs(machine_id)
    WHERE status IN ('pending','downloading','restarting');
CREATE INDEX idx_aib_cp_node_updates_version ON aib_cp_node_update_jobs(release_version,status);
INSERT INTO aib_cp_node_update_jobs
SELECT DISTINCT ON (m.id) c.id,m.id,c.instance_id,c.record#>>'{command,payload,version}',
    m.record#>>'{machine,updateStatus}',m.updated_at
FROM aib_cp_machines m JOIN aib_cp_commands c ON c.machine_id=m.id AND c.kind='self_update'
WHERE m.record#>>'{machine,updateStatus}' IN ('pending','downloading','restarting','failed')
    AND c.record#>>'{command,payload,version}'=m.record#>>'{machine,updateTargetVersion}'
ORDER BY m.id,c.ord DESC;
