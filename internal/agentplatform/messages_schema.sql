
CREATE TABLE IF NOT EXISTS aib_event_sources (
 id TEXT PRIMARY KEY, scope TEXT NOT NULL, project_id TEXT NOT NULL DEFAULT '', owner_id TEXT NOT NULL,
 name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL, channel_id TEXT NOT NULL DEFAULT '',
 created_at TIMESTAMPTZ NOT NULL, updated_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS aib_event_sources_scope ON aib_event_sources (project_id,owner_id);
CREATE TABLE IF NOT EXISTS aib_channels (
 id TEXT PRIMARY KEY, scope TEXT NOT NULL, project_id TEXT NOT NULL DEFAULT '', owner_id TEXT NOT NULL,
 name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', provider TEXT NOT NULL,
 inbound_enabled BOOL NOT NULL DEFAULT false, outbound_enabled BOOL NOT NULL DEFAULT false,
 source_id TEXT NOT NULL DEFAULT '', webhook_token_hash TEXT NOT NULL DEFAULT '', sealed_config BYTEA,
 status_summary JSONB NOT NULL DEFAULT '{}', enabled BOOL NOT NULL DEFAULT true, version BIGINT NOT NULL DEFAULT 1,
 created_at TIMESTAMPTZ NOT NULL, updated_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS aib_channels_scope ON aib_channels (project_id,owner_id);
CREATE TABLE IF NOT EXISTS aib_events (
 id TEXT PRIMARY KEY, source_id TEXT NOT NULL REFERENCES aib_event_sources(id) ON DELETE CASCADE, scope TEXT NOT NULL,
 project_id TEXT NOT NULL DEFAULT '', dedup_key TEXT NOT NULL, hop_count INT NOT NULL DEFAULT 0,
 root_event_id TEXT NOT NULL DEFAULT '', sender TEXT NOT NULL DEFAULT '', event_type TEXT NOT NULL DEFAULT '', summary TEXT NOT NULL,
 payload JSONB NOT NULL DEFAULT '{}', attachments JSONB NOT NULL DEFAULT '[]', circuit_broken BOOL NOT NULL DEFAULT false,
 created_at TIMESTAMPTZ NOT NULL, UNIQUE(source_id,dedup_key)
);
CREATE INDEX IF NOT EXISTS aib_events_source ON aib_events (source_id,created_at DESC,id);
CREATE TABLE IF NOT EXISTS aib_event_subscriptions (
 id TEXT PRIMARY KEY, source_id TEXT NOT NULL REFERENCES aib_event_sources(id) ON DELETE CASCADE, scope TEXT NOT NULL,
 project_id TEXT NOT NULL DEFAULT '', name TEXT NOT NULL, authorized_by TEXT NOT NULL, enabled BOOL NOT NULL DEFAULT true,
 paused_auth BOOL NOT NULL DEFAULT false, filter JSONB NOT NULL DEFAULT '{}', target_kind TEXT NOT NULL,
 target_id TEXT NOT NULL, target_config JSONB NOT NULL DEFAULT '{}', created_at TIMESTAMPTZ NOT NULL, updated_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS aib_event_subscriptions_source ON aib_event_subscriptions (source_id);
CREATE INDEX IF NOT EXISTS aib_event_subscriptions_author ON aib_event_subscriptions (project_id,authorized_by);
CREATE TABLE IF NOT EXISTS aib_event_deliveries (
 id TEXT PRIMARY KEY, event_id TEXT NOT NULL REFERENCES aib_events(id) ON DELETE CASCADE,
 subscription_id TEXT NOT NULL REFERENCES aib_event_subscriptions(id) ON DELETE CASCADE, source_id TEXT NOT NULL,
 target_kind TEXT NOT NULL, target_id TEXT NOT NULL, status TEXT NOT NULL,
 attempts INT NOT NULL DEFAULT 0, next_retry_at TIMESTAMPTZ NOT NULL, result_ref TEXT NOT NULL DEFAULT '',
 last_error TEXT NOT NULL DEFAULT '', created_at TIMESTAMPTZ NOT NULL, updated_at TIMESTAMPTZ NOT NULL,
 UNIQUE(event_id,subscription_id)
);
CREATE INDEX IF NOT EXISTS aib_event_deliveries_queue ON aib_event_deliveries (next_retry_at,id) WHERE status IN ('pending','delivering');
CREATE INDEX IF NOT EXISTS aib_event_deliveries_session ON aib_event_deliveries (target_id,next_retry_at) WHERE target_kind='session' AND status='pending';
CREATE INDEX IF NOT EXISTS aib_event_deliveries_source ON aib_event_deliveries (source_id,created_at DESC);
CREATE INDEX IF NOT EXISTS aib_event_deliveries_sub ON aib_event_deliveries (subscription_id,created_at DESC);
CREATE TABLE IF NOT EXISTS aib_channel_sends (
 id TEXT PRIMARY KEY, channel_id TEXT NOT NULL REFERENCES aib_channels(id) ON DELETE RESTRICT,
 delivery_id TEXT UNIQUE, message_id TEXT NOT NULL DEFAULT '', status TEXT NOT NULL,
 last_error TEXT NOT NULL DEFAULT '', created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS aib_channel_sends_echo ON aib_channel_sends (channel_id,message_id) WHERE message_id <> '';


ALTER TABLE aib_event_subscriptions ADD COLUMN IF NOT EXISTS allowed_scopes TEXT[];
ALTER TABLE aib_events ADD COLUMN IF NOT EXISTS allowed_scopes TEXT[];
ALTER TABLE aib_event_deliveries ADD COLUMN IF NOT EXISTS allowed_scopes TEXT[];

ALTER TABLE aib_event_sources ADD COLUMN IF NOT EXISTS origin_kind TEXT NOT NULL DEFAULT '';
ALTER TABLE aib_event_sources ADD COLUMN IF NOT EXISTS origin_ref TEXT NOT NULL DEFAULT '';
ALTER TABLE aib_event_sources ADD COLUMN IF NOT EXISTS emitter_mode TEXT NOT NULL DEFAULT 'stream';

ALTER TABLE aib_channels ADD COLUMN IF NOT EXISTS capabilities JSONB NOT NULL DEFAULT '{}';
ALTER TABLE aib_channels ADD COLUMN IF NOT EXISTS exclusive_inbound BOOL NOT NULL DEFAULT false;

ALTER TABLE aib_events ADD COLUMN IF NOT EXISTS schema_version INT NOT NULL DEFAULT 1;
ALTER TABLE aib_events ADD COLUMN IF NOT EXISTS subject_kind TEXT NOT NULL DEFAULT '';
ALTER TABLE aib_events ADD COLUMN IF NOT EXISTS subject_id TEXT NOT NULL DEFAULT '';
ALTER TABLE aib_events ADD COLUMN IF NOT EXISTS causation_id TEXT NOT NULL DEFAULT '';

ALTER TABLE aib_event_deliveries ALTER COLUMN subscription_id DROP NOT NULL;
ALTER TABLE aib_event_deliveries ADD COLUMN IF NOT EXISTS lane TEXT NOT NULL DEFAULT 'realtime';
ALTER TABLE aib_event_deliveries ADD COLUMN IF NOT EXISTS priority INT NOT NULL DEFAULT 0;
ALTER TABLE aib_event_deliveries ADD COLUMN IF NOT EXISTS route_id TEXT NOT NULL DEFAULT '';
ALTER TABLE aib_event_deliveries ADD COLUMN IF NOT EXISTS route_target_id TEXT NOT NULL DEFAULT '';
ALTER TABLE aib_event_deliveries ADD COLUMN IF NOT EXISTS ingress_app_id TEXT NOT NULL DEFAULT '';
ALTER TABLE aib_event_deliveries ADD COLUMN IF NOT EXISTS interaction_id TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS aib_event_deliveries_lane_queue ON aib_event_deliveries (lane, priority DESC, next_retry_at, id) WHERE status IN ('pending','delivering');
CREATE UNIQUE INDEX IF NOT EXISTS aib_event_deliveries_event_route_target ON aib_event_deliveries (event_id, route_target_id) WHERE route_target_id <> '';

CREATE TABLE IF NOT EXISTS aib_message_routes (
 id TEXT PRIMARY KEY,
 scope TEXT NOT NULL,
 project_id TEXT NOT NULL DEFAULT '',
 owner_id TEXT NOT NULL,
 name TEXT NOT NULL,
 description TEXT NOT NULL DEFAULT '',
 delivery_class TEXT NOT NULL DEFAULT 'notification',
 enabled BOOL NOT NULL DEFAULT true,
 policy JSONB NOT NULL DEFAULT '{}',
 version BIGINT NOT NULL DEFAULT 1,
 created_at TIMESTAMPTZ NOT NULL,
 updated_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS aib_message_routes_scope ON aib_message_routes (project_id, owner_id);

CREATE TABLE IF NOT EXISTS aib_route_sources (
 id TEXT PRIMARY KEY,
 route_id TEXT NOT NULL REFERENCES aib_message_routes(id) ON DELETE CASCADE,
 source_kind TEXT NOT NULL,
 source_ref TEXT NOT NULL DEFAULT '',
 emitter_mode TEXT NOT NULL DEFAULT 'stream',
 event_types TEXT[] NOT NULL DEFAULT '{}',
 filter JSONB NOT NULL DEFAULT '{}',
 created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS aib_route_sources_route ON aib_route_sources (route_id);
CREATE INDEX IF NOT EXISTS aib_route_sources_lookup ON aib_route_sources (source_kind, source_ref);

CREATE TABLE IF NOT EXISTS aib_route_targets (
 id TEXT PRIMARY KEY,
 route_id TEXT NOT NULL REFERENCES aib_message_routes(id) ON DELETE CASCADE,
 target_kind TEXT NOT NULL,
 target_id TEXT NOT NULL,
 target_config JSONB NOT NULL DEFAULT '{}',
 authorized_by TEXT NOT NULL,
 enabled BOOL NOT NULL DEFAULT true,
 paused_auth BOOL NOT NULL DEFAULT false,
 allowed_scopes TEXT[],
 created_at TIMESTAMPTZ NOT NULL,
 updated_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS aib_route_targets_route ON aib_route_targets (route_id);
CREATE INDEX IF NOT EXISTS aib_route_targets_target ON aib_route_targets (target_kind, target_id);

CREATE TABLE IF NOT EXISTS aib_interactions (
 id TEXT PRIMARY KEY,
 scope TEXT NOT NULL,
 project_id TEXT NOT NULL DEFAULT '',
 owner_id TEXT NOT NULL,
 subject_kind TEXT NOT NULL,
 subject_id TEXT NOT NULL,
 request_ref TEXT NOT NULL,
 title TEXT NOT NULL,
 summary TEXT NOT NULL DEFAULT '',
 details JSONB NOT NULL DEFAULT '{}',
 options JSONB NOT NULL DEFAULT '[]',
 status TEXT NOT NULL DEFAULT 'open',
 resolution JSONB NOT NULL DEFAULT '{}',
 version BIGINT NOT NULL DEFAULT 1,
 expires_at TIMESTAMPTZ,
 created_at TIMESTAMPTZ NOT NULL,
 updated_at TIMESTAMPTZ NOT NULL,
 UNIQUE(subject_kind, subject_id, request_ref)
);
ALTER TABLE aib_interactions ADD COLUMN IF NOT EXISTS interaction_kind TEXT NOT NULL DEFAULT 'permission';
CREATE INDEX IF NOT EXISTS aib_interactions_scope_status ON aib_interactions (project_id, owner_id, status, updated_at DESC);
CREATE INDEX IF NOT EXISTS aib_interactions_subject ON aib_interactions (subject_kind, subject_id, status);

CREATE TABLE IF NOT EXISTS aib_interaction_responses (
 id TEXT PRIMARY KEY,
 interaction_id TEXT NOT NULL REFERENCES aib_interactions(id) ON DELETE CASCADE,
 idempotency_key TEXT UNIQUE,
 actor_user_id TEXT NOT NULL DEFAULT '',
 via_kind TEXT NOT NULL DEFAULT 'web',
 via_ref TEXT NOT NULL DEFAULT '',
 option_id TEXT NOT NULL DEFAULT '',
 outcome TEXT NOT NULL,
 detail TEXT NOT NULL DEFAULT '',
 created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS aib_interaction_responses_interaction ON aib_interaction_responses (interaction_id, created_at DESC);

ALTER TABLE aib_event_sources ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ;
-- Use a distinct index name to migrate existing installations once.
CREATE UNIQUE INDEX IF NOT EXISTS aib_event_sources_scoped_active_origin
 ON aib_event_sources(scope,project_id,(CASE WHEN scope='personal' THEN owner_id ELSE '' END),origin_kind,origin_ref)
 WHERE kind='system' AND origin_kind IN ('session','table','run','resident_agent','system_health','project_health','machine','device','script') AND deleted_at IS NULL;
DROP INDEX IF EXISTS aib_event_sources_active_origin;
DROP INDEX IF EXISTS aib_event_sources_system_origin;

CREATE INDEX IF NOT EXISTS aib_events_root ON aib_events(root_event_id,created_at,id);
CREATE INDEX IF NOT EXISTS aib_events_interaction ON aib_events((payload->>'interactionId')) WHERE payload ? 'interactionId';

ALTER TABLE aib_channel_sends DROP CONSTRAINT IF EXISTS aib_channel_sends_delivery_id_key;
ALTER TABLE aib_channel_sends ADD COLUMN IF NOT EXISTS provider_message_id TEXT NOT NULL DEFAULT '';
ALTER TABLE aib_channel_sends ADD COLUMN IF NOT EXISTS interaction_id TEXT NOT NULL DEFAULT '';
ALTER TABLE aib_channel_sends ADD COLUMN IF NOT EXISTS op TEXT NOT NULL DEFAULT 'send' CHECK (op IN ('send','update','reply'));
ALTER TABLE aib_channel_sends ADD COLUMN IF NOT EXISTS content_version BIGINT NOT NULL DEFAULT 1;
ALTER TABLE aib_channel_sends ADD COLUMN IF NOT EXISTS conversation_ref TEXT NOT NULL DEFAULT '';
ALTER TABLE aib_channel_sends ADD COLUMN IF NOT EXISTS recipient_ref TEXT NOT NULL DEFAULT '';
ALTER TABLE aib_channel_sends ADD COLUMN IF NOT EXISTS provider_app_id TEXT NOT NULL DEFAULT '';
ALTER TABLE aib_channel_sends ADD COLUMN IF NOT EXISTS applied_content_version BIGINT NOT NULL DEFAULT 1;
ALTER TABLE aib_channel_sends ADD COLUMN IF NOT EXISTS card_retry_at TIMESTAMPTZ;
UPDATE aib_channel_sends s SET provider_message_id=s.message_id
 FROM aib_channels c WHERE c.id=s.channel_id AND c.provider='feishu' AND s.provider_message_id='' AND left(s.message_id,3)='om_';
CREATE UNIQUE INDEX IF NOT EXISTS aib_channel_sends_delivery ON aib_channel_sends(delivery_id)
 WHERE op='send' AND delivery_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS aib_channel_sends_interaction ON aib_channel_sends(interaction_id) WHERE interaction_id<>'';
CREATE INDEX IF NOT EXISTS aib_channel_sends_card_queue ON aib_channel_sends(card_retry_at,id) WHERE card_retry_at IS NOT NULL;

CREATE TABLE IF NOT EXISTS aib_identity_bindings (
 id TEXT PRIMARY KEY, provider TEXT NOT NULL, app_id TEXT NOT NULL, external_id TEXT NOT NULL,
 display_name TEXT NOT NULL DEFAULT '', user_id TEXT NOT NULL, verified_via TEXT NOT NULL,
 verified_at TIMESTAMPTZ NOT NULL, revoked_at TIMESTAMPTZ, created_at TIMESTAMPTZ NOT NULL,
 UNIQUE(provider,app_id,external_id)
);
CREATE INDEX IF NOT EXISTS aib_identity_bindings_user ON aib_identity_bindings(user_id) WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS aib_conversation_links (
 channel_id TEXT NOT NULL REFERENCES aib_channels(id) ON DELETE CASCADE,
 thread_key TEXT NOT NULL, session_id TEXT NOT NULL, app_id TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL,
 PRIMARY KEY(channel_id,thread_key)
);

CREATE TABLE IF NOT EXISTS aib_action_tokens (
 id TEXT PRIMARY KEY, interaction_id TEXT NOT NULL REFERENCES aib_interactions(id) ON DELETE CASCADE,
 option_id TEXT NOT NULL, user_id TEXT NOT NULL, expires_at TIMESTAMPTZ NOT NULL, used_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS aib_runs (
 id TEXT PRIMARY KEY, scope TEXT NOT NULL, project_id TEXT NOT NULL, owner_id TEXT NOT NULL, name TEXT NOT NULL,
 source_kind TEXT NOT NULL, source_ref TEXT NOT NULL, source_name TEXT NOT NULL,
 target_kind TEXT NOT NULL, target_id TEXT NOT NULL, target_name TEXT NOT NULL,
 status TEXT NOT NULL, max_concurrency INT NOT NULL, writeback_config JSONB NOT NULL, summary_route_id TEXT NOT NULL,
 allowed_scopes TEXT[], created_at TIMESTAMPTZ NOT NULL, updated_at TIMESTAMPTZ NOT NULL, finished_at TIMESTAMPTZ
);
ALTER TABLE aib_runs ADD COLUMN IF NOT EXISTS completion_version BIGINT NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS aib_runs_scope ON aib_runs(project_id,owner_id,created_at DESC);
CREATE INDEX IF NOT EXISTS aib_runs_active ON aib_runs(updated_at,id) WHERE status IN ('running','paused','canceled');
CREATE TABLE IF NOT EXISTS aib_work_items (
 id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES aib_runs(id) ON DELETE CASCADE, item_key TEXT NOT NULL,
 status TEXT NOT NULL, attempts INT NOT NULL DEFAULT 0, input_snapshot JSONB NOT NULL, input_version BIGINT NOT NULL DEFAULT 0,
 script_run_id TEXT NOT NULL DEFAULT '', result_ref TEXT NOT NULL DEFAULT '', output_summary TEXT NOT NULL DEFAULT '',
 writeback_status TEXT NOT NULL DEFAULT 'none', last_error TEXT NOT NULL DEFAULT '',
 created_at TIMESTAMPTZ NOT NULL, updated_at TIMESTAMPTZ NOT NULL, UNIQUE(run_id,item_key)
);
CREATE INDEX IF NOT EXISTS aib_work_items_running ON aib_work_items(updated_at,id) WHERE status='running';
CREATE INDEX IF NOT EXISTS aib_work_items_queue ON aib_work_items(run_id,status,id);

ALTER TABLE aib_interactions ADD COLUMN IF NOT EXISTS event_type TEXT NOT NULL DEFAULT '';

ALTER TABLE aib_channels ADD COLUMN IF NOT EXISTS capability_preferences JSONB NOT NULL DEFAULT '{}';

UPDATE aib_identity_bindings SET revoked_at=now()
 WHERE revoked_at IS NULL AND verified_via NOT IN ('bot_code','oauth','manual');

CREATE TABLE IF NOT EXISTS aib_identity_challenges (
 id TEXT PRIMARY KEY, code_hash TEXT NOT NULL UNIQUE, provider TEXT NOT NULL,
 app_id TEXT NOT NULL, channel_id TEXT NOT NULL REFERENCES aib_channels(id) ON DELETE CASCADE,
 user_id TEXT NOT NULL, expires_at TIMESTAMPTZ NOT NULL, used_at TIMESTAMPTZ,
 external_id TEXT NOT NULL DEFAULT '', reply_after TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS aib_identity_challenges_expiry ON aib_identity_challenges(expires_at);
CREATE INDEX IF NOT EXISTS aib_identity_challenges_replies ON aib_identity_challenges(reply_after,id) WHERE reply_after IS NOT NULL;

CREATE TABLE IF NOT EXISTS aib_feishu_ingress_receipts (
 app_id TEXT NOT NULL, proof TEXT NOT NULL, expires_at TIMESTAMPTZ NOT NULL, PRIMARY KEY(app_id,proof)
);
CREATE INDEX IF NOT EXISTS aib_feishu_ingress_receipts_expiry ON aib_feishu_ingress_receipts(expires_at);
ALTER TABLE aib_event_deliveries ADD COLUMN IF NOT EXISTS ingress_verified BOOL NOT NULL DEFAULT false;

ALTER TABLE aib_channels ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ;
DO $$
BEGIN
 IF EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid='aib_channel_sends'::regclass
     AND conname='aib_channel_sends_channel_id_fkey' AND confdeltype='c') THEN
  ALTER TABLE aib_channel_sends DROP CONSTRAINT aib_channel_sends_channel_id_fkey;
  ALTER TABLE aib_channel_sends ADD CONSTRAINT aib_channel_sends_channel_id_fkey
    FOREIGN KEY (channel_id) REFERENCES aib_channels(id) ON DELETE RESTRICT;
 END IF;
END $$;

ALTER TABLE aib_feishu_ingress_receipts ADD COLUMN IF NOT EXISTS claim_id TEXT NOT NULL DEFAULT '';
ALTER TABLE aib_feishu_ingress_receipts ADD COLUMN IF NOT EXISTS lease_until TIMESTAMPTZ;
ALTER TABLE aib_identity_challenges ADD COLUMN IF NOT EXISTS channel_version BIGINT NOT NULL DEFAULT 0;
ALTER TABLE aib_identity_bindings ADD COLUMN IF NOT EXISTS feishu_ws_verified BOOL NOT NULL DEFAULT false;
UPDATE aib_identity_bindings SET revoked_at=now()
 WHERE provider='feishu' AND verified_via='bot_code' AND NOT feishu_ws_verified AND revoked_at IS NULL;

-- Earlier deliveries used ingress_verified for both HTTP and WS. Only new WS receipts can convey account authority.
ALTER TABLE aib_event_deliveries ADD COLUMN IF NOT EXISTS ingress_ws_verified BOOL NOT NULL DEFAULT false;
CREATE INDEX IF NOT EXISTS aib_event_deliveries_realtime_script ON aib_event_deliveries (target_id,next_retry_at)
 WHERE lane='realtime' AND target_kind='script' AND status IN ('pending','delivering');

ALTER TABLE aib_events ADD COLUMN IF NOT EXISTS severity TEXT NOT NULL DEFAULT '';
ALTER TABLE aib_route_sources ADD COLUMN IF NOT EXISTS severities TEXT[] NOT NULL DEFAULT '{}';
CREATE INDEX IF NOT EXISTS aib_event_deliveries_route_cooldown ON aib_event_deliveries(route_id,source_id,created_at DESC) WHERE route_id<>'';
CREATE INDEX IF NOT EXISTS aib_conversation_links_session ON aib_conversation_links(session_id);

ALTER TABLE aib_conversation_links ADD COLUMN IF NOT EXISTS route_target_id TEXT NOT NULL DEFAULT '';

ALTER TABLE aib_message_routes ADD COLUMN IF NOT EXISTS managed_by_agent_id TEXT NOT NULL DEFAULT '';
ALTER TABLE aib_message_routes ADD COLUMN IF NOT EXISTS managed_mode_version BIGINT NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS aib_message_routes_managed_agent ON aib_message_routes(managed_by_agent_id) WHERE managed_by_agent_id <> '';

ALTER TABLE aib_conversation_links ADD COLUMN IF NOT EXISTS case_id TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS aib_conversation_links_case ON aib_conversation_links(case_id) WHERE case_id <> '';
CREATE INDEX IF NOT EXISTS aib_events_subject ON aib_events(subject_kind, subject_id, created_at ASC, id ASC);

CREATE TABLE IF NOT EXISTS aib_duty_modes (
  agent_id TEXT NOT NULL,
  version BIGINT NOT NULL,
  scope TEXT NOT NULL,
  project_id TEXT NOT NULL DEFAULT '',
  owner_id TEXT NOT NULL,
  mode JSONB NOT NULL,
  created_by TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (agent_id, version)
);

CREATE TABLE IF NOT EXISTS aib_cases (
  id TEXT PRIMARY KEY,
  scope TEXT NOT NULL,
  project_id TEXT NOT NULL DEFAULT '',
  owner_id TEXT NOT NULL,
  agent_id TEXT NOT NULL DEFAULT '',
  mode_version BIGINT NOT NULL DEFAULT 0,
  protocol TEXT NOT NULL,
  active_key TEXT NOT NULL,
  title TEXT NOT NULL,
  summary TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL,
  phase TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT '',
  occurrences INT NOT NULL DEFAULT 1,
  first_seen_at TIMESTAMPTZ NOT NULL,
  last_seen_at TIMESTAMPTZ NOT NULL,
  next_wake_at TIMESTAMPTZ,
  wake_history JSONB NOT NULL DEFAULT '[]',
  mode_snapshot JSONB NOT NULL DEFAULT '{}',
  judge_pin JSONB NOT NULL DEFAULT '{}',
  origin_kind TEXT NOT NULL DEFAULT 'signal',
  origin_ref TEXT NOT NULL DEFAULT '',
  origin_sequence BIGINT NOT NULL DEFAULT 0,
  base_commit TEXT NOT NULL DEFAULT '',
  candidate_branch TEXT NOT NULL DEFAULT '',
  candidate_commit TEXT NOT NULL DEFAULT '',
  snapshot_run_id TEXT NOT NULL DEFAULT '',
  verify_run_id TEXT NOT NULL DEFAULT '',
  latest_session_id TEXT NOT NULL DEFAULT '',
  latest_report JSONB NOT NULL DEFAULT '{}',
  lease_token TEXT NOT NULL DEFAULT '',
  lease_until TIMESTAMPTZ,
  attempt_seq INT NOT NULL DEFAULT 0,
  review_round INT NOT NULL DEFAULT 0,
  fallback_due_at TIMESTAMPTZ,
  fallback_sent_at TIMESTAMPTZ,
  observe_until TIMESTAMPTZ,
  reopen_until TIMESTAMPTZ,
  reopen_count INT NOT NULL DEFAULT 0,
  version BIGINT NOT NULL DEFAULT 1,
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL,
  resolved_at TIMESTAMPTZ,
  closed_at TIMESTAMPTZ
);

CREATE UNIQUE INDEX IF NOT EXISTS aib_cases_open_active_key
  ON aib_cases(scope, project_id, (CASE WHEN scope='personal' THEN owner_id ELSE '' END), agent_id, active_key)
  WHERE status <> 'closed';

CREATE INDEX IF NOT EXISTS aib_cases_scope_updated
  ON aib_cases(scope, project_id, owner_id, updated_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS aib_cases_reconcile_due
  ON aib_cases(next_wake_at, id)
  WHERE status IN ('open', 'ready', 'running', 'verifying', 'observing');

CREATE TABLE IF NOT EXISTS aib_case_links (
  kind TEXT NOT NULL,
  ref TEXT NOT NULL,
  scope TEXT NOT NULL,
  project_id TEXT NOT NULL DEFAULT '',
  owner_id TEXT NOT NULL DEFAULT '',
  case_id TEXT NOT NULL REFERENCES aib_cases(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (kind, ref, scope, project_id, owner_id)
);
CREATE INDEX IF NOT EXISTS aib_case_links_case ON aib_case_links(case_id);
