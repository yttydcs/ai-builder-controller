CREATE TABLE IF NOT EXISTS aib_kernel_schema(version integer PRIMARY KEY);
DO $migration$
BEGIN
IF NOT EXISTS (SELECT FROM aib_kernel_schema WHERE version=2) THEN
DROP TABLE IF EXISTS aib_case_links, aib_case_events, aib_cases, aib_duty_modes;
CREATE TABLE aib_protocol_templates(id text PRIMARY KEY, document jsonb NOT NULL, slots jsonb NOT NULL);
CREATE TABLE aib_agent_profiles (
  scope text NOT NULL, scope_id text NOT NULL, id text NOT NULL,
  version bigint NOT NULL CHECK (version > 0),
  document jsonb NOT NULL, created_by text NOT NULL,
  recorded_at timestamptz NOT NULL,
  PRIMARY KEY (scope, scope_id, id, version),
  CHECK ((scope = 'system' AND scope_id = '') OR
         (scope IN ('personal','project') AND scope_id <> ''))
);
CREATE TABLE aib_protocols (
  scope text NOT NULL, scope_id text NOT NULL, id text NOT NULL,
  version bigint NOT NULL CHECK (version > 0),
  document jsonb NOT NULL, origin jsonb NOT NULL,
  recorded_at timestamptz NOT NULL, created_by text NOT NULL,
  PRIMARY KEY (scope, scope_id, id, version),
  CHECK ((scope = 'system' AND scope_id = '') OR
         (scope IN ('personal','project') AND scope_id <> ''))
);
CREATE TABLE aib_automation_releases (
  scope text NOT NULL CHECK (scope IN ('personal','project','system')),
  scope_id text NOT NULL, version bigint NOT NULL CHECK (version >= 0),
  manifest jsonb NOT NULL, approved_by text NOT NULL,
  recorded_at timestamptz NOT NULL, rollback_of bigint,
  PRIMARY KEY (scope, scope_id, version),
  FOREIGN KEY (scope, scope_id, rollback_of)
    REFERENCES aib_automation_releases(scope, scope_id, version),
  CHECK ((scope = 'system') = (scope_id = ''))
);
CREATE TABLE aib_automation_heads (
  scope text NOT NULL, scope_id text NOT NULL, version bigint NOT NULL,
  PRIMARY KEY (scope, scope_id),
  FOREIGN KEY (scope, scope_id, version)
    REFERENCES aib_automation_releases(scope, scope_id, version)
);
CREATE TABLE aib_automation_drafts (
  id text PRIMARY KEY, scope text NOT NULL, scope_id text NOT NULL,
  base_version bigint NOT NULL,
  status text NOT NULL CHECK (status IN ('pending','approved','rejected')),
  candidate jsonb NOT NULL, candidate_hash text NOT NULL, summary jsonb NOT NULL,
  created_by text NOT NULL, recorded_at timestamptz NOT NULL,
  release_version bigint,
  FOREIGN KEY (scope, scope_id, base_version)
    REFERENCES aib_automation_releases(scope, scope_id, version),
  FOREIGN KEY (scope, scope_id, release_version)
    REFERENCES aib_automation_releases(scope, scope_id, version),
  CHECK ((status = 'approved') = (release_version IS NOT NULL))
);

CREATE TABLE aib_cases (
  id text PRIMARY KEY,
  scope text NOT NULL, scope_id text NOT NULL, created_by text NOT NULL,
  parent_case_id text, integration_branch text,
  protocol_id text NOT NULL, config_version bigint NOT NULL CHECK (config_version > 0),
  protocol_hash text NOT NULL CHECK (protocol_hash ~ '^[0-9a-f]{64}$'),
  protocol_snapshot jsonb NOT NULL,
  status text NOT NULL CHECK (status IN (
    'queued','running','waiting_human','waiting_dependencies','observing',
    'blocked','succeeded','failed','canceled')),
  node_id text NOT NULL, last_seq bigint NOT NULL CHECK (last_seq >= 1),
  attempt bigint NOT NULL CHECK (attempt >= 1),
  lease_epoch bigint NOT NULL CHECK (lease_epoch >= 0),
  lease_until timestamptz, next_due_at timestamptz,
  projection jsonb NOT NULL, updated_at timestamptz NOT NULL,
  UNIQUE (id, scope, scope_id), UNIQUE (id, parent_case_id),
  FOREIGN KEY (parent_case_id, scope, scope_id) REFERENCES aib_cases(id, scope, scope_id),
  CHECK ((scope = 'system' AND scope_id = '') OR
         (scope IN ('personal','project') AND scope_id <> '')),
  CHECK (id <> parent_case_id),
  CHECK (integration_branch IS NULL OR integration_branch = 'aib/case-' || id)
);
CREATE INDEX aib_cases_due ON aib_cases(next_due_at, id) WHERE next_due_at IS NOT NULL;
CREATE INDEX aib_cases_scope_order ON aib_cases(scope,scope_id,updated_at DESC,id DESC);
CREATE INDEX aib_cases_children ON aib_cases(parent_case_id,id) WHERE parent_case_id IS NOT NULL;
CREATE TABLE aib_case_dependencies (
  parent_case_id text NOT NULL, case_id text NOT NULL, depends_on text NOT NULL,
  PRIMARY KEY (case_id, depends_on),
  FOREIGN KEY (case_id,parent_case_id) REFERENCES aib_cases(id,parent_case_id),
  FOREIGN KEY (depends_on,parent_case_id) REFERENCES aib_cases(id,parent_case_id),
  CHECK (case_id <> depends_on)
);
CREATE INDEX aib_case_dependency_reverse ON aib_case_dependencies(depends_on,case_id);
CREATE TABLE aib_case_events (
  case_id text NOT NULL REFERENCES aib_cases(id) DEFERRABLE INITIALLY DEFERRED,
  seq bigint NOT NULL CHECK (seq > 0), type text NOT NULL,
  attempt bigint NOT NULL CHECK (attempt > 0), lease_epoch bigint,
  idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 200),
  payload_hash text NOT NULL CHECK (payload_hash ~ '^[0-9a-f]{64}$'),
  actor jsonb NOT NULL, payload jsonb NOT NULL, recorded_at timestamptz NOT NULL,
  PRIMARY KEY (case_id,seq), UNIQUE (case_id,idempotency_key)
);
CREATE TABLE aib_case_effects (
  case_id text NOT NULL, seq bigint NOT NULL, kind text NOT NULL,
  input jsonb NOT NULL, external_id text, not_before timestamptz NOT NULL,
  status text NOT NULL CHECK (status IN ('pending','bound','done','canceled')),
  PRIMARY KEY (case_id,seq,kind),
  FOREIGN KEY (case_id,seq) REFERENCES aib_case_events(case_id,seq)
);
CREATE INDEX aib_case_effects_pending ON aib_case_effects(not_before,case_id,seq)
  WHERE status IN ('pending','bound');
CREATE TABLE aib_case_resource_slots (
  resource_key text PRIMARY KEY, case_id text NOT NULL REFERENCES aib_cases(id),
  lease_epoch bigint NOT NULL, reserved_at timestamptz NOT NULL
);
CREATE TABLE aib_case_inbox (
  user_id text NOT NULL, case_id text NOT NULL REFERENCES aib_cases(id),
  origin_key text NOT NULL, last_seq bigint NOT NULL, read_seq bigint NOT NULL DEFAULT 0,
  updated_at timestamptz NOT NULL,
  PRIMARY KEY (user_id,case_id), UNIQUE (user_id,origin_key),
  CHECK (0 <= read_seq AND read_seq <= last_seq)
);

INSERT INTO aib_kernel_schema VALUES (2);
END IF;
END $migration$;
