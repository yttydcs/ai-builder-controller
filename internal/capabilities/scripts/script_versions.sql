DROP TABLE IF EXISTS aib_script_case_approvals;
ALTER TABLE aib_scripts ADD COLUMN IF NOT EXISTS case_purpose TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS case_metrics TEXT[] NOT NULL DEFAULT '{}';
CREATE TABLE IF NOT EXISTS aib_script_versions (
    script_id TEXT NOT NULL, version BIGINT NOT NULL,
    runtime TEXT NOT NULL, exec_mode TEXT NOT NULL, code TEXT NOT NULL,
    repo_branch TEXT NOT NULL DEFAULT '', machine_id TEXT NOT NULL DEFAULT '',
    concurrency_policy TEXT NOT NULL DEFAULT 'queue', timeout_seconds INT NOT NULL DEFAULT 300,
    env_vars JSONB NOT NULL DEFAULT '[]', case_purpose TEXT NOT NULL DEFAULT '',
    case_metrics TEXT[] NOT NULL DEFAULT '{}', authorized_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL, PRIMARY KEY (script_id,version)
);
INSERT INTO aib_script_versions(script_id,version,runtime,exec_mode,code,repo_branch,machine_id,concurrency_policy,timeout_seconds,env_vars,case_purpose,case_metrics,authorized_by,created_at)
SELECT id,version,runtime,exec_mode,code,repo_branch,machine_id,concurrency_policy,timeout_seconds,env_vars,case_purpose,case_metrics,authorized_by,updated_at FROM aib_scripts
ON CONFLICT (script_id,version) DO NOTHING;
