UPDATE aib_cp_resident_agents SET record=record-ARRAY['mode','modeVersion'];
UPDATE aib_cp_commands SET retired=true,record=record-'runtimeCipher'
 WHERE result IS NULL AND session_id IN (SELECT id FROM aib_cp_sessions WHERE meta#>>'{session,caseId}'<>'');
UPDATE aib_cp_sessions SET runtime_token_hash=NULL,
 status=CASE WHEN status IN ('closed','error','interrupted') THEN status ELSE 'interrupted' END
 WHERE meta#>>'{session,caseId}'<>'';
UPDATE aib_cp_machines SET record=jsonb_set(record,'{machine,caseLabels}','[]') WHERE record ? 'machine';

CREATE TABLE aib_cp_case_placement (
 reservation_id text PRIMARY KEY, machine_id text NOT NULL, instance_id text NOT NULL,
 case_id text NOT NULL, lease_epoch bigint NOT NULL CHECK(lease_epoch>0),
 attempt bigint NOT NULL CHECK(attempt>0), node_id text NOT NULL,
 state text NOT NULL CHECK(state IN ('preparing','dispatched','stopping')),
 external_id text UNIQUE, created_at timestamptz NOT NULL,
 harness_id text, purpose text, account_command text,
 UNIQUE(case_id,lease_epoch), CHECK(state<>'dispatched' OR external_id IS NOT NULL)
);
CREATE INDEX aib_cp_case_placement_machine ON aib_cp_case_placement(machine_id);
CREATE UNIQUE INDEX aib_cp_case_switch ON aib_cp_case_placement(machine_id,harness_id,purpose)
 WHERE state='preparing' AND account_command IS NOT NULL;

-- The control schema also runs without the optional Scripts schema.
CREATE FUNCTION aib_cp_occupied(machine text, except_id text DEFAULT '') RETURNS integer
 LANGUAGE plpgsql STABLE AS $$
DECLARE runs text[]; used integer;
BEGIN
 IF to_regclass('aib_script_runs') IS NOT NULL THEN
   SELECT array_agg(id) INTO runs FROM aib_script_runs WHERE worker_machine_id=machine
    AND status IN ('starting','running','canceling');
 END IF;
 SELECT count(*) INTO used FROM (
   SELECT unnest(active_sessions) AS execution FROM aib_cp_machines WHERE id=machine
   UNION SELECT id FROM aib_cp_sessions WHERE coalesce(worker_machine_id,machine_id)=machine
     AND archived_at IS NULL AND status IN ('opening','idle','running','waiting_permission','closing')
     AND NOT coalesce((meta->>'hibernated')::boolean,false)
   UNION SELECT session_id FROM aib_cp_commands WHERE machine_id=machine AND kind='open' AND result IS NULL AND NOT retired
   UNION SELECT unnest(runs)
   UNION SELECT coalesce(external_id,reservation_id) FROM aib_cp_case_placement WHERE machine_id=machine
 ) x WHERE execution<>except_id;
 RETURN used;
END $$;
