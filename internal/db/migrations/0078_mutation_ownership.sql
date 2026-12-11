-- +goose Up
ALTER TABLE remediation_requests
 ADD CONSTRAINT remediation_request_identity UNIQUE (id, host_id, rule_id);

CREATE TABLE mutation_host_heads (
 host_record_id UUID PRIMARY KEY,
 active_entry_id UUID,
 last_terminal_action_id UUID
);
CREATE TABLE mutation_actions (
 id UUID PRIMARY KEY,
 request_id UUID NOT NULL,
 host_record_id UUID NOT NULL REFERENCES mutation_host_heads(host_record_id) ON DELETE RESTRICT,
 rule_id TEXT NOT NULL CHECK (btrim(rule_id) <> ''),
 kind TEXT NOT NULL CHECK (kind IN ('apply','rollback')),
 target_txn_id UUID,
 source_journal_id UUID REFERENCES remediation_transactions(id) ON DELETE RESTRICT,
 job_id UUID NOT NULL UNIQUE REFERENCES job_queue(id) ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED,
 actor_type TEXT NOT NULL CHECK (actor_type IN ('user','api_key','system')),
 actor_id UUID,
 source_commit TEXT NOT NULL CHECK (source_commit ~ '^[0-9a-f]{40}$'),
 source_pin TEXT NOT NULL CHECK (source_pin <> ''),
 engine_pin TEXT NOT NULL CHECK (engine_pin <> ''),
 engine_version TEXT NOT NULL CHECK (engine_version <> ''),
 engine_module_sum TEXT NOT NULL CHECK (engine_module_sum <> ''),
 catalog_sha256 BYTEA NOT NULL CHECK (octet_length(catalog_sha256)=32),
 variant_id TEXT NOT NULL CHECK(btrim(variant_id)<>''),
 created_at TIMESTAMPTZ NOT NULL,
 start_ns BIGINT,
 preentry_ns BIGINT,
 work_ns BIGINT,
 end_ns BIGINT,
 ceiling_ns BIGINT,
 command_limits JSONB,
 UNIQUE (id,host_record_id),
 UNIQUE (id,job_id),
 FOREIGN KEY (request_id,host_record_id,rule_id)
  REFERENCES remediation_requests(id,host_id,rule_id) ON DELETE RESTRICT,
 CHECK ((actor_type='system' AND actor_id IS NULL) OR (actor_type IN ('user','api_key') AND actor_id IS NOT NULL AND actor_id<>'00000000-0000-0000-0000-000000000000'::uuid)),
 CHECK ((kind='apply' AND target_txn_id IS NULL AND source_journal_id IS NULL)
     OR (kind='rollback' AND target_txn_id IS NOT NULL AND source_journal_id IS NOT NULL)),
 CHECK ((start_ns IS NULL AND preentry_ns IS NULL AND work_ns IS NULL
         AND end_ns IS NULL AND ceiling_ns IS NULL AND command_limits IS NULL)
     OR (start_ns IS NOT NULL AND start_ns>0 AND preentry_ns IS NOT NULL
         AND work_ns IS NOT NULL AND end_ns IS NOT NULL AND ceiling_ns IS NOT NULL
         AND ceiling_ns>10000000000 AND ceiling_ns<=300000000000
         AND start_ns<preentry_ns AND preentry_ns<=work_ns AND work_ns<end_ns
         AND end_ns-start_ns<=ceiling_ns AND end_ns-work_ns=10000000000
         AND preentry_ns-start_ns<=30000000000
         AND command_limits IS NOT NULL AND jsonb_typeof(command_limits)='object'))
);
CREATE UNIQUE INDEX mutation_apply_once ON mutation_actions(request_id) WHERE kind='apply';
CREATE UNIQUE INDEX mutation_rollback_once ON mutation_actions(request_id,target_txn_id) WHERE kind='rollback';

CREATE TABLE mutation_claims (
 id UUID PRIMARY KEY,
 action_id UUID NOT NULL,
 job_id UUID NOT NULL,
 lease_token UUID NOT NULL,
 correlation_id TEXT NOT NULL CHECK (correlation_id<>''),
 verification TEXT NOT NULL CHECK(verification IN ('verified','rejected')),
 payload_sha256 BYTEA NOT NULL CHECK (octet_length(payload_sha256)=32),
 claimed_at TIMESTAMPTZ NOT NULL,
 UNIQUE(job_id,lease_token),
 UNIQUE(id,action_id,job_id,lease_token),
 FOREIGN KEY(action_id,job_id) REFERENCES mutation_actions(id,job_id) ON DELETE RESTRICT
);
CREATE TABLE mutation_entries (
 id UUID PRIMARY KEY,
 action_id UUID NOT NULL UNIQUE,
 job_id UUID NOT NULL,
 claim_id UUID NOT NULL,
 lease_token UUID NOT NULL,
 host_record_id UUID NOT NULL,
 origin_bytes BYTEA NOT NULL CHECK(octet_length(origin_bytes) BETWEEN 2 AND 65536),
 origin_sha256 BYTEA NOT NULL CHECK(origin_sha256=sha256(origin_bytes)),
 classification_event_id UUID REFERENCES credprotect_classification_events(event_id) ON DELETE RESTRICT,
 rollback_record_sha256 BYTEA CHECK(rollback_record_sha256 IS NULL OR octet_length(rollback_record_sha256)=32),
 entered_at TIMESTAMPTZ NOT NULL,
 UNIQUE(id,action_id,claim_id),
 UNIQUE(id,host_record_id),
 FOREIGN KEY(claim_id,action_id,job_id,lease_token)
  REFERENCES mutation_claims(id,action_id,job_id,lease_token) ON DELETE RESTRICT,
 FOREIGN KEY(action_id,host_record_id)
  REFERENCES mutation_actions(id,host_record_id) ON DELETE RESTRICT
);
CREATE TABLE mutation_receipts (
 action_id UUID PRIMARY KEY REFERENCES mutation_actions(id) ON DELETE RESTRICT,
 claim_id UUID NOT NULL,
 job_id UUID NOT NULL,
 lease_token UUID NOT NULL,
 entry_id UUID,
 input_bytes BYTEA NOT NULL CHECK(octet_length(input_bytes) BETWEEN 2 AND 16777216),
 input_sha256 BYTEA NOT NULL CHECK(input_sha256=sha256(input_bytes)),
 decision_bytes BYTEA NOT NULL CHECK(octet_length(decision_bytes) BETWEEN 2 AND 2097152),
 decision_sha256 BYTEA NOT NULL CHECK(decision_sha256=sha256(decision_bytes)),
 decision TEXT NOT NULL CHECK(decision IN
  ('completed','not_started','failed','progress_unknown','not_recorded','restored','rollback_failed','stale_origin')),
 reason TEXT NOT NULL,
 origin_disposition TEXT NOT NULL CHECK(origin_disposition IN
  ('not_applicable','current','account_changed','endpoint_changed')),
 request_status_before TEXT NOT NULL,
 request_status_after TEXT NOT NULL,
 queue_status TEXT NOT NULL CHECK(queue_status IN ('completed','failed')),
 project_current BOOLEAN NOT NULL,
 result_present BOOLEAN NOT NULL,
 remote_complete BOOLEAN NOT NULL,
 recording_complete BOOLEAN NOT NULL,
 can_clear_hold BOOLEAN NOT NULL,
 effects JSONB NOT NULL CHECK(jsonb_typeof(effects)='object' AND octet_length(effects::text)<=1048576),
 completed_at TIMESTAMPTZ NOT NULL,
 signal_claimed_at TIMESTAMPTZ,
 UNIQUE(action_id,entry_id),
 FOREIGN KEY(claim_id,action_id,job_id,lease_token)
  REFERENCES mutation_claims(id,action_id,job_id,lease_token) ON DELETE RESTRICT,
 FOREIGN KEY(entry_id,action_id,claim_id)
  REFERENCES mutation_entries(id,action_id,claim_id) ON DELETE RESTRICT,
 CHECK ((decision='not_started')=(entry_id IS NULL)),
 CHECK ((queue_status='completed')=(decision IN ('completed','restored'))),
 CHECK ((origin_disposition IN ('account_changed','endpoint_changed'))=(decision='stale_origin')),
 CHECK(decision NOT IN ('completed','restored') OR
       (result_present AND remote_complete AND recording_complete AND reason=''
        AND origin_disposition='current')),
 CHECK(NOT project_current OR
       (decision='completed' AND request_status_after='executed'
        AND origin_disposition='current' AND result_present
        AND remote_complete AND recording_complete)),
 CHECK(NOT can_clear_hold OR
       (entry_id IS NOT NULL AND result_present AND remote_complete AND recording_complete
        AND origin_disposition='current'
        AND decision NOT IN ('progress_unknown','not_recorded','stale_origin'))),
 CHECK(decision<>'stale_origin' OR
       (entry_id IS NOT NULL AND origin_disposition IN ('account_changed','endpoint_changed')
        AND reason<>'' AND queue_status='failed' AND NOT project_current AND NOT can_clear_hold)),
 CHECK(substring(input_bytes FROM 1 FOR octet_length(convert_to('OW-MUTATION-INPUT/v1','UTF8'))+1)
       =convert_to('OW-MUTATION-INPUT/v1','UTF8')||decode('00','hex')),
 CHECK(substring(decision_bytes FROM 1 FOR octet_length(convert_to('OW-MUTATION-DECISION/v1','UTF8'))+1)
       =convert_to('OW-MUTATION-DECISION/v1','UTF8')||decode('00','hex')),
 CHECK(COALESCE((convert_from(substring(decision_bytes FROM
       octet_length(convert_to('OW-MUTATION-DECISION/v1','UTF8'))+2),'UTF8')::jsonb
       ->>'input_sha256')=encode(input_sha256,'hex'),false))
);
CREATE TABLE mutation_submission_links (
 id UUID PRIMARY KEY,
 action_id UUID NOT NULL REFERENCES mutation_receipts(action_id) ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED,
 ordinal INTEGER NOT NULL CHECK(ordinal>=0),
 submission_id UUID NOT NULL REFERENCES credprotect_submissions(id) ON DELETE RESTRICT,
 profile_id UUID REFERENCES credprotect_sudo_profiles(id) ON DELETE RESTRICT,
 evidence_id UUID REFERENCES credprotect_sudo_evidence(id) ON DELETE RESTRICT,
 UNIQUE(action_id,ordinal),
 CHECK((profile_id IS NULL)=(evidence_id IS NULL))
);
ALTER TABLE mutation_host_heads
 ADD FOREIGN KEY(active_entry_id,host_record_id)
  REFERENCES mutation_entries(id,host_record_id) ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED,
 ADD FOREIGN KEY(last_terminal_action_id,host_record_id)
  REFERENCES mutation_actions(id,host_record_id) ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED;
ALTER TABLE remediation_transactions
 ADD COLUMN mutation_action_id UUID REFERENCES mutation_actions(id) ON DELETE RESTRICT;
CREATE UNIQUE INDEX remediation_mutation_ordinal
 ON remediation_transactions(mutation_action_id,ordinal) WHERE mutation_action_id IS NOT NULL;
ALTER TABLE remediation_requests
 ADD COLUMN active_mutation_action_id UUID REFERENCES mutation_actions(id) ON DELETE RESTRICT,
 ADD COLUMN last_mutation_action_id UUID REFERENCES mutation_actions(id) ON DELETE RESTRICT,
 ADD COLUMN protected_mutation JSONB;


-- +goose StatementBegin
CREATE FUNCTION openwatch_mutation_object(d JSONB, required TEXT[], optional TEXT[] DEFAULT ARRAY[]::TEXT[]) RETURNS BOOLEAN
LANGUAGE SQL IMMUTABLE AS $$ SELECT COALESCE(jsonb_typeof(d)='object' AND d ?& required AND d-(required||optional)='{}'::jsonb,false) $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION openwatch_mutation_reason(value TEXT) RETURNS BOOLEAN LANGUAGE SQL IMMUTABLE AS $$
 SELECT COALESCE(value=ANY(ARRAY['','not_started','progress_unknown','recording_unknown','not_recorded','guard_lost','canceled','timeout','unavailable','engine_failed','payload_invalid','endpoint_changed','blocked','paused','verifying','not_verifying','slot_busy','cooldown','allowance_used','recovery_required','no_profile','account_changed','protection_unavailable','host_key_refused','transport','auth_unsuccessful','unsupported_profile','method_not_offered','local_decrypt_failed','invalid_key','weak_key','execution_not_established','sudo_password_required','sudo_refused','admission_expired','policy_refused']),false)
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION openwatch_mutation_ids(d JSONB) RETURNS UUID[] LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE ids UUID[]; total INTEGER;
BEGIN
 IF d IS NULL OR d='null'::jsonb THEN RETURN ARRAY[]::UUID[]; END IF;
 IF jsonb_typeof(d)<>'array' THEN RAISE EXCEPTION 'invalid mutation effect IDs'; END IF;
 SELECT COALESCE(array_agg(value::uuid),ARRAY[]::UUID[]),count(*) INTO ids,total FROM jsonb_array_elements_text(d);
 IF cardinality(ARRAY(SELECT DISTINCT unnest(ids)))<>total OR '00000000-0000-0000-0000-000000000000'::uuid=ANY(ids) THEN RAISE EXCEPTION 'duplicate or empty mutation effect ID'; END IF;
 RETURN ids;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION openwatch_mutation_unique(d JSON) RETURNS BOOLEAN LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE child JSON; total INTEGER; distinct_keys INTEGER;
BEGIN
 IF json_typeof(d)='object' THEN
  SELECT count(*),count(DISTINCT key) INTO total,distinct_keys FROM json_each(d);
  IF total<>distinct_keys THEN RETURN false; END IF;
  FOR child IN SELECT value FROM json_each(d) LOOP IF NOT openwatch_mutation_unique(child) THEN RETURN false; END IF; END LOOP;
 ELSIF json_typeof(d)='array' THEN
  FOR child IN SELECT value FROM json_array_elements(d) LOOP IF NOT openwatch_mutation_unique(child) THEN RETURN false; END IF; END LOOP;
 END IF;
 RETURN true;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION openwatch_mutation_document(raw BYTEA, prefix TEXT) RETURNS JSONB
LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE document JSONB; n INTEGER=octet_length(convert_to(prefix,'UTF8'));
BEGIN
 IF raw IS NULL OR substring(raw FROM 1 FOR n+1) IS DISTINCT FROM convert_to(prefix,'UTF8')||decode('00','hex') THEN
  RAISE EXCEPTION 'invalid mutation document prefix';
 END IF;
 IF NOT openwatch_mutation_unique(convert_from(substring(raw FROM n+2),'UTF8')::json) THEN RAISE EXCEPTION 'duplicate mutation document key'; END IF;
 document=convert_from(substring(raw FROM n+2),'UTF8')::jsonb;
 IF jsonb_typeof(document) IS DISTINCT FROM 'object' OR document->'version' IS DISTINCT FROM '1'::jsonb THEN
  RAISE EXCEPTION 'invalid mutation document shape';
 END IF;
 RETURN document;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION openwatch_mutation_retain() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 RAISE EXCEPTION 'mutation evidence is retained';
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION openwatch_mutation_action_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE budget_fields TEXT[]=ARRAY['start_ns','preentry_ns','work_ns','end_ns','ceiling_ns','command_limits'];
BEGIN
 IF TG_OP='UPDATE' THEN
  IF (to_jsonb(NEW)-budget_fields) IS DISTINCT FROM (to_jsonb(OLD)-budget_fields) THEN
   RAISE EXCEPTION 'mutation action identity is immutable';
  END IF;
  IF OLD.start_ns IS NOT NULL THEN
   IF to_jsonb(NEW) IS DISTINCT FROM to_jsonb(OLD) THEN RAISE EXCEPTION 'mutation budget cannot renew'; END IF;
  ELSIF NEW.start_ns IS NOT NULL AND NOT EXISTS(
   SELECT 1 FROM job_queue q JOIN mutation_claims c ON c.job_id=q.id AND c.lease_token=q.lease_token
   WHERE q.id=NEW.job_id AND q.status='processing' AND c.action_id=NEW.id AND c.verification='verified'
  ) THEN RAISE EXCEPTION 'mutation budget requires current claim'; END IF;
 END IF;
 IF NEW.command_limits IS NOT NULL AND (NOT openwatch_mutation_object(NEW.command_limits,ARRAY['timeout_millis','stdout_bytes','stderr_bytes'])
  OR (NEW.command_limits->>'timeout_millis')::bigint NOT BETWEEN 1 AND 30000
  OR (NEW.command_limits->>'stdout_bytes')::bigint NOT BETWEEN 1 AND 1048576
  OR (NEW.command_limits->>'stderr_bytes')::bigint NOT BETWEEN 1 AND 1048576)
 THEN RAISE EXCEPTION 'invalid mutation command limits'; END IF;
 IF TG_OP='INSERT' AND NEW.start_ns IS NOT NULL THEN RAISE EXCEPTION 'mutation budget must initialize under a claim'; END IF;
 IF NEW.kind='rollback' AND NOT EXISTS(
  SELECT 1 FROM remediation_transactions t WHERE t.id=NEW.source_journal_id AND t.request_id=NEW.request_id
   AND t.rule_id=NEW.rule_id AND t.kensa_txn_id=NEW.target_txn_id::text
   AND t.phase_result IN ('committed','staged') AND t.mutation_action_id IS NOT NULL
 ) THEN RAISE EXCEPTION 'rollback target differs from retained journal'; END IF;
 RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER mutation_action_write BEFORE INSERT OR UPDATE ON mutation_actions FOR EACH ROW EXECUTE FUNCTION openwatch_mutation_action_guard();

-- +goose StatementBegin
CREATE FUNCTION openwatch_mutation_claim_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE q job_queue%ROWTYPE; a mutation_actions%ROWTYPE;
BEGIN
 SELECT * INTO STRICT q FROM job_queue WHERE id=NEW.job_id;
 SELECT * INTO STRICT a FROM mutation_actions WHERE id=NEW.action_id;
 IF q.status<>'processing' OR q.lease_token IS DISTINCT FROM NEW.lease_token OR a.job_id<>q.id
  OR NEW.correlation_id<>q.correlation_id OR NEW.payload_sha256<>sha256(convert_to(q.payload::text,'UTF8')) THEN
  RAISE EXCEPTION 'mutation claim lost queue ownership';
 END IF;
 IF NEW.verification='verified' AND NOT COALESCE(
  q.job_type='remediation' AND q.payload->>'version'='2'
  AND q.payload->>'action_id'=a.id::text AND q.payload->>'request_id'=a.request_id::text
  AND q.payload->>'host_id'=a.host_record_id::text AND q.payload->>'rule_id'=a.rule_id
  AND q.payload->>'kind'=CASE a.kind WHEN 'apply' THEN '1' ELSE '2' END
  AND q.payload->>'target_txn_id'=COALESCE(a.target_txn_id,'00000000-0000-0000-0000-000000000000'::uuid)::text
  AND q.payload->>'actor_type'=a.actor_type
  AND q.payload->>'actor_id'=COALESCE(a.actor_id,'00000000-0000-0000-0000-000000000000'::uuid)::text,false)
 THEN RAISE EXCEPTION 'mutation claim differs from signed intent'; END IF;
 RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER mutation_claim_write BEFORE INSERT ON mutation_claims FOR EACH ROW EXECUTE FUNCTION openwatch_mutation_claim_guard();

-- +goose StatementBegin
CREATE FUNCTION openwatch_mutation_entry_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE a mutation_actions%ROWTYPE; c mutation_claims%ROWTYPE; d JSONB; q job_queue%ROWTYPE;
BEGIN
 SELECT * INTO STRICT a FROM mutation_actions WHERE id=NEW.action_id;
 SELECT * INTO STRICT c FROM mutation_claims WHERE id=NEW.claim_id;
 SELECT * INTO STRICT q FROM job_queue WHERE id=NEW.job_id;
 IF NOT openwatch_mutation_unique(convert_from(NEW.origin_bytes,'UTF8')::json) THEN RAISE EXCEPTION 'duplicate mutation origin key'; END IF;
 d=convert_from(NEW.origin_bytes,'UTF8')::jsonb;
 IF NOT COALESCE(openwatch_mutation_object(d,ARRAY['version','action_id','operation_id','kind','consumer','rule_id','target_txn_id','origin'])
  AND openwatch_mutation_object(d->'origin',ARRAY['operation_id','host_id','credential_id','host_revision','credential_revision','hostname','endpoint','port','username','generation','captured_at'])
  AND jsonb_typeof(d->'version')='number' AND d->'version'='1'::jsonb
  AND jsonb_typeof(d->'operation_id')='string' AND (d->>'operation_id')::uuid<>'00000000-0000-0000-0000-000000000000'::uuid
  AND d->>'consumer'='kensa_'||a.kind
  AND jsonb_typeof(d->'origin'->'generation')='number' AND (d->'origin'->>'generation')::bigint>0
  AND jsonb_typeof(d->'origin'->'host_revision')='number' AND jsonb_typeof(d->'origin'->'credential_revision')='number'
  AND jsonb_typeof(d->'origin'->'port')='number'
  AND jsonb_typeof(d->'origin'->'operation_id')='string'
  AND (d->'origin'->>'operation_id')::uuid<>'00000000-0000-0000-0000-000000000000'::uuid
  AND jsonb_typeof(d->'origin'->'captured_at')='string'
  AND (d->'origin'->>'captured_at')::timestamptz<=NEW.entered_at,false)
 THEN RAISE EXCEPTION 'invalid closed mutation origin'; END IF;
 -- The application already holds observation locks. These same ordered row
 -- locks make direct SQL validation atomic with account and endpoint writers.
 PERFORM 1 FROM hosts WHERE id=a.host_record_id FOR SHARE;
 PERFORM 1 FROM credentials WHERE id=(d->'origin'->>'credential_id')::uuid FOR SHARE;
 IF NOT EXISTS(SELECT 1 FROM hosts h JOIN credentials cr ON cr.id=(d->'origin'->>'credential_id')::uuid
  WHERE h.id=a.host_record_id AND h.deleted_at IS NULL
   AND h.auth_revision=(d->'origin'->>'host_revision')::bigint
   AND h.hostname=d->'origin'->>'hostname' AND h.ip_address=(d->'origin'->>'endpoint')::inet
   AND h.port=(d->'origin'->>'port')::int
   AND cr.is_active AND cr.auth_revision=(d->'origin'->>'credential_revision')::bigint
   AND COALESCE(NULLIF(h.username,''),cr.username)=d->'origin'->>'username'
   AND (cr.scope='system' AND cr.scope_id IS NULL OR cr.scope='host' AND cr.scope_id=h.id))
 THEN RAISE EXCEPTION 'mutation entry origin is stale or redirected'; END IF;
 IF NEW.classification_event_id IS DISTINCT FROM (SELECT ce.event_id FROM credprotect_classification_heads ch JOIN credprotect_classification_events ce ON ce.event_id=ch.last_event_id WHERE ch.credential_id=(d->'origin'->>'credential_id')::uuid AND ce.effective_username=lower(btrim(d->'origin'->>'username')))
  OR NEW.classification_event_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM credprotect_classification_events ce WHERE ce.event_id=NEW.classification_event_id AND ce.credential_id=(d->'origin'->>'credential_id')::uuid AND ce.effective_username=lower(btrim(d->'origin'->>'username')))
 THEN RAISE EXCEPTION 'mutation classification history differs'; END IF;
 IF a.start_ns IS NULL OR (extract(epoch FROM clock_timestamp())*1000000000)::bigint>=a.preentry_ns
  OR c.verification<>'verified' OR q.status<>'processing' OR q.lease_token IS DISTINCT FROM NEW.lease_token
  OR EXISTS(SELECT 1 FROM mutation_receipts WHERE action_id=a.id)
  OR EXISTS(SELECT 1 FROM mutation_host_heads WHERE host_record_id=a.host_record_id AND active_entry_id IS NOT NULL)
 THEN RAISE EXCEPTION 'mutation entry is not eligible'; END IF;
 IF NOT COALESCE(jsonb_typeof(d)='object' AND d->'version'='1'::jsonb
  AND d->>'action_id'=a.id::text AND (d->>'operation_id')::uuid IS NOT NULL
  AND d->>'kind'=a.kind AND d->>'rule_id'=a.rule_id
  AND (d->>'target_txn_id')::uuid IS NOT DISTINCT FROM a.target_txn_id
  AND d->'origin'->>'host_id'=a.host_record_id::text
  AND (d->'origin'->>'host_revision')::bigint>0 AND (d->'origin'->>'credential_revision')::bigint>0
  AND (d->'origin'->>'credential_id')::uuid IS NOT NULL AND d->'origin'->>'username'<>''
  AND (d->'origin'->>'port')::int BETWEEN 1 AND 65535
  AND (d->'origin'->>'endpoint')::inet IS NOT NULL,false)
 THEN RAISE EXCEPTION 'mutation origin is incomplete or redirected'; END IF;
 IF a.kind='rollback' THEN
  IF NEW.rollback_record_sha256 IS NULL OR NOT EXISTS(
   SELECT 1 FROM remediation_transactions t JOIN mutation_entries e ON e.action_id=t.mutation_action_id
   WHERE t.id=a.source_journal_id AND convert_from(e.origin_bytes,'UTF8')::jsonb->'origin'->>'endpoint'=d->'origin'->>'endpoint'
    AND convert_from(e.origin_bytes,'UTF8')::jsonb->'origin'->>'port'=d->'origin'->>'port'
    AND convert_from(e.origin_bytes,'UTF8')::jsonb->'origin'->>'host_revision'=d->'origin'->>'host_revision'
  ) THEN RAISE EXCEPTION 'rollback lacks exact original target binding'; END IF;
 ELSIF NEW.rollback_record_sha256 IS NOT NULL THEN RAISE EXCEPTION 'apply has rollback evidence'; END IF;
 RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER mutation_entry_write BEFORE INSERT ON mutation_entries FOR EACH ROW EXECUTE FUNCTION openwatch_mutation_entry_guard();

-- +goose StatementBegin
CREATE FUNCTION openwatch_mutation_head_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE action UUID;
BEGIN
 IF TG_OP='INSERT' THEN
  IF NEW.active_entry_id IS NOT NULL OR NEW.last_terminal_action_id IS NOT NULL THEN RAISE EXCEPTION 'mutation head must start empty'; END IF;
  RETURN NEW;
 END IF;
 IF NEW.host_record_id<>OLD.host_record_id THEN RAISE EXCEPTION 'mutation head cannot reset identity'; END IF;
 IF NEW.active_entry_id IS DISTINCT FROM OLD.active_entry_id THEN
  IF OLD.active_entry_id IS NULL THEN
   IF NEW.active_entry_id IS NULL OR NOT EXISTS(SELECT 1 FROM mutation_entries WHERE id=NEW.active_entry_id AND host_record_id=NEW.host_record_id)
    OR EXISTS(SELECT 1 FROM mutation_receipts r JOIN mutation_entries e ON e.action_id=r.action_id WHERE e.id=NEW.active_entry_id)
   THEN RAISE EXCEPTION 'mutation hold lacks a new entry'; END IF;
  ELSIF NEW.active_entry_id IS NOT NULL OR NOT EXISTS(SELECT 1 FROM mutation_receipts WHERE entry_id=OLD.active_entry_id AND can_clear_hold)
  THEN RAISE EXCEPTION 'uncertain mutation hold cannot clear'; END IF;
 END IF;
 IF NEW.last_terminal_action_id IS DISTINCT FROM OLD.last_terminal_action_id THEN
  SELECT action_id INTO action FROM mutation_entries WHERE id=OLD.active_entry_id;
  IF action IS NULL OR action IS DISTINCT FROM NEW.last_terminal_action_id
   OR NOT EXISTS(SELECT 1 FROM mutation_receipts WHERE action_id=action AND entry_id=OLD.active_entry_id)
  THEN RAISE EXCEPTION 'mutation terminal ordering differs'; END IF;
 END IF;
 RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER mutation_head_write BEFORE INSERT OR UPDATE ON mutation_host_heads FOR EACH ROW EXECUTE FUNCTION openwatch_mutation_head_guard();

-- +goose StatementBegin
CREATE FUNCTION openwatch_mutation_validate_input(r mutation_receipts, i JSONB, d JSONB, a mutation_actions) RETURNS VOID LANGUAGE plpgsql AS $$
DECLARE facts JSONB=i->'execution'->'failure'; report JSONB=i->'report'; value JSONB; ordinal BIGINT; field TEXT;
BEGIN
 IF NOT openwatch_mutation_object(i,ARRAY['version','action_id','operation_id','request_id','host_id','job_id','claim_id','lease_token','entry_id','kind','rule_id','target_txn_id','source','bounds','origin','execution','report','completed_ns'])
  OR NOT openwatch_mutation_object(i->'source',ARRAY['source_commit','source_pin','engine_pin','engine_version','engine_module_sum','variant','catalog_sha256'])
  OR NOT openwatch_mutation_object(i->'bounds',ARRAY['start_ns','preentry_ns','work_ns','end_ns'])
  OR NOT openwatch_mutation_object(i->'execution',ARRAY['result_state','native_bytes','native_sha256','failure','completed_at'],ARRAY['apply','rollback'])
  OR NOT openwatch_mutation_object(facts,ARRAY['engine_captured','engine_present','outer_present','protocol_failure','not_recorded','canceled','timed_out','primary_reason','codes'])
  OR NOT openwatch_mutation_object(report,ARRAY['commands','settlements','remote_complete','recording_complete'])
  OR NOT openwatch_mutation_object(d,ARRAY['version','input_sha256','disposition','reason','origin_disposition','request_before','request_after','queue_status','project_current','clear_hold','effects'])
  OR NOT openwatch_mutation_object(r.effects,ARRAY['journal_ids','current_txn_ids','audit_ids','feed_ids','recipient_ids','signal_kind','signal_payload'])
 THEN RAISE EXCEPTION 'invalid closed mutation terminal document'; END IF;
 IF i->'source'->>'source_commit' IS DISTINCT FROM a.source_commit OR i->'source'->>'engine_version' IS DISTINCT FROM a.engine_version
  OR i->'source'->>'engine_module_sum' IS DISTINCT FROM a.engine_module_sum OR i->'source'->>'variant' IS DISTINCT FROM a.variant_id
  OR NOT openwatch_mutation_reason(facts->>'primary_reason') OR NOT openwatch_mutation_reason(r.reason)
  OR i->'execution'->>'result_state' NOT IN ('not_invoked','captured_nil','captured_present','unavailable')
  OR a.start_ns IS NOT NULL AND i->'bounds' IS DISTINCT FROM jsonb_build_object('start_ns',a.start_ns,'preentry_ns',a.preentry_ns,'work_ns',a.work_ns,'end_ns',a.end_ns)
  OR abs(extract(epoch FROM r.completed_at)*1000000000-(i->>'completed_ns')::numeric)>=1000
  OR abs(extract(epoch FROM (i->'execution'->>'completed_at')::timestamptz)*1000000000-(i->>'completed_ns')::numeric)>=1000
 THEN RAISE EXCEPTION 'mutation source, bounds or failure facts differ'; END IF;
 FOREACH field IN ARRAY ARRAY['engine_captured','engine_present','outer_present','protocol_failure','not_recorded','canceled','timed_out'] LOOP
  IF jsonb_typeof(facts->field) IS DISTINCT FROM 'boolean' THEN RAISE EXCEPTION 'invalid mutation failure boolean'; END IF;
 END LOOP;
 IF jsonb_typeof(facts->'codes') NOT IN ('array','null') OR EXISTS(SELECT 1 FROM jsonb_array_elements_text(COALESCE(NULLIF(facts->'codes','null'::jsonb),'[]'::jsonb)) code WHERE NOT openwatch_mutation_reason(code)) THEN RAISE EXCEPTION 'invalid mutation failure codes'; END IF;
 IF (facts->>'not_recorded')::boolean AND facts->>'primary_reason'<>'not_recorded'
  OR (facts->>'engine_present')::boolean AND NOT (facts->>'engine_captured')::boolean
  OR facts->>'primary_reason'<>'' AND r.reason IS DISTINCT FROM facts->>'primary_reason'
  OR r.decision IN ('completed','restored') AND ((facts->>'canceled')::boolean OR (facts->>'timed_out')::boolean)
 THEN RAISE EXCEPTION 'mutation failure precedence differs'; END IF;
 IF i->'execution'->>'result_state'='captured_present' THEN
  IF a.kind='apply' AND (jsonb_typeof(i->'execution'->'apply') IS DISTINCT FROM 'object' OR i->'execution' ? 'rollback'
    OR i->'execution'->'apply'->>'HostID' IS DISTINCT FROM a.host_record_id::text OR i->'execution'->'apply'->>'RuleID' IS DISTINCT FROM a.rule_id)
   OR a.kind='rollback' AND (jsonb_typeof(i->'execution'->'rollback') IS DISTINCT FROM 'object' OR i->'execution' ? 'apply')
  THEN RAISE EXCEPTION 'mutation result identity differs'; END IF;
 ELSIF i->'execution' ? 'apply' OR i->'execution' ? 'rollback' THEN RAISE EXCEPTION 'mutation result state differs'; END IF;
 FOREACH field IN ARRAY ARRAY['remote_complete','recording_complete'] LOOP
  IF jsonb_typeof(report->field) IS DISTINCT FROM 'boolean' THEN RAISE EXCEPTION 'invalid mutation report boolean'; END IF;
 END LOOP;
 IF jsonb_typeof(report->'commands') NOT IN ('array','null') OR jsonb_typeof(report->'settlements') NOT IN ('array','null') THEN RAISE EXCEPTION 'invalid mutation report ledger'; END IF;
 FOR value,ordinal IN SELECT item.value,item.ordinality-1 FROM jsonb_array_elements(COALESCE(NULLIF(report->'commands','null'::jsonb),'[]'::jsonb)) WITH ORDINALITY item LOOP
  IF NOT openwatch_mutation_object(value,ARRAY['ordinal','input_sha256','invocation_sha256','mode','execution','reason','exit_status','complete','started_at','ended_at'])
   OR (value->>'ordinal')::bigint<>ordinal OR NOT openwatch_mutation_reason(value->>'reason')
   OR value->>'input_sha256' !~ '^[0-9a-f]{64}$' OR value->>'invocation_sha256' !~ '^([0-9a-f]{64})?$'
   OR jsonb_typeof(value->'complete') IS DISTINCT FROM 'boolean'
   OR (value->>'ended_at')::timestamptz<(value->>'started_at')::timestamptz
   OR r.remote_complete AND ((value->>'complete')::boolean IS NOT TRUE OR jsonb_typeof(value->'exit_status') IS DISTINCT FROM 'number' OR value->>'execution'<>'established')
  THEN RAISE EXCEPTION 'invalid mutation command ledger'; END IF;
 END LOOP;
 FOR value,ordinal IN SELECT item.value,item.ordinality-1 FROM jsonb_array_elements(COALESCE(NULLIF(report->'settlements','null'::jsonb),'[]'::jsonb)) WITH ORDINALITY item LOOP
  IF NOT openwatch_mutation_object(value,ARRAY['ordinal','submission_id','outcome','recorded','late','released','overridden'],ARRAY['profile_id','evidence_id'])
   OR (value->>'ordinal')::bigint<>ordinal OR (value ? 'profile_id')<>(value ? 'evidence_id')
   OR r.recording_complete AND ((value->>'recorded')::boolean IS NOT TRUE OR (value->>'released')::boolean IS NOT TRUE OR (value->>'late')::boolean IS NOT FALSE OR (value->>'overridden')::boolean IS NOT FALSE)
  THEN RAISE EXCEPTION 'invalid mutation settlement ledger'; END IF;
  IF (value->>'recorded')::boolean AND NOT EXISTS(SELECT 1 FROM credprotect_submissions sub WHERE sub.id=(value->>'submission_id')::uuid
    AND sub.ended_at IS NOT NULL AND COALESCE(sub.late_outcome,sub.outcome)=value->>'outcome'
    AND (sub.overridden_at IS NOT NULL)=(value->>'overridden')::boolean
    AND (sub.late OR sub.late_outcome IS NOT NULL)=(value->>'late')::boolean)
  THEN RAISE EXCEPTION 'mutation settlement differs from retained outcome'; END IF;
 END LOOP;
 IF r.remote_complete AND jsonb_array_length(COALESCE(NULLIF(report->'commands','null'::jsonb),'[]'::jsonb))=0
  OR r.recording_complete AND jsonb_array_length(COALESCE(NULLIF(report->'settlements','null'::jsonb),'[]'::jsonb))=0
 THEN RAISE EXCEPTION 'empty mutation ledger cannot establish completion'; END IF;
 FOREACH field IN ARRAY ARRAY['journal_ids','current_txn_ids','audit_ids','feed_ids','recipient_ids'] LOOP PERFORM openwatch_mutation_ids(r.effects->field); END LOOP;
 IF r.effects->>'signal_kind' IS DISTINCT FROM 'remediation.completed'
  OR NOT openwatch_mutation_object(r.effects->'signal_payload',ARRAY['request_id','host_id','rule_id','final_status','rule_flipped','action','completed_at'])
  OR r.effects->'signal_payload'->>'request_id' IS DISTINCT FROM a.request_id::text
  OR r.effects->'signal_payload'->>'host_id' IS DISTINCT FROM a.host_record_id::text
  OR r.effects->'signal_payload'->>'rule_id' IS DISTINCT FROM a.rule_id
  OR r.effects->'signal_payload'->>'action' IS DISTINCT FROM (CASE a.kind WHEN 'apply' THEN 'execute' ELSE 'rollback' END)
  OR r.effects->'signal_payload'->>'final_status' IS DISTINCT FROM (CASE WHEN r.queue_status='failed' THEN 'failed' ELSE r.request_status_after END)
  OR (r.effects->'signal_payload'->>'rule_flipped')::boolean IS DISTINCT FROM r.project_current
 THEN RAISE EXCEPTION 'mutation signal differs from terminal decision'; END IF;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION openwatch_mutation_receipt_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE i JSONB; d JSONB; a mutation_actions%ROWTYPE; e mutation_entries%ROWTYPE; o JSONB;
 endpoint_ok BOOLEAN; account_ok BOOLEAN; stale TEXT;
BEGIN
 IF TG_OP='UPDATE' THEN
  IF (to_jsonb(NEW)-'signal_claimed_at') IS DISTINCT FROM (to_jsonb(OLD)-'signal_claimed_at')
   OR OLD.signal_claimed_at IS NOT NULL OR NEW.signal_claimed_at IS NULL
  THEN RAISE EXCEPTION 'mutation receipt is immutable'; END IF;
  RETURN NEW;
 END IF;
 i=openwatch_mutation_document(NEW.input_bytes,'OW-MUTATION-INPUT/v1');
 d=openwatch_mutation_document(NEW.decision_bytes,'OW-MUTATION-DECISION/v1');
 SELECT * INTO STRICT a FROM mutation_actions WHERE id=NEW.action_id;
 PERFORM openwatch_mutation_validate_input(NEW,i,d,a);
 IF NOT COALESCE(i->>'action_id'=a.id::text AND i->>'request_id'=a.request_id::text
  AND i->>'host_id'=a.host_record_id::text AND i->>'job_id'=NEW.job_id::text
  AND i->>'claim_id'=NEW.claim_id::text AND i->>'lease_token'=NEW.lease_token::text
  AND i->>'kind'=a.kind AND i->>'rule_id'=a.rule_id
  AND (i->>'entry_id')::uuid IS NOT DISTINCT FROM NEW.entry_id
  AND (i->>'target_txn_id')::uuid IS NOT DISTINCT FROM a.target_txn_id
  AND i->'source'->>'source_pin'=a.source_pin AND i->'source'->>'engine_pin'=a.engine_pin
  AND i->'source'->>'catalog_sha256'=encode(a.catalog_sha256,'hex')
  AND d->>'input_sha256'=encode(NEW.input_sha256,'hex') AND d->>'disposition'=NEW.decision
  AND d->>'reason'=NEW.reason AND d->>'origin_disposition'=NEW.origin_disposition
  AND d->>'request_before'=NEW.request_status_before AND d->>'request_after'=NEW.request_status_after
  AND d->>'queue_status'=NEW.queue_status AND (d->>'project_current')::boolean=NEW.project_current
  AND (d->>'clear_hold')::boolean=NEW.can_clear_hold AND d->'effects'=NEW.effects,false)
 THEN RAISE EXCEPTION 'mutation receipt differs from sealed input or decision'; END IF;
 IF NEW.result_present IS DISTINCT FROM (i->'execution'->>'result_state'='captured_present')
  OR NEW.remote_complete IS DISTINCT FROM (i->'report'->>'remote_complete')::boolean
  OR NEW.recording_complete IS DISTINCT FROM (i->'report'->>'recording_complete')::boolean
 THEN RAISE EXCEPTION 'mutation receipt invented execution facts'; END IF;
 IF NEW.decision IN ('completed','restored') AND NOT COALESCE(
  (i->'execution'->'failure'->>'engine_captured')::boolean
  AND NOT (i->'execution'->'failure'->>'engine_present')::boolean
  AND NOT (i->'execution'->'failure'->>'outer_present')::boolean
  AND NOT (i->'execution'->'failure'->>'protocol_failure')::boolean
  AND NOT (i->'execution'->'failure'->>'not_recorded')::boolean
  AND i->'execution'->'failure'->>'primary_reason'='',false)
 THEN RAISE EXCEPTION 'mutation engine failure cannot become success'; END IF;
 IF NEW.entry_id IS NOT NULL THEN
  SELECT * INTO STRICT e FROM mutation_entries WHERE id=NEW.entry_id;
  o=convert_from(e.origin_bytes,'UTF8')::jsonb->'origin';
  IF i->'origin' IS DISTINCT FROM o OR i->>'operation_id' IS DISTINCT FROM convert_from(e.origin_bytes,'UTF8')::jsonb->>'operation_id'
  THEN RAISE EXCEPTION 'mutation evidence changed origin'; END IF;
  SELECT COALESCE(h.auth_revision=(o->>'host_revision')::bigint AND h.deleted_at IS NULL
   AND h.hostname=o->>'hostname' AND h.ip_address=(o->>'endpoint')::inet AND h.port=(o->>'port')::int,false)
   INTO endpoint_ok FROM hosts h WHERE h.id=a.host_record_id;
  SELECT COALESCE(c.is_active AND c.auth_revision=(o->>'credential_revision')::bigint
   AND COALESCE(NULLIF(h.username,''),c.username)=o->>'username'
   AND (c.scope='system' AND c.scope_id IS NULL OR c.scope='host' AND c.scope_id=h.id),false)
   INTO account_ok FROM credentials c CROSS JOIN hosts h
   WHERE c.id=(o->>'credential_id')::uuid AND h.id=a.host_record_id;
  stale=CASE WHEN NOT COALESCE(endpoint_ok,false) THEN 'endpoint_changed' WHEN NOT COALESCE(account_ok,false) THEN 'account_changed' ELSE 'current' END;
  IF NEW.origin_disposition<>'not_applicable' AND NEW.origin_disposition<>stale THEN RAISE EXCEPTION 'mutation origin verdict differs from locked records'; END IF;
  IF NEW.origin_disposition='not_applicable' AND NEW.decision NOT IN ('progress_unknown','not_recorded') THEN RAISE EXCEPTION 'entered result needs an origin verdict'; END IF;
 ELSE
  IF NEW.origin_disposition<>'not_applicable' THEN RAISE EXCEPTION 'unstarted mutation has no current observation'; END IF;
 END IF;
 IF NEW.decision='stale_origin' THEN
  IF a.kind='apply' AND NEW.request_status_after NOT IN ('failed','partially_applied')
   OR a.kind='rollback' AND (NEW.request_status_before NOT IN ('executed','staged') OR NEW.request_status_after<>NEW.request_status_before)
  THEN RAISE EXCEPTION 'stale mutation promoted lifecycle'; END IF;
 END IF;
 RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER mutation_receipt_write BEFORE INSERT OR UPDATE ON mutation_receipts FOR EACH ROW EXECUTE FUNCTION openwatch_mutation_receipt_guard();

-- +goose StatementBegin
CREATE FUNCTION openwatch_mutation_atomic_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE mutation_id UUID; a mutation_actions%ROWTYPE; r mutation_receipts%ROWTYPE; e mutation_entries%ROWTYPE; q job_queue%ROWTYPE; req remediation_requests%ROWTYPE; h mutation_host_heads%ROWTYPE; i JSONB;
BEGIN
 IF TG_TABLE_NAME='mutation_entries' THEN
  SELECT * INTO STRICT e FROM mutation_entries WHERE id=NEW.id;
  SELECT * INTO STRICT a FROM mutation_actions WHERE id=e.action_id;
  SELECT * INTO STRICT h FROM mutation_host_heads WHERE host_record_id=a.host_record_id;
  SELECT * INTO STRICT req FROM remediation_requests WHERE id=a.request_id;
  IF h.active_entry_id IS DISTINCT FROM e.id OR req.active_mutation_action_id IS DISTINCT FROM a.id
   OR (a.kind='apply' AND req.status<>'executing') OR (a.kind='rollback' AND req.status NOT IN ('executed','staged'))
  THEN RAISE EXCEPTION 'mutation entry must commit with its hold and request'; END IF;
  RETURN NULL;
 END IF;
 IF TG_TABLE_NAME='mutation_receipts' THEN mutation_id=NEW.action_id;
 ELSIF TG_TABLE_NAME='job_queue' THEN
  SELECT id INTO mutation_id FROM mutation_actions WHERE job_id=NEW.id;
  IF mutation_id IS NULL THEN RETURN NULL; END IF;
 ELSE RETURN NULL; END IF;
 SELECT * INTO STRICT a FROM mutation_actions WHERE id=mutation_id;
 SELECT * INTO STRICT q FROM job_queue WHERE id=a.job_id;
 SELECT * INTO r FROM mutation_receipts WHERE action_id=mutation_id;
 IF NOT FOUND THEN
  IF q.status='processing' AND q.lease_token IS NOT NULL THEN RETURN NULL; END IF;
  IF q.status='pending' AND q.lease_token IS NULL AND NOT EXISTS(SELECT 1 FROM mutation_entries WHERE action_id=mutation_id) THEN RETURN NULL; END IF;
  RAISE EXCEPTION 'protected mutation queue cannot retire without receipt';
 END IF;
 SELECT * INTO STRICT req FROM remediation_requests WHERE id=a.request_id;
 SELECT * INTO STRICT h FROM mutation_host_heads WHERE host_record_id=a.host_record_id;
 IF q.status<>r.queue_status OR q.lease_token IS NOT NULL
  OR req.status<>r.request_status_after OR req.last_mutation_action_id IS DISTINCT FROM mutation_id
  OR req.active_mutation_action_id IS NOT NULL
  OR req.protected_mutation->>'disposition' IS DISTINCT FROM r.decision
  OR req.protected_mutation->>'reason' IS DISTINCT FROM r.reason
  OR req.protected_mutation->>'origin_disposition' IS DISTINCT FROM r.origin_disposition
 THEN RAISE EXCEPTION 'mutation terminal bundle is incomplete'; END IF;
 i=openwatch_mutation_document(r.input_bytes,'OW-MUTATION-INPUT/v1');
 IF openwatch_mutation_ids(r.effects->'journal_ids') IS DISTINCT FROM
    COALESCE((SELECT array_agg(id ORDER BY ordinal) FROM remediation_transactions WHERE mutation_action_id=mutation_id),ARRAY[]::UUID[])
  OR (SELECT count(*) FROM remediation_transactions WHERE mutation_action_id=mutation_id)<>
     (CASE WHEN a.kind='apply' THEN jsonb_array_length(COALESCE(NULLIF(i->'execution'->'apply'->'Transactions','null'::jsonb),'[]'::jsonb)) ELSE 0 END)
 THEN RAISE EXCEPTION 'mutation journal effects differ'; END IF;
 IF EXISTS(SELECT 1 FROM remediation_transactions j JOIN LATERAL jsonb_array_elements(COALESCE(NULLIF(i->'execution'->'apply'->'Transactions','null'::jsonb),'[]'::jsonb)) WITH ORDINALITY v(value,n) ON j.ordinal=v.n-1
   WHERE j.mutation_action_id=mutation_id AND (j.request_id<>a.request_id OR j.rule_id<>a.rule_id OR j.kensa_txn_id IS DISTINCT FROM v.value->>'TxnID'
    OR j.evidence IS DISTINCT FROM COALESCE(NULLIF(v.value->'Evidence','null'::jsonb),'{}'::jsonb)
    OR j.steps IS DISTINCT FROM COALESCE(NULLIF(v.value->'Steps','null'::jsonb),'[]'::jsonb)
    OR j.pre_state IS DISTINCT FROM COALESCE(NULLIF(v.value->'PreStates','null'::jsonb),'[]'::jsonb)
    OR j.kensa_version IS DISTINCT FROM a.engine_version))
 THEN RAISE EXCEPTION 'mutation historical evidence differs'; END IF;
 IF ARRAY(SELECT unnest(openwatch_mutation_ids(r.effects->'current_txn_ids')) ORDER BY 1) IS DISTINCT FROM
   ARRAY(SELECT id FROM transactions WHERE scan_id=mutation_id ORDER BY id)
  OR NOT r.project_current AND EXISTS(SELECT 1 FROM transactions WHERE scan_id=mutation_id)
  OR EXISTS(SELECT 1 FROM transactions WHERE scan_id=mutation_id AND (host_id<>a.host_record_id OR rule_id<>a.rule_id OR status<>'pass'))
 THEN RAISE EXCEPTION 'mutation current effects differ'; END IF;
 IF cardinality(openwatch_mutation_ids(r.effects->'audit_ids'))=0 OR EXISTS(
  SELECT 1 FROM unnest(openwatch_mutation_ids(r.effects->'audit_ids')) wanted(id) WHERE NOT EXISTS(SELECT 1 FROM audit_events ev WHERE ev.id=wanted.id
   AND ((ev.resource_id=a.request_id::text AND ev.detail->>'outcome'=r.decision
        AND ev.action=CASE a.kind WHEN 'apply' THEN 'remediation.executed' ELSE 'remediation.rolled_back' END
        AND ev.actor_type=a.actor_type AND COALESCE(ev.actor_id,'')=COALESCE(a.actor_id::text,'')
        AND ev.outcome=CASE WHEN r.queue_status='completed' THEN 'success' ELSE 'failure' END)
    OR (ev.action='finding.persisted' AND ev.detail->>'scan_id'=mutation_id::text AND r.project_current)
    OR (ev.action='scheduler.job.hmac_rejected' AND ev.resource_id=a.job_id::text AND r.reason='payload_invalid'))))
 THEN RAISE EXCEPTION 'mutation audit effects differ'; END IF;
 IF ARRAY(SELECT unnest(openwatch_mutation_ids(r.effects->'feed_ids')) ORDER BY 1) IS DISTINCT FROM
   ARRAY(SELECT id FROM notifications WHERE group_key='mutation:'||mutation_id::text ORDER BY id)
  OR ARRAY(SELECT unnest(openwatch_mutation_ids(r.effects->'recipient_ids')) ORDER BY 1) IS DISTINCT FROM
   ARRAY(SELECT user_id FROM notifications WHERE group_key='mutation:'||mutation_id::text ORDER BY user_id)
  OR r.queue_status='completed' AND cardinality(openwatch_mutation_ids(r.effects->'feed_ids'))<>0
  OR EXISTS(SELECT 1 FROM notifications WHERE group_key='mutation:'||mutation_id::text AND (kind<>'remediation_failed' OR host_id<>a.host_record_id))
 THEN RAISE EXCEPTION 'mutation feed effects differ'; END IF;
 IF (SELECT count(*) FROM mutation_submission_links WHERE action_id=mutation_id)<>
    jsonb_array_length(COALESCE(NULLIF(i->'report'->'settlements','null'::jsonb),'[]'::jsonb))
  OR EXISTS(SELECT 1 FROM mutation_submission_links link JOIN LATERAL jsonb_array_elements(COALESCE(NULLIF(i->'report'->'settlements','null'::jsonb),'[]'::jsonb)) WITH ORDINALITY v(value,n) ON link.ordinal=v.n-1
    WHERE link.action_id=mutation_id AND (link.submission_id IS DISTINCT FROM (v.value->>'submission_id')::uuid OR link.profile_id IS DISTINCT FROM (v.value->>'profile_id')::uuid OR link.evidence_id IS DISTINCT FROM (v.value->>'evidence_id')::uuid))
 THEN RAISE EXCEPTION 'mutation protection ledger differs'; END IF;
 IF r.entry_id IS NOT NULL THEN
  IF r.can_clear_hold AND h.active_entry_id IS NOT NULL OR NOT r.can_clear_hold AND h.active_entry_id IS DISTINCT FROM r.entry_id
   OR h.last_terminal_action_id IS DISTINCT FROM mutation_id
  THEN RAISE EXCEPTION 'mutation receipt and host hold differ'; END IF;
 END IF;
 RETURN NULL;
END $$;
-- +goose StatementEnd
CREATE CONSTRAINT TRIGGER mutation_entry_atomic AFTER INSERT ON mutation_entries DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION openwatch_mutation_atomic_guard();
CREATE CONSTRAINT TRIGGER mutation_receipt_atomic AFTER INSERT ON mutation_receipts DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION openwatch_mutation_atomic_guard();
CREATE CONSTRAINT TRIGGER mutation_queue_atomic AFTER UPDATE ON job_queue DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION openwatch_mutation_atomic_guard();

-- +goose StatementBegin
CREATE FUNCTION openwatch_mutation_link_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.profile_id IS NOT NULL AND NOT EXISTS(
  SELECT 1 FROM credprotect_sudo_submission_bindings b WHERE b.submission_id=NEW.submission_id AND b.profile_id=NEW.profile_id AND b.evidence_id=NEW.evidence_id
 ) THEN RAISE EXCEPTION 'mutation protection evidence link differs'; END IF;
 RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER mutation_link_write BEFORE INSERT ON mutation_submission_links FOR EACH ROW EXECUTE FUNCTION openwatch_mutation_link_guard();

-- +goose StatementBegin
DO $$ DECLARE name TEXT; BEGIN
 FOREACH name IN ARRAY ARRAY['mutation_host_heads','mutation_actions','mutation_claims','mutation_entries','mutation_receipts','mutation_submission_links'] LOOP
  EXECUTE format('CREATE TRIGGER mutation_no_delete BEFORE DELETE ON %I FOR EACH ROW EXECUTE FUNCTION openwatch_mutation_retain()',name);
  EXECUTE format('CREATE TRIGGER mutation_no_truncate BEFORE TRUNCATE ON %I EXECUTE FUNCTION openwatch_mutation_retain()',name);
 END LOOP;
 FOREACH name IN ARRAY ARRAY['mutation_claims','mutation_entries','mutation_submission_links'] LOOP
  EXECUTE format('CREATE TRIGGER mutation_no_update BEFORE UPDATE ON %I FOR EACH ROW EXECUTE FUNCTION openwatch_mutation_retain()',name);
 END LOOP;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION openwatch_mutation_journal_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='TRUNCATE' THEN
  IF EXISTS(SELECT 1 FROM remediation_transactions WHERE mutation_action_id IS NOT NULL)
   OR EXISTS(SELECT 1 FROM mutation_actions WHERE source_journal_id IS NOT NULL)
  THEN RAISE EXCEPTION 'mutation-linked journal is retained'; END IF;
  RETURN NULL;
 END IF;
 IF OLD.mutation_action_id IS NOT NULL OR EXISTS(SELECT 1 FROM mutation_actions WHERE source_journal_id=OLD.id) THEN
  RAISE EXCEPTION 'mutation-linked journal is immutable';
 END IF;
 RETURN CASE WHEN TG_OP='DELETE' THEN OLD ELSE NEW END;
END $$;
-- +goose StatementEnd
CREATE TRIGGER mutation_journal_write BEFORE UPDATE OR DELETE ON remediation_transactions FOR EACH ROW EXECUTE FUNCTION openwatch_mutation_journal_guard();
CREATE TRIGGER mutation_journal_truncate BEFORE TRUNCATE ON remediation_transactions EXECUTE FUNCTION openwatch_mutation_journal_guard();

-- +goose StatementBegin
CREATE FUNCTION openwatch_mutation_request_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE r remediation_requests%ROWTYPE; a mutation_actions%ROWTYPE; receipt mutation_receipts%ROWTYPE;
BEGIN
 SELECT * INTO STRICT r FROM remediation_requests WHERE id=NEW.id;
 IF (r.last_mutation_action_id IS NULL)<>(r.protected_mutation IS NULL) THEN RAISE EXCEPTION 'mutation diagnostic pointer differs'; END IF;
 IF r.protected_mutation IS NOT NULL AND (NOT openwatch_mutation_object(r.protected_mutation,ARRAY['version','kind','disposition','reason','origin_disposition','progress','unresolved']) OR NOT openwatch_mutation_reason(r.protected_mutation->>'reason')) THEN RAISE EXCEPTION 'invalid mutation diagnostic'; END IF;
 IF OLD.last_mutation_action_id IS NOT NULL AND r.last_mutation_action_id IS NULL THEN
  RAISE EXCEPTION 'mutation request cannot discard terminal history';
 END IF;
 IF r.active_mutation_action_id IS NOT NULL THEN
  SELECT * INTO STRICT a FROM mutation_actions WHERE id=r.active_mutation_action_id;
  IF a.request_id<>r.id OR NOT EXISTS(SELECT 1 FROM mutation_entries e JOIN mutation_host_heads h ON h.active_entry_id=e.id
    WHERE e.action_id=a.id AND h.host_record_id=a.host_record_id)
   OR EXISTS(SELECT 1 FROM mutation_receipts WHERE action_id=a.id)
   OR (a.kind='apply' AND r.status<>'executing') OR (a.kind='rollback' AND r.status NOT IN ('executed','staged'))
  THEN RAISE EXCEPTION 'active mutation request differs from entry'; END IF;
 ELSIF r.last_mutation_action_id IS NOT NULL THEN
  SELECT * INTO STRICT receipt FROM mutation_receipts WHERE action_id=r.last_mutation_action_id;
  SELECT * INTO STRICT a FROM mutation_actions WHERE id=receipt.action_id;
  IF a.request_id<>r.id OR r.status<>receipt.request_status_after
   OR r.protected_mutation IS NULL OR r.protected_mutation->>'version'<>'1'
   OR r.protected_mutation->>'kind' IS DISTINCT FROM a.kind
   OR r.protected_mutation->>'disposition' IS DISTINCT FROM receipt.decision
   OR r.protected_mutation->>'reason' IS DISTINCT FROM receipt.reason
   OR r.protected_mutation->>'origin_disposition' IS DISTINCT FROM receipt.origin_disposition
   OR (r.protected_mutation->>'unresolved')::boolean IS DISTINCT FROM (receipt.entry_id IS NOT NULL AND NOT receipt.can_clear_hold)
   OR r.protected_mutation->>'progress' IS DISTINCT FROM (CASE WHEN receipt.entry_id IS NULL THEN 'not_started' WHEN receipt.result_present THEN 'reported' ELSE 'unknown' END)
  THEN RAISE EXCEPTION 'mutation request differs from terminal receipt'; END IF;
 ELSIF EXISTS(SELECT 1 FROM mutation_actions WHERE request_id=r.id) THEN
  IF r.status<>'approved' OR r.protected_mutation IS NOT NULL OR EXISTS(SELECT 1 FROM mutation_entries e JOIN mutation_actions a ON a.id=e.action_id WHERE a.request_id=r.id)
  THEN RAISE EXCEPTION 'protected request needs an entry or terminal receipt'; END IF;
 END IF;
 RETURN NULL;
END $$;
-- +goose StatementEnd
CREATE CONSTRAINT TRIGGER mutation_request_atomic AFTER UPDATE ON remediation_requests DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION openwatch_mutation_request_guard();

-- +goose StatementBegin
CREATE FUNCTION openwatch_mutation_queue_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE action UUID; entry mutation_entries%ROWTYPE;
BEGIN
 SELECT id INTO action FROM mutation_actions WHERE job_id=OLD.id;
 IF action IS NULL THEN RETURN NEW; END IF;
 IF NEW.id<>OLD.id OR NEW.job_type<>OLD.job_type OR NEW.payload IS DISTINCT FROM OLD.payload
  OR NEW.correlation_id<>OLD.correlation_id THEN
  RAISE EXCEPTION 'protected mutation queue identity is immutable';
 END IF;
 SELECT * INTO entry FROM mutation_entries WHERE action_id=action;
 IF FOUND AND NOT EXISTS(SELECT 1 FROM mutation_receipts WHERE action_id=action AND entry_id=entry.id) THEN
  IF NEW.status<>'processing' OR NEW.lease_token IS DISTINCT FROM entry.lease_token THEN
   RAISE EXCEPTION 'entered mutation queue cannot replace its original lease';
  END IF;
 END IF;
 RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER mutation_queue_write BEFORE UPDATE ON job_queue FOR EACH ROW EXECUTE FUNCTION openwatch_mutation_queue_guard();

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
 IF EXISTS(SELECT 1 FROM mutation_host_heads) OR EXISTS(SELECT 1 FROM mutation_actions)
  OR EXISTS(SELECT 1 FROM mutation_claims) OR EXISTS(SELECT 1 FROM mutation_entries)
  OR EXISTS(SELECT 1 FROM mutation_receipts) OR EXISTS(SELECT 1 FROM mutation_submission_links)
  OR EXISTS(SELECT 1 FROM remediation_requests WHERE active_mutation_action_id IS NOT NULL OR last_mutation_action_id IS NOT NULL OR protected_mutation IS NOT NULL)
  OR EXISTS(SELECT 1 FROM remediation_transactions WHERE mutation_action_id IS NOT NULL)
 THEN RAISE EXCEPTION 'cannot discard retained mutation authority or evidence'; END IF;
END $$;
-- +goose StatementEnd
DROP TRIGGER mutation_queue_write ON job_queue;
DROP FUNCTION openwatch_mutation_queue_guard();
DROP TRIGGER mutation_request_atomic ON remediation_requests;
DROP FUNCTION openwatch_mutation_request_guard();
DROP TRIGGER mutation_queue_atomic ON job_queue;
DROP TRIGGER mutation_journal_write ON remediation_transactions;
DROP TRIGGER mutation_journal_truncate ON remediation_transactions;
ALTER TABLE remediation_requests DROP COLUMN active_mutation_action_id, DROP COLUMN last_mutation_action_id, DROP COLUMN protected_mutation;
ALTER TABLE remediation_transactions DROP COLUMN mutation_action_id;
DROP FUNCTION openwatch_mutation_validate_input(mutation_receipts,JSONB,JSONB,mutation_actions);
DROP TABLE mutation_submission_links,mutation_receipts,mutation_entries,mutation_claims,mutation_actions,mutation_host_heads CASCADE;
ALTER TABLE remediation_requests DROP CONSTRAINT remediation_request_identity;
DROP FUNCTION openwatch_mutation_journal_guard();
DROP FUNCTION openwatch_mutation_link_guard();
DROP FUNCTION openwatch_mutation_atomic_guard();
DROP FUNCTION openwatch_mutation_receipt_guard();
DROP FUNCTION openwatch_mutation_head_guard();
DROP FUNCTION openwatch_mutation_entry_guard();
DROP FUNCTION openwatch_mutation_claim_guard();
DROP FUNCTION openwatch_mutation_action_guard();
DROP FUNCTION openwatch_mutation_retain();
DROP FUNCTION openwatch_mutation_document(BYTEA,TEXT);
DROP FUNCTION openwatch_mutation_unique(JSON);
DROP FUNCTION openwatch_mutation_ids(JSONB);
DROP FUNCTION openwatch_mutation_reason(TEXT);
DROP FUNCTION openwatch_mutation_object(JSONB,TEXT[],TEXT[]);
