-- +goose Up
-- Terminal documents gain version 2 (system-kensa-evidence-key C-05, C-06).
-- A protected operation that refused before any host contact records its
-- stable refusal: the input's execution.failure.refusal {code, message} and
-- the decision's code. Version 1 documents stay valid exactly as 0078 defined
-- them, and every other receipt invariant is unchanged: a refused operation is
-- not_started, its job fails, and its audit outcome is failure.
--
-- openwatch_mutation_refusal_codes is the closed code set. It must equal
-- mutationresult.RefusalCodes; a test fails when either gains a code the
-- other lacks.

-- +goose StatementBegin
CREATE FUNCTION openwatch_mutation_refusal_codes() RETURNS TEXT[] LANGUAGE SQL IMMUTABLE AS $$
 SELECT ARRAY['evidence_key_not_configured','evidence_key_missing','evidence_key_unreadable','evidence_key_insecure_mode','evidence_key_invalid','evidence_public_key_missing','evidence_public_key_invalid','evidence_key_unsupported_path','rule_corpus_unavailable','engine_unavailable','kensa_store_unavailable','evidence_key_changed']::TEXT[]
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION openwatch_mutation_document(raw BYTEA, prefix TEXT) RETURNS JSONB
LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE document JSONB; n INTEGER=octet_length(convert_to(prefix,'UTF8'));
BEGIN
 IF raw IS NULL OR substring(raw FROM 1 FOR n+1) IS DISTINCT FROM convert_to(prefix,'UTF8')||decode('00','hex') THEN
  RAISE EXCEPTION 'invalid mutation document prefix';
 END IF;
 IF NOT openwatch_mutation_unique(convert_from(substring(raw FROM n+2),'UTF8')::json) THEN RAISE EXCEPTION 'duplicate mutation document key'; END IF;
 document=convert_from(substring(raw FROM n+2),'UTF8')::jsonb;
 IF jsonb_typeof(document) IS DISTINCT FROM 'object' OR document->'version' IS DISTINCT FROM '1'::jsonb AND document->'version' IS DISTINCT FROM '2'::jsonb THEN
  RAISE EXCEPTION 'invalid mutation document shape';
 END IF;
 RETURN document;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION openwatch_mutation_validate_input(r mutation_receipts, i JSONB, d JSONB, a mutation_actions) RETURNS VOID LANGUAGE plpgsql AS $$
DECLARE facts JSONB=i->'execution'->'failure'; report JSONB=i->'report'; value JSONB; ordinal BIGINT; field TEXT;
 refusal JSONB=i->'execution'->'failure'->'refusal';
 extra_facts TEXT[]=CASE WHEN i->'version'='2'::jsonb THEN ARRAY['refusal'] ELSE ARRAY[]::TEXT[] END;
 extra_decision TEXT[]=CASE WHEN i->'version'='2'::jsonb THEN ARRAY['code'] ELSE ARRAY[]::TEXT[] END;
BEGIN
 IF i->'version' IS DISTINCT FROM d->'version' THEN RAISE EXCEPTION 'mutation terminal document versions differ'; END IF;
 IF NOT openwatch_mutation_object(i,ARRAY['version','action_id','operation_id','request_id','host_id','job_id','claim_id','lease_token','entry_id','kind','rule_id','target_txn_id','source','bounds','origin','execution','report','completed_ns'])
  OR NOT openwatch_mutation_object(i->'source',ARRAY['source_commit','source_pin','engine_pin','engine_version','engine_module_sum','variant','catalog_sha256'])
  OR NOT openwatch_mutation_object(i->'bounds',ARRAY['start_ns','preentry_ns','work_ns','end_ns'])
  OR NOT openwatch_mutation_object(i->'execution',ARRAY['result_state','native_bytes','native_sha256','failure','completed_at'],ARRAY['apply','rollback'])
  OR NOT openwatch_mutation_object(facts,ARRAY['engine_captured','engine_present','outer_present','protocol_failure','not_recorded','canceled','timed_out','primary_reason','codes'],extra_facts)
  OR NOT openwatch_mutation_object(report,ARRAY['commands','settlements','remote_complete','recording_complete'])
  OR NOT openwatch_mutation_object(d,ARRAY['version','input_sha256','disposition','reason','origin_disposition','request_before','request_after','queue_status','project_current','clear_hold','effects'],extra_decision)
  OR NOT openwatch_mutation_object(r.effects,ARRAY['journal_ids','current_txn_ids','audit_ids','feed_ids','recipient_ids','signal_kind','signal_payload'])
 THEN RAISE EXCEPTION 'invalid closed mutation terminal document'; END IF;
 -- A version 2 refusal: a stable code from the closed set, its fixed message,
 -- and a decision that says the operation did not start and was unavailable.
 IF (facts ? 'refusal') IS DISTINCT FROM (d ? 'code') OR facts ? 'refusal' AND NOT COALESCE(
   openwatch_mutation_object(refusal,ARRAY['code','message'])
   AND jsonb_typeof(refusal->'code')='string' AND jsonb_typeof(refusal->'message')='string'
   AND jsonb_typeof(d->'code')='string' AND d->>'code'=refusal->>'code'
   AND refusal->>'code'=ANY(openwatch_mutation_refusal_codes())
   AND octet_length(refusal->>'message') BETWEEN 1 AND 512
   AND refusal->>'message' !~ '[[:cntrl:]]' AND strpos(refusal->>'message',chr(65533))=0
   AND d->>'disposition'='not_started' AND d->>'reason'='unavailable'
   AND facts->>'primary_reason'='unavailable' AND r.entry_id IS NULL,false)
 THEN RAISE EXCEPTION 'mutation refusal differs from terminal decision'; END IF;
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

-- A rollback that refused before any host contact may be attempted again
-- (system-kensa-evidence-key C-06). Each handle keeps a sequence of attempts.
-- A new attempt is allowed only when every earlier attempt for the handle
-- ended not_started with no entry, so none of them can have reached the host.
-- An apply is still attempted once per request.
ALTER TABLE mutation_actions ADD COLUMN attempt INTEGER NOT NULL DEFAULT 1 CHECK (attempt >= 1);
ALTER TABLE mutation_actions ADD CONSTRAINT mutation_apply_single_attempt CHECK (kind='rollback' OR attempt=1);
DROP INDEX mutation_rollback_once;
CREATE UNIQUE INDEX mutation_rollback_once ON mutation_actions(request_id,target_txn_id,attempt) WHERE kind='rollback';

-- +goose StatementBegin
CREATE FUNCTION openwatch_mutation_attempt_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.kind<>'rollback' THEN RETURN NEW; END IF;
 IF NEW.attempt IS DISTINCT FROM 1+COALESCE((SELECT max(p.attempt) FROM mutation_actions p
   WHERE p.request_id=NEW.request_id AND p.kind='rollback' AND p.target_txn_id=NEW.target_txn_id),0)
 THEN RAISE EXCEPTION 'rollback attempt is out of sequence'; END IF;
 IF EXISTS(SELECT 1 FROM mutation_actions p LEFT JOIN mutation_receipts r ON r.action_id=p.id
   WHERE p.request_id=NEW.request_id AND p.kind='rollback' AND p.target_txn_id=NEW.target_txn_id
     AND NOT COALESCE(r.decision='not_started' AND r.entry_id IS NULL,false))
 THEN RAISE EXCEPTION 'rollback can be attempted again only after attempts that did not start'; END IF;
 RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER mutation_attempt_write BEFORE INSERT ON mutation_actions FOR EACH ROW EXECUTE FUNCTION openwatch_mutation_attempt_guard();

-- +goose Down
-- A stored version 2 receipt would no longer parse under 0078's functions, and
-- the deferred atomic guard re-parses a receipt's input whenever its job_queue
-- row is updated, so those updates would start failing. Down therefore
-- refuses while any version 2 receipt exists. It never drops or rewrites one.
-- +goose StatementBegin
DO $$ BEGIN
 IF EXISTS(SELECT 1 FROM mutation_receipts
   WHERE openwatch_mutation_document(input_bytes,'OW-MUTATION-INPUT/v1')->'version'<>'1'::jsonb
      OR openwatch_mutation_document(decision_bytes,'OW-MUTATION-DECISION/v1')->'version'<>'1'::jsonb) THEN
  RAISE EXCEPTION 'cannot downgrade: version 2 mutation receipts exist; they are retained evidence and 0078 cannot read them';
 END IF;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION openwatch_mutation_document(raw BYTEA, prefix TEXT) RETURNS JSONB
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
CREATE OR REPLACE FUNCTION openwatch_mutation_validate_input(r mutation_receipts, i JSONB, d JSONB, a mutation_actions) RETURNS VOID LANGUAGE plpgsql AS $$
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

-- Restoring the one-rollback-per-handle index needs every handle to hold one
-- attempt. Down refuses while a later attempt exists; it never removes one.
-- +goose StatementBegin
DO $$ BEGIN
 IF EXISTS(SELECT 1 FROM mutation_actions WHERE attempt>1) THEN
  RAISE EXCEPTION 'cannot downgrade: repeated rollback attempts exist; they are retained evidence and 0078 allows one per handle';
 END IF;
END $$;
-- +goose StatementEnd
DROP TRIGGER mutation_attempt_write ON mutation_actions;
DROP FUNCTION openwatch_mutation_attempt_guard();
DROP INDEX mutation_rollback_once;
CREATE UNIQUE INDEX mutation_rollback_once ON mutation_actions(request_id,target_txn_id) WHERE kind='rollback';
ALTER TABLE mutation_actions DROP CONSTRAINT mutation_apply_single_attempt;
ALTER TABLE mutation_actions DROP COLUMN attempt;

DROP FUNCTION openwatch_mutation_refusal_codes();
