-- +goose Up
-- +goose StatementBegin
CREATE FUNCTION openwatch_observation_state_valid(document JSONB) RETURNS boolean
LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE field JSONB;
BEGIN
 IF NOT COALESCE(jsonb_typeof(document)='object' AND document->>'version'='1'
  AND jsonb_typeof(document->'fields')='object',false) THEN RETURN false; END IF;
 FOR field IN SELECT value FROM jsonb_each(document->'fields') LOOP
  IF NOT COALESCE(jsonb_typeof(field)='object'
   AND jsonb_typeof(field->'generation')='number'
   AND field->>'generation' ~ '^[0-9]+$',false) THEN RETURN false; END IF;
  IF (field->>'generation')::numeric > 9223372036854775807 THEN RETURN false; END IF;
 END LOOP;
 RETURN true;
END $$;
-- +goose StatementEnd

CREATE TABLE host_observation_heads (
 host_id UUID PRIMARY KEY REFERENCES hosts(id) ON DELETE RESTRICT,
 generation BIGINT NOT NULL CHECK (generation > 0)
);
-- +goose StatementBegin
CREATE FUNCTION openwatch_observation_head_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP IN ('DELETE','TRUNCATE') THEN RAISE EXCEPTION 'observation ordering is retained'; END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.generation<>1 THEN RAISE EXCEPTION 'observation generation must start at one'; END IF;
 ELSE
  IF NEW.host_id<>OLD.host_id OR OLD.generation=9223372036854775807 OR NEW.generation<>OLD.generation+1 THEN
   RAISE EXCEPTION 'observation generation cannot reset or skip';
  END IF;
 END IF;
 IF NOT COALESCE(openwatch_sudo_has_guard(NEW.host_id,true),false) THEN RAISE EXCEPTION 'observation head needs early guard'; END IF;
 RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER observation_head_write BEFORE INSERT OR UPDATE OR DELETE ON host_observation_heads FOR EACH ROW EXECUTE FUNCTION openwatch_observation_head_guard();
CREATE TRIGGER observation_head_truncate BEFORE TRUNCATE ON host_observation_heads EXECUTE FUNCTION openwatch_observation_head_guard();

ALTER TABLE host_liveness ADD COLUMN observation_state JSONB NOT NULL DEFAULT '{"version":1,"fields":{}}' CHECK (openwatch_observation_state_valid(observation_state));
ALTER TABLE host_system_info ADD COLUMN observation_state JSONB NOT NULL DEFAULT '{"version":1,"fields":{}}' CHECK (openwatch_observation_state_valid(observation_state));
ALTER TABLE host_intelligence_state ADD COLUMN observation_state JSONB NOT NULL DEFAULT '{"version":1,"fields":{}}' CHECK (openwatch_observation_state_valid(observation_state));
ALTER TABLE host_connection_profile ADD COLUMN observation_state JSONB NOT NULL DEFAULT '{"version":1,"fields":{}}' CHECK (openwatch_observation_state_valid(observation_state));
ALTER TABLE host_liveness
 ADD COLUMN privilege_evaluation TEXT NOT NULL DEFAULT 'unknown' CHECK(privilege_evaluation IN ('unknown','evaluated','not_evaluated')),
 ADD COLUMN privilege_reason TEXT,
 ADD COLUMN privilege_attempt_at TIMESTAMPTZ,
 ADD COLUMN privilege_observed_at TIMESTAMPTZ,
 ADD COLUMN privilege_value BOOLEAN,
 ADD CONSTRAINT privilege_value_time CHECK ((privilege_value IS NULL)=(privilege_observed_at IS NULL)),
 ADD CONSTRAINT privilege_refusal_reason CHECK(privilege_evaluation<>'not_evaluated' OR (privilege_reason IS NOT NULL AND privilege_reason<>''));
ALTER TABLE host_monitoring_history
 ADD COLUMN operation_id UUID UNIQUE,
 ADD COLUMN observation_generation BIGINT NOT NULL DEFAULT 0 CHECK(observation_generation>=0),
 ADD COLUMN observation_origin JSONB,
 ADD COLUMN observation_disposition TEXT NOT NULL DEFAULT 'unknown' CHECK(observation_disposition IN ('unknown','applied','superseded','stale_origin')),
 ADD COLUMN privilege_evaluation TEXT NOT NULL DEFAULT 'unknown' CHECK(privilege_evaluation IN ('unknown','evaluated','not_evaluated')),
 ADD COLUMN privilege_reason TEXT,
 ADD CONSTRAINT history_origin_object CHECK(observation_origin IS NULL OR jsonb_typeof(observation_origin)='object');

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
 IF EXISTS(SELECT 1 FROM host_observation_heads)
 OR EXISTS(SELECT 1 FROM host_system_info WHERE observation_state->'fields'<>'{}'::jsonb)
 OR EXISTS(SELECT 1 FROM host_intelligence_state WHERE observation_state->'fields'<>'{}'::jsonb)
 OR EXISTS(SELECT 1 FROM host_connection_profile WHERE observation_state->'fields'<>'{}'::jsonb)
 OR EXISTS(SELECT 1 FROM host_liveness WHERE observation_state->'fields'<>'{}'::jsonb OR privilege_evaluation<>'unknown' OR privilege_observed_at IS NOT NULL)
 OR EXISTS(SELECT 1 FROM host_monitoring_history WHERE operation_id IS NOT NULL OR observation_generation>0 OR observation_origin IS NOT NULL)
 THEN RAISE EXCEPTION 'cannot discard retained observation ordering or provenance'; END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE host_monitoring_history DROP COLUMN operation_id, DROP COLUMN observation_generation, DROP COLUMN observation_origin, DROP COLUMN observation_disposition, DROP COLUMN privilege_evaluation, DROP COLUMN privilege_reason;
ALTER TABLE host_liveness DROP COLUMN observation_state, DROP COLUMN privilege_evaluation, DROP COLUMN privilege_reason, DROP COLUMN privilege_attempt_at, DROP COLUMN privilege_observed_at, DROP COLUMN privilege_value;
ALTER TABLE host_system_info DROP COLUMN observation_state;
ALTER TABLE host_intelligence_state DROP COLUMN observation_state;
ALTER TABLE host_connection_profile DROP COLUMN observation_state;
DROP TABLE host_observation_heads;
DROP FUNCTION openwatch_observation_head_guard();
DROP FUNCTION openwatch_observation_state_valid(JSONB);
