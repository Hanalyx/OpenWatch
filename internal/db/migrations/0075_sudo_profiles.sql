-- Durable sudo policy evidence. Production issuance remains disabled.
-- +goose Up

CREATE TABLE credprotect_sudo_host_policy (
 id UUID PRIMARY KEY, host_id UUID NOT NULL UNIQUE, epoch BIGINT NOT NULL CHECK(epoch>0),
 projection JSONB NOT NULL CHECK(jsonb_typeof(projection)='object'), last_event_id UUID,
 created_at TIMESTAMPTZ NOT NULL
);
CREATE TABLE credprotect_sudo_account_gates (
 id UUID PRIMARY KEY, host_policy_id UUID NOT NULL REFERENCES credprotect_sudo_host_policy(id),
 root_id UUID NOT NULL REFERENCES credprotect_identities(id), epoch BIGINT NOT NULL CHECK(epoch>0),
 last_event_id UUID, created_at TIMESTAMPTZ NOT NULL, UNIQUE(host_policy_id,root_id)
);
CREATE TABLE credprotect_sudo_challenges (
 id UUID PRIMARY KEY, source_id TEXT NOT NULL CHECK(source_id<>''), source_version TEXT NOT NULL CHECK(source_version<>''),
 source_manifest_digest BYTEA NOT NULL CHECK(octet_length(source_manifest_digest)=32),
 actor_id UUID NOT NULL, action_id UUID NOT NULL, basis TEXT NOT NULL CHECK(btrim(basis)<>''),
 requested_family_id UUID, family_id UUID NOT NULL, prior_profile_id UUID,
 account_snapshot JSONB NOT NULL CHECK(jsonb_typeof(account_snapshot)='object'),
 descriptor JSONB NOT NULL CHECK(jsonb_typeof(descriptor)='object'),
 gate_id UUID NOT NULL REFERENCES credprotect_sudo_account_gates(id),
 account_epoch BIGINT NOT NULL CHECK(account_epoch>0),
 policy_id UUID NOT NULL REFERENCES credprotect_sudo_host_policy(id),
 policy_epoch BIGINT NOT NULL CHECK(policy_epoch>0),
 started_at TIMESTAMPTZ NOT NULL, not_after TIMESTAMPTZ NOT NULL CHECK(not_after>started_at),
 UNIQUE(actor_id,action_id)
);
CREATE TABLE credprotect_sudo_evidence (
 id UUID PRIMARY KEY, challenge_id UUID NOT NULL UNIQUE REFERENCES credprotect_sudo_challenges(id),
 source_id TEXT NOT NULL, source_version TEXT NOT NULL,
 source_manifest_digest BYTEA NOT NULL CHECK(octet_length(source_manifest_digest)=32),
 artifact_digest BYTEA NOT NULL CHECK(octet_length(artifact_digest)=32),
 proof_digest BYTEA NOT NULL CHECK(octet_length(proof_digest)=32),
 verified_proof BYTEA NOT NULL CHECK(octet_length(verified_proof)>0),
 claims JSONB NOT NULL CHECK(jsonb_typeof(claims)='object'),
 CHECK(proof_digest=sha256(verified_proof)),
 validated_at TIMESTAMPTZ NOT NULL, expires_at TIMESTAMPTZ NOT NULL CHECK(expires_at>validated_at)
);
CREATE TABLE credprotect_sudo_profiles (
 id UUID PRIMARY KEY, family_id UUID NOT NULL, revision BIGINT NOT NULL CHECK(revision>0),
 prior_profile_id UUID UNIQUE REFERENCES credprotect_sudo_profiles(id),
 evidence_id UUID NOT NULL UNIQUE REFERENCES credprotect_sudo_evidence(id),
 gate_id UUID NOT NULL REFERENCES credprotect_sudo_account_gates(id),
 policy_id UUID NOT NULL REFERENCES credprotect_sudo_host_policy(id),
 account_epoch BIGINT NOT NULL CHECK(account_epoch>0), policy_epoch BIGINT NOT NULL CHECK(policy_epoch>0),
 host_revision BIGINT NOT NULL CHECK(host_revision>0), exact_login TEXT NOT NULL CHECK(btrim(exact_login)<>''),
 format TEXT NOT NULL CHECK(format='openwatch/sudo-invocation/v1'),
 invocation_digest BYTEA NOT NULL CHECK(octet_length(invocation_digest)=32),
 purpose TEXT NOT NULL CHECK(purpose IN ('command','verify')), target TEXT NOT NULL CHECK(target='root'),
 mode TEXT NOT NULL CHECK(mode='password'), expires_at TIMESTAMPTZ NOT NULL, created_at TIMESTAMPTZ NOT NULL,
 UNIQUE(family_id,revision), CHECK((revision=1)=(prior_profile_id IS NULL))
);
ALTER TABLE credprotect_sudo_challenges ADD FOREIGN KEY(prior_profile_id) REFERENCES credprotect_sudo_profiles(id);
CREATE TABLE credprotect_sudo_submission_bindings (
 submission_id UUID PRIMARY KEY REFERENCES credprotect_submissions(id),
 profile_id UUID NOT NULL REFERENCES credprotect_sudo_profiles(id),
 evidence_id UUID NOT NULL REFERENCES credprotect_sudo_evidence(id),
 gate_id UUID NOT NULL REFERENCES credprotect_sudo_account_gates(id),
 policy_id UUID NOT NULL REFERENCES credprotect_sudo_host_policy(id),
 revision BIGINT NOT NULL CHECK(revision>0), account_epoch BIGINT NOT NULL CHECK(account_epoch>0),
 policy_epoch BIGINT NOT NULL CHECK(policy_epoch>0), host_revision BIGINT NOT NULL CHECK(host_revision>0),
 exact_login TEXT NOT NULL, format TEXT NOT NULL, invocation_digest BYTEA NOT NULL CHECK(octet_length(invocation_digest)=32),
 purpose TEXT NOT NULL, target TEXT NOT NULL, mode TEXT NOT NULL, expires_at TIMESTAMPTZ NOT NULL
);
CREATE TABLE credprotect_sudo_revocations (
 id UUID PRIMARY KEY, gate_id UUID NOT NULL REFERENCES credprotect_sudo_account_gates(id),
 evidence_id UUID NOT NULL REFERENCES credprotect_sudo_evidence(id),
 from_epoch BIGINT NOT NULL CHECK(from_epoch>0), to_epoch BIGINT NOT NULL CHECK(to_epoch>from_epoch),
 source_submission_id UUID UNIQUE REFERENCES credprotect_submissions(id),
 actor_id UUID, action_id UUID, basis TEXT, created_at TIMESTAMPTZ NOT NULL,
 UNIQUE(gate_id,to_epoch), UNIQUE(actor_id,action_id),
 CHECK((source_submission_id IS NOT NULL AND actor_id IS NULL AND action_id IS NULL AND basis IS NULL)
 OR (source_submission_id IS NULL AND actor_id IS NOT NULL AND action_id IS NOT NULL AND basis IS NOT NULL AND btrim(basis)<>''))
);
CREATE TABLE credprotect_sudo_policy_events (
 id UUID PRIMARY KEY, policy_id UUID NOT NULL REFERENCES credprotect_sudo_host_policy(id),
 source_table TEXT NOT NULL CHECK(source_table IN ('hosts','host_system_info','host_intelligence_state','host_connection_profile')),
 source_key UUID NOT NULL, operation TEXT NOT NULL CHECK(operation IN ('INSERT','UPDATE','DELETE','reboot')),
 old_projection JSONB NOT NULL CHECK(jsonb_typeof(old_projection)='object'),
 new_projection JSONB NOT NULL CHECK(jsonb_typeof(new_projection)='object'),
 from_epoch BIGINT NOT NULL CHECK(from_epoch>0), to_epoch BIGINT NOT NULL CHECK(to_epoch>from_epoch),
 created_at TIMESTAMPTZ NOT NULL, UNIQUE(policy_id,to_epoch)
);
ALTER TABLE credprotect_sudo_host_policy ADD FOREIGN KEY(last_event_id) REFERENCES credprotect_sudo_policy_events(id);
ALTER TABLE credprotect_sudo_account_gates ADD FOREIGN KEY(last_event_id) REFERENCES credprotect_sudo_revocations(id);

-- +goose StatementBegin
CREATE FUNCTION openwatch_sudo_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'retained sudo state is immutable'; END $$;
-- +goose StatementEnd

CREATE TRIGGER sudo_no_delete BEFORE DELETE ON credprotect_sudo_host_policy FOR EACH STATEMENT EXECUTE FUNCTION openwatch_sudo_immutable();

CREATE TRIGGER sudo_no_truncate BEFORE TRUNCATE ON credprotect_sudo_host_policy EXECUTE FUNCTION openwatch_sudo_immutable();

CREATE TRIGGER sudo_no_delete BEFORE DELETE ON credprotect_sudo_account_gates FOR EACH STATEMENT EXECUTE FUNCTION openwatch_sudo_immutable();

CREATE TRIGGER sudo_no_truncate BEFORE TRUNCATE ON credprotect_sudo_account_gates EXECUTE FUNCTION openwatch_sudo_immutable();

CREATE TRIGGER sudo_no_delete BEFORE DELETE ON credprotect_sudo_challenges FOR EACH STATEMENT EXECUTE FUNCTION openwatch_sudo_immutable();

CREATE TRIGGER sudo_no_truncate BEFORE TRUNCATE ON credprotect_sudo_challenges EXECUTE FUNCTION openwatch_sudo_immutable();

CREATE TRIGGER sudo_no_update BEFORE UPDATE ON credprotect_sudo_challenges FOR EACH ROW EXECUTE FUNCTION openwatch_sudo_immutable();

CREATE TRIGGER sudo_no_delete BEFORE DELETE ON credprotect_sudo_evidence FOR EACH STATEMENT EXECUTE FUNCTION openwatch_sudo_immutable();

CREATE TRIGGER sudo_no_truncate BEFORE TRUNCATE ON credprotect_sudo_evidence EXECUTE FUNCTION openwatch_sudo_immutable();

CREATE TRIGGER sudo_no_update BEFORE UPDATE ON credprotect_sudo_evidence FOR EACH ROW EXECUTE FUNCTION openwatch_sudo_immutable();

CREATE TRIGGER sudo_no_delete BEFORE DELETE ON credprotect_sudo_profiles FOR EACH STATEMENT EXECUTE FUNCTION openwatch_sudo_immutable();

CREATE TRIGGER sudo_no_truncate BEFORE TRUNCATE ON credprotect_sudo_profiles EXECUTE FUNCTION openwatch_sudo_immutable();

CREATE TRIGGER sudo_no_update BEFORE UPDATE ON credprotect_sudo_profiles FOR EACH ROW EXECUTE FUNCTION openwatch_sudo_immutable();

CREATE TRIGGER sudo_no_delete BEFORE DELETE ON credprotect_sudo_submission_bindings FOR EACH STATEMENT EXECUTE FUNCTION openwatch_sudo_immutable();

CREATE TRIGGER sudo_no_truncate BEFORE TRUNCATE ON credprotect_sudo_submission_bindings EXECUTE FUNCTION openwatch_sudo_immutable();

CREATE TRIGGER sudo_no_update BEFORE UPDATE ON credprotect_sudo_submission_bindings FOR EACH ROW EXECUTE FUNCTION openwatch_sudo_immutable();

CREATE TRIGGER sudo_no_delete BEFORE DELETE ON credprotect_sudo_revocations FOR EACH STATEMENT EXECUTE FUNCTION openwatch_sudo_immutable();

CREATE TRIGGER sudo_no_truncate BEFORE TRUNCATE ON credprotect_sudo_revocations EXECUTE FUNCTION openwatch_sudo_immutable();

CREATE TRIGGER sudo_no_update BEFORE UPDATE ON credprotect_sudo_revocations FOR EACH ROW EXECUTE FUNCTION openwatch_sudo_immutable();

CREATE TRIGGER sudo_no_delete BEFORE DELETE ON credprotect_sudo_policy_events FOR EACH STATEMENT EXECUTE FUNCTION openwatch_sudo_immutable();

CREATE TRIGGER sudo_no_truncate BEFORE TRUNCATE ON credprotect_sudo_policy_events EXECUTE FUNCTION openwatch_sudo_immutable();

CREATE TRIGGER sudo_no_update BEFORE UPDATE ON credprotect_sudo_policy_events FOR EACH ROW EXECUTE FUNCTION openwatch_sudo_immutable();

-- +goose StatementBegin
CREATE FUNCTION openwatch_sudo_policy_key(h UUID) RETURNS integer LANGUAGE sql IMMUTABLE STRICT AS $$
 SELECT (hashtextextended('ow-sudo-policy:'||h::text,0)&2147483647)::integer
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION openwatch_sudo_has_guard(h UUID, exclusive_only boolean) RETURNS boolean LANGUAGE sql STABLE AS $$
 SELECT current_setting('openwatch.sudo_host',true)=h::text AND EXISTS (
 SELECT 1 FROM pg_locks WHERE locktype='advisory' AND pid=pg_backend_pid() AND granted
 AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
 AND classid=1464882000::oid AND objid=openwatch_sudo_policy_key(h)::oid AND objsubid=2
 AND (mode='ExclusiveLock' OR (NOT exclusive_only AND mode='ShareLock')))
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION openwatch_sudo_policy_guard(h UUID, exclusive_mode boolean) RETURNS void LANGUAGE plpgsql AS $$
DECLARE prior TEXT;
BEGIN
 prior:=current_setting('openwatch.sudo_host',true);
 IF prior IS NOT NULL AND prior<>'' AND prior<>h::text THEN RAISE EXCEPTION 'one host per sudo transaction'; END IF;
 IF openwatch_sudo_has_guard(h,true) THEN RETURN; END IF;
 IF exclusive_mode AND openwatch_sudo_has_guard(h,false) THEN RAISE EXCEPTION 'sudo guard upgrade refused'; END IF;
 IF exclusive_mode THEN PERFORM pg_advisory_xact_lock(1464882000,openwatch_sudo_policy_key(h));
 ELSE PERFORM pg_advisory_xact_lock_shared(1464882000,openwatch_sudo_policy_key(h)); END IF;
 PERFORM set_config('openwatch.sudo_host',h::text,true);
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION openwatch_sudo_groups(v JSONB) RETURNS JSONB LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE k TEXT; a JSONB; r JSONB:='{}';
BEGIN
 IF jsonb_typeof(v)<>'object' THEN RETURN NULL; END IF;
 FOR k,a IN SELECT * FROM jsonb_each(v) LOOP
  IF jsonb_typeof(a)<>'array' OR EXISTS(SELECT 1 FROM jsonb_array_elements(a) x WHERE jsonb_typeof(x)<>'string') THEN RETURN NULL; END IF;
  r:=r||jsonb_build_object(k,COALESCE((SELECT jsonb_agg(x ORDER BY x) FROM (SELECT DISTINCT value x FROM jsonb_array_elements(a)) q),'[]'::jsonb));
 END LOOP;
 RETURN r;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION openwatch_sudo_policy_branch(kind TEXT, r JSONB) RETURNS JSONB LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE result JSONB:='{}'; fresh JSONB:=r->'category_freshness'; cat TEXT; val JSONB; cols TEXT[]; col TEXT;
BEGIN
 IF kind='hosts' THEN
  FOREACH col IN ARRAY ARRAY['os_family','os_version','architecture','platform_identifier'] LOOP
   result:=result||jsonb_build_object(col,CASE WHEN r->>col<>'' THEN r->col ELSE 'null'::jsonb END);
  END LOOP;
 ELSIF kind='host_connection_profile' THEN
  result:=jsonb_build_object('sudo_mode',CASE WHEN r->>'sudo_mode' IN ('root','nopasswd','password') THEN r->'sudo_mode' ELSE 'null'::jsonb END);
 ELSIF kind='host_intelligence_state' THEN
  FOREACH cat IN ARRAY ARRAY['users','groups','packages','services','kernel_release','config_hashes'] LOOP
   val:=NULL;
   IF fresh->cat->>'status'='ok' THEN
    val:=r->'snapshot'->cat;
    IF cat='kernel_release' THEN
     IF jsonb_typeof(val) IS DISTINCT FROM 'string' OR val='""'::jsonb THEN val:=NULL; END IF;
    ELSE
     val:=COALESCE(val,'{}'::jsonb);
     IF jsonb_typeof(val)<>'object' THEN val:=NULL;
     ELSIF cat='groups' THEN val:=openwatch_sudo_groups(val);
     ELSIF cat IN ('packages','services','config_hashes') THEN
      IF EXISTS(SELECT 1 FROM jsonb_each(val) x WHERE jsonb_typeof(x.value)<>'string') THEN val:=NULL; END IF;
     ELSIF cat='users' THEN
      IF EXISTS(SELECT 1 FROM jsonb_each(val) x WHERE jsonb_typeof(x.value)<>'object' OR jsonb_typeof(x.value->'uid') IS DISTINCT FROM 'number' OR jsonb_typeof(x.value->'locked') IS DISTINCT FROM 'boolean') THEN val:=NULL; END IF;
     END IF;
    END IF;
   END IF;
   result:=result||jsonb_build_object(cat,val);
  END LOOP;
 ELSIF kind='host_system_info' THEN
  FOREACH cat IN ARRAY ARRAY['os_release','uname','hostname','fqdn','selinux','apparmor'] LOOP
   val:=NULL;
   IF fresh->cat->>'status'='ok' THEN
    cols:=CASE cat WHEN 'os_release' THEN ARRAY['os_name','os_version','os_version_full','os_id','os_id_like','os_pretty_name','platform_identifier','os_family']
     WHEN 'uname' THEN ARRAY['kernel_name','kernel_release','kernel_version','architecture']
     WHEN 'selinux' THEN ARRAY['selinux_status'] WHEN 'apparmor' THEN ARRAY['apparmor_enabled'] ELSE ARRAY[cat] END;
    val:='{}';
    FOREACH col IN ARRAY cols LOOP val:=val||jsonb_build_object(col,CASE WHEN r->col='""'::jsonb THEN 'null'::jsonb ELSE r->col END); END LOOP;
    IF jsonb_strip_nulls(val)='{}'::jsonb THEN val:=NULL; END IF;
   END IF;
   result:=result||jsonb_build_object(cat,val);
  END LOOP;
 ELSE RAISE EXCEPTION 'unknown policy branch'; END IF;
 RETURN result;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION openwatch_sudo_projection(h UUID) RETURNS JSONB LANGUAGE sql STABLE AS $$
 SELECT jsonb_build_object(
 'hosts',openwatch_sudo_policy_branch('hosts',(SELECT to_jsonb(x) FROM hosts x WHERE id=h)),
 'host_system_info',openwatch_sudo_policy_branch('host_system_info',(SELECT to_jsonb(x) FROM host_system_info x WHERE host_id=h)),
 'host_intelligence_state',openwatch_sudo_policy_branch('host_intelligence_state',(SELECT to_jsonb(x) FROM host_intelligence_state x WHERE host_id=h)),
 'host_connection_profile',openwatch_sudo_policy_branch('host_connection_profile',(SELECT to_jsonb(x) FROM host_connection_profile x WHERE host_id=h)))
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION openwatch_sudo_coord_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_TABLE_NAME='credprotect_sudo_host_policy' THEN
  IF TG_OP='INSERT' THEN
   PERFORM 1 FROM hosts WHERE id=NEW.host_id FOR UPDATE;
   IF NOT FOUND THEN RAISE EXCEPTION 'initial policy host missing'; END IF;
   IF NEW.epoch<>1 OR NEW.last_event_id IS NOT NULL OR NOT COALESCE(openwatch_sudo_has_guard(NEW.host_id,true),false)
    OR NEW.projection IS DISTINCT FROM openwatch_sudo_projection(NEW.host_id) THEN RAISE EXCEPTION 'invalid initial policy projection'; END IF;
  ELSIF ROW(NEW.id,NEW.host_id,NEW.created_at) IS DISTINCT FROM ROW(OLD.id,OLD.host_id,OLD.created_at)
   OR OLD.epoch=9223372036854775807 OR NEW.epoch<>OLD.epoch+1
   OR NOT EXISTS(SELECT 1 FROM credprotect_sudo_policy_events e WHERE e.id=NEW.last_event_id AND e.policy_id=OLD.id
     AND e.from_epoch=OLD.epoch AND e.to_epoch=NEW.epoch AND e.old_projection=OLD.projection AND e.new_projection=NEW.projection)
  THEN RAISE EXCEPTION 'policy changes require linked events'; END IF;
 ELSE
  IF TG_OP='INSERT' THEN
   IF NEW.epoch<>1 OR NEW.last_event_id IS NOT NULL OR NOT EXISTS(SELECT 1 FROM credprotect_identities WHERE id=NEW.root_id AND scope='unconfirmed') THEN RAISE EXCEPTION 'invalid initial account gate'; END IF;
  ELSIF ROW(NEW.id,NEW.host_policy_id,NEW.root_id,NEW.created_at) IS DISTINCT FROM ROW(OLD.id,OLD.host_policy_id,OLD.root_id,OLD.created_at)
   OR OLD.epoch=9223372036854775807 OR NEW.epoch<>OLD.epoch+1
   OR NOT EXISTS(SELECT 1 FROM credprotect_sudo_revocations e WHERE e.id=NEW.last_event_id AND e.gate_id=OLD.id AND e.from_epoch=OLD.epoch AND e.to_epoch=NEW.epoch)
  THEN RAISE EXCEPTION 'gate changes require linked events'; END IF;
 END IF;
 RETURN NEW;
END $$;
-- +goose StatementEnd

CREATE TRIGGER sudo_coord_guard BEFORE INSERT OR UPDATE ON credprotect_sudo_host_policy FOR EACH ROW EXECUTE FUNCTION openwatch_sudo_coord_guard();

CREATE TRIGGER sudo_coord_guard BEFORE INSERT OR UPDATE ON credprotect_sudo_account_gates FOR EACH ROW EXECUTE FUNCTION openwatch_sudo_coord_guard();

-- +goose StatementBegin
CREATE FUNCTION openwatch_sudo_begin_policy_write(h UUID) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
 PERFORM openwatch_sudo_policy_guard(h,true);
 PERFORM 1 FROM hosts WHERE id=h FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'policy host missing'; END IF;
 INSERT INTO credprotect_sudo_host_policy(id,host_id,epoch,projection,created_at)
 VALUES(gen_random_uuid(),h,1,openwatch_sudo_projection(h),clock_timestamp()) ON CONFLICT(host_id) DO NOTHING;
 PERFORM 1 FROM credprotect_sudo_host_policy WHERE host_id=h FOR UPDATE;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION openwatch_sudo_source_before() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE h UUID; before_branch JSONB; after_branch JSONB;
BEGIN
 h:=CASE WHEN TG_TABLE_NAME='hosts' THEN (to_jsonb(OLD)->>'id')::uuid WHEN TG_OP='INSERT' THEN (to_jsonb(NEW)->>'host_id')::uuid ELSE (to_jsonb(OLD)->>'host_id')::uuid END;
 IF TG_OP='INSERT' THEN
  PERFORM openwatch_sudo_begin_policy_write(h);
  IF EXISTS(SELECT 1 FROM hosts WHERE id=h AND deleted_at IS NOT NULL) THEN RAISE EXCEPTION 'deleted policy host'; END IF;
  RETURN NEW;
 END IF;
 IF TG_TABLE_NAME<>'hosts' AND TG_OP='UPDATE' AND to_jsonb(NEW)->>'host_id'<>to_jsonb(OLD)->>'host_id' THEN RAISE EXCEPTION 'policy host moves refused'; END IF;
 before_branch:=openwatch_sudo_policy_branch(TG_TABLE_NAME,to_jsonb(OLD));
 after_branch:=openwatch_sudo_policy_branch(TG_TABLE_NAME,CASE WHEN TG_OP='DELETE' THEN NULL ELSE to_jsonb(NEW) END);
 IF TG_OP='DELETE' OR before_branch IS DISTINCT FROM after_branch
 OR (TG_TABLE_NAME='host_intelligence_state' AND to_jsonb(OLD)->'category_freshness'->'uptime'->>'status'='ok'
  AND to_jsonb(NEW)->'category_freshness'->'uptime'->>'status'='ok' AND COALESCE((to_jsonb(NEW)->'snapshot'->>'uptime_seconds')::bigint,0) < COALESCE((to_jsonb(OLD)->'snapshot'->>'uptime_seconds')::bigint,0)) THEN
  IF NOT COALESCE(openwatch_sudo_has_guard(h,true),false) THEN RAISE EXCEPTION 'policy write needs early exclusive guard'; END IF;
 END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION openwatch_sudo_policy_event_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE p credprotect_sudo_host_policy;
BEGIN
 SELECT * INTO STRICT p FROM credprotect_sudo_host_policy WHERE id=NEW.policy_id FOR UPDATE;
 IF pg_trigger_depth()<2 OR NOT COALESCE(openwatch_sudo_has_guard(p.host_id,true),false)
 OR NEW.source_key<>p.host_id OR NEW.from_epoch<>p.epoch OR p.epoch=9223372036854775807 OR NEW.to_epoch<>p.epoch+1
 OR NEW.old_projection<>p.projection OR (NEW.new_projection=NEW.old_projection AND NEW.operation NOT IN ('reboot','DELETE')) THEN RAISE EXCEPTION 'invalid policy event'; END IF;
 RETURN NEW;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION openwatch_sudo_policy_event_apply() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 UPDATE credprotect_sudo_host_policy SET epoch=NEW.to_epoch,projection=NEW.new_projection,last_event_id=NEW.id WHERE id=NEW.policy_id;
 RETURN NEW;
END $$;
-- +goose StatementEnd

CREATE TRIGGER sudo_policy_event_guard BEFORE INSERT ON credprotect_sudo_policy_events FOR EACH ROW EXECUTE FUNCTION openwatch_sudo_policy_event_guard();
CREATE TRIGGER sudo_policy_event_apply AFTER INSERT ON credprotect_sudo_policy_events FOR EACH ROW EXECUTE FUNCTION openwatch_sudo_policy_event_apply();

-- +goose StatementBegin
CREATE FUNCTION openwatch_sudo_source_after() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE h UUID; p credprotect_sudo_host_policy; old_branch JSONB; new_branch JSONB; projection JSONB; cause TEXT:=TG_OP; reboot boolean:=false;
BEGIN
 h:=CASE WHEN TG_TABLE_NAME='hosts' THEN (to_jsonb(OLD)->>'id')::uuid WHEN TG_OP='DELETE' THEN (to_jsonb(OLD)->>'host_id')::uuid ELSE (to_jsonb(NEW)->>'host_id')::uuid END;
 old_branch:=openwatch_sudo_policy_branch(TG_TABLE_NAME,CASE WHEN TG_OP='INSERT' THEN NULL ELSE to_jsonb(OLD) END);
 new_branch:=openwatch_sudo_policy_branch(TG_TABLE_NAME,CASE WHEN TG_OP='DELETE' THEN NULL ELSE to_jsonb(NEW) END);
 IF TG_TABLE_NAME='host_intelligence_state' AND TG_OP='UPDATE' THEN
  reboot:=to_jsonb(OLD)->'category_freshness'->'uptime'->>'status'='ok' AND to_jsonb(NEW)->'category_freshness'->'uptime'->>'status'='ok'
   AND COALESCE((to_jsonb(NEW)->'snapshot'->>'uptime_seconds')::bigint,0)<COALESCE((to_jsonb(OLD)->'snapshot'->>'uptime_seconds')::bigint,0);
 END IF;
 IF old_branch IS NOT DISTINCT FROM new_branch AND NOT COALESCE(reboot,false) AND NOT(TG_TABLE_NAME='hosts' AND TG_OP='DELETE') THEN RETURN NULL; END IF;
 IF NOT COALESCE(openwatch_sudo_has_guard(h,true),false) THEN RAISE EXCEPTION 'missing policy guard'; END IF;
 SELECT * INTO STRICT p FROM credprotect_sudo_host_policy WHERE host_id=h FOR UPDATE;
 IF p.projection->TG_TABLE_NAME IS DISTINCT FROM old_branch THEN RAISE EXCEPTION 'policy OLD projection corrupt'; END IF;
 projection:=jsonb_set(p.projection,ARRAY[TG_TABLE_NAME],new_branch);
 IF reboot THEN cause:='reboot'; END IF;
 INSERT INTO credprotect_sudo_policy_events(id,policy_id,source_table,source_key,operation,old_projection,new_projection,from_epoch,to_epoch,created_at)
 VALUES(gen_random_uuid(),p.id,TG_TABLE_NAME,h,cause,p.projection,projection,p.epoch,p.epoch+1,clock_timestamp());
 RETURN NULL;
END $$;
-- +goose StatementEnd

CREATE TRIGGER sudo_entry BEFORE INSERT ON host_system_info FOR EACH ROW EXECUTE FUNCTION openwatch_sudo_source_before();

CREATE TRIGGER sudo_entry BEFORE INSERT ON host_intelligence_state FOR EACH ROW EXECUTE FUNCTION openwatch_sudo_source_before();

CREATE TRIGGER sudo_entry BEFORE INSERT ON host_connection_profile FOR EACH ROW EXECUTE FUNCTION openwatch_sudo_source_before();

CREATE TRIGGER sudo_source_guard BEFORE UPDATE OR DELETE ON hosts FOR EACH ROW EXECUTE FUNCTION openwatch_sudo_source_before();

CREATE TRIGGER sudo_source_event AFTER UPDATE OR DELETE ON hosts FOR EACH ROW EXECUTE FUNCTION openwatch_sudo_source_after();

CREATE TRIGGER sudo_source_no_truncate BEFORE TRUNCATE ON hosts EXECUTE FUNCTION openwatch_sudo_immutable();

CREATE TRIGGER sudo_source_guard BEFORE UPDATE OR DELETE ON host_system_info FOR EACH ROW EXECUTE FUNCTION openwatch_sudo_source_before();

CREATE TRIGGER sudo_source_event AFTER INSERT OR UPDATE OR DELETE ON host_system_info FOR EACH ROW EXECUTE FUNCTION openwatch_sudo_source_after();

CREATE TRIGGER sudo_source_no_truncate BEFORE TRUNCATE ON host_system_info EXECUTE FUNCTION openwatch_sudo_immutable();

CREATE TRIGGER sudo_source_guard BEFORE UPDATE OR DELETE ON host_intelligence_state FOR EACH ROW EXECUTE FUNCTION openwatch_sudo_source_before();

CREATE TRIGGER sudo_source_event AFTER INSERT OR UPDATE OR DELETE ON host_intelligence_state FOR EACH ROW EXECUTE FUNCTION openwatch_sudo_source_after();

CREATE TRIGGER sudo_source_no_truncate BEFORE TRUNCATE ON host_intelligence_state EXECUTE FUNCTION openwatch_sudo_immutable();

CREATE TRIGGER sudo_source_guard BEFORE UPDATE OR DELETE ON host_connection_profile FOR EACH ROW EXECUTE FUNCTION openwatch_sudo_source_before();

CREATE TRIGGER sudo_source_event AFTER INSERT OR UPDATE OR DELETE ON host_connection_profile FOR EACH ROW EXECUTE FUNCTION openwatch_sudo_source_after();

CREATE TRIGGER sudo_source_no_truncate BEFORE TRUNCATE ON host_connection_profile EXECUTE FUNCTION openwatch_sudo_immutable();

-- +goose StatementBegin
CREATE FUNCTION openwatch_sudo_chain_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE c credprotect_sudo_challenges; e credprotect_sudo_evidence; p credprotect_sudo_profiles; sub credprotect_submissions;
BEGIN
 IF TG_TABLE_NAME='credprotect_sudo_challenges' THEN
  IF EXISTS(SELECT 1 FROM jsonb_each(NEW.account_snapshot) x WHERE x.value='null'::jsonb
     OR (x.key IN ('host_id','credential_id','hostname','ip_address','effective_login') AND jsonb_typeof(x.value)<>'string')
     OR (x.key IN ('port','host_revision','credential_revision') AND jsonb_typeof(x.value)<>'number'))
   OR btrim(NEW.account_snapshot->>'effective_login')=''

   OR EXISTS(SELECT 1 FROM jsonb_each(NEW.descriptor) x WHERE jsonb_typeof(x.value)<>'string')
   OR NOT(NEW.account_snapshot ?& ARRAY['host_id','credential_id','hostname','ip_address','port','effective_login','host_revision','credential_revision'])
   OR NEW.account_snapshot-ARRAY['host_id','credential_id','hostname','ip_address','port','effective_login','host_revision','credential_revision']<>'{}'
   OR NOT(NEW.descriptor ?& ARRAY['format_version','digest','purpose','host_id','username','target','mode'])
   OR NEW.descriptor-ARRAY['format_version','digest','purpose','host_id','username','target','mode']<>'{}'
   OR (NEW.descriptor->>'digest') !~ '^[0-9a-f]{64}$'
   OR NEW.descriptor->>'format_version'<>'openwatch/sudo-invocation/v1'
   OR NEW.descriptor->>'purpose' NOT IN ('command','verify') OR NEW.descriptor->>'target'<>'root' OR NEW.descriptor->>'mode'<>'password'
   OR NEW.account_snapshot->>'effective_login' IS DISTINCT FROM NEW.descriptor->>'username'
   OR NEW.account_snapshot->>'host_id' IS DISTINCT FROM NEW.descriptor->>'host_id'
   OR (NEW.account_snapshot->>'host_revision')::bigint<=0 OR (NEW.account_snapshot->>'credential_revision')::bigint<=0
   OR (NEW.account_snapshot->>'port')::int NOT BETWEEN 1 AND 65535
   OR NOT EXISTS(SELECT 1 FROM credprotect_sudo_account_gates g JOIN credprotect_sudo_host_policy h ON h.id=g.host_policy_id
    WHERE g.id=NEW.gate_id AND h.id=NEW.policy_id AND h.host_id=(NEW.account_snapshot->>'host_id')::uuid
     AND g.epoch=NEW.account_epoch AND h.epoch=NEW.policy_epoch)
  THEN RAISE EXCEPTION 'invalid sudo challenge binding'; END IF;
 ELSIF TG_TABLE_NAME='credprotect_sudo_evidence' THEN
  SELECT * INTO STRICT c FROM credprotect_sudo_challenges WHERE id=NEW.challenge_id;
  IF ROW(NEW.source_id,NEW.source_version,NEW.source_manifest_digest) IS DISTINCT FROM ROW(c.source_id,c.source_version,c.source_manifest_digest)
   OR NEW.validated_at<c.started_at OR NEW.validated_at>=c.not_after
  THEN RAISE EXCEPTION 'invalid sudo receipt binding'; END IF;
 ELSIF TG_TABLE_NAME='credprotect_sudo_profiles' THEN
  SELECT * INTO STRICT e FROM credprotect_sudo_evidence WHERE id=NEW.evidence_id;
  SELECT * INTO STRICT c FROM credprotect_sudo_challenges WHERE id=e.challenge_id;
  IF ROW(NEW.family_id,NEW.prior_profile_id,NEW.gate_id,NEW.policy_id,NEW.account_epoch,NEW.policy_epoch,NEW.host_revision,NEW.exact_login,NEW.format,NEW.invocation_digest,NEW.purpose,NEW.target,NEW.mode,NEW.expires_at)
   IS DISTINCT FROM ROW(c.family_id,c.prior_profile_id,c.gate_id,c.policy_id,c.account_epoch,c.policy_epoch,(c.account_snapshot->>'host_revision')::bigint,c.account_snapshot->>'effective_login',c.descriptor->>'format_version',decode(c.descriptor->>'digest','hex'),c.descriptor->>'purpose',c.descriptor->>'target',c.descriptor->>'mode',e.expires_at)
  THEN RAISE EXCEPTION 'profile differs from authenticated receipt'; END IF;
  IF NEW.prior_profile_id IS NOT NULL THEN
   SELECT * INTO STRICT p FROM credprotect_sudo_profiles WHERE id=NEW.prior_profile_id;
   IF p.revision=9223372036854775807 OR NEW.revision<>p.revision+1
    OR ROW(NEW.family_id,NEW.gate_id,NEW.policy_id,NEW.exact_login,NEW.format,NEW.invocation_digest,NEW.purpose,NEW.target,NEW.mode)
    IS DISTINCT FROM ROW(p.family_id,p.gate_id,p.policy_id,p.exact_login,p.format,p.invocation_digest,p.purpose,p.target,p.mode)
   THEN RAISE EXCEPTION 'profile predecessor differs'; END IF;
  END IF;
 ELSE
  SELECT * INTO STRICT p FROM credprotect_sudo_profiles WHERE id=NEW.profile_id;
  SELECT * INTO STRICT sub FROM credprotect_submissions WHERE id=NEW.submission_id;
  IF to_jsonb(NEW)-ARRAY['submission_id','profile_id'] IS DISTINCT FROM to_jsonb(p)-ARRAY['id','family_id','prior_profile_id','created_at']
   OR sub.binding_version IS DISTINCT FROM 1 OR sub.secret_kind<>'password' OR sub.bound_login<>p.exact_login OR sub.bound_host_revision<>p.host_revision
   OR sub.bound_host_id IS DISTINCT FROM (SELECT host_id FROM credprotect_sudo_host_policy WHERE id=p.policy_id)
   OR NOT((sub.kind='ordinary' AND p.purpose='command') OR (sub.kind='verification' AND p.purpose='verify'))
  THEN RAISE EXCEPTION 'submission differs from durable sudo binding'; END IF;
 END IF;
 RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER sudo_chain_guard BEFORE INSERT ON credprotect_sudo_challenges FOR EACH ROW EXECUTE FUNCTION openwatch_sudo_chain_guard();
CREATE TRIGGER sudo_chain_guard BEFORE INSERT ON credprotect_sudo_evidence FOR EACH ROW EXECUTE FUNCTION openwatch_sudo_chain_guard();
CREATE TRIGGER sudo_chain_guard BEFORE INSERT ON credprotect_sudo_profiles FOR EACH ROW EXECUTE FUNCTION openwatch_sudo_chain_guard();
CREATE TRIGGER sudo_chain_guard BEFORE INSERT ON credprotect_sudo_submission_bindings FOR EACH ROW EXECUTE FUNCTION openwatch_sudo_chain_guard();

-- +goose StatementBegin
CREATE FUNCTION openwatch_sudo_revocation_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE g credprotect_sudo_account_gates;
BEGIN
 SELECT * INTO STRICT g FROM credprotect_sudo_account_gates WHERE id=NEW.gate_id FOR UPDATE;
 IF NEW.from_epoch<>g.epoch OR g.epoch=9223372036854775807 OR NEW.to_epoch<>g.epoch+1
 OR NOT EXISTS(SELECT 1 FROM credprotect_sudo_profiles p WHERE p.gate_id=g.id AND p.evidence_id=NEW.evidence_id)
 THEN RAISE EXCEPTION 'invalid account revocation'; END IF;
 IF NEW.source_submission_id IS NOT NULL AND NOT EXISTS(
 SELECT 1 FROM credprotect_sudo_submission_bindings b JOIN credprotect_submissions sub ON sub.id=b.submission_id
 WHERE sub.id=NEW.source_submission_id AND b.gate_id=g.id AND b.evidence_id=NEW.evidence_id
 AND ((sub.outcome='unsupported_profile' AND sub.outcome_by='owner') OR sub.late_outcome='unsupported_profile'))
 THEN RAISE EXCEPTION 'revocation requires recorded profile violation'; END IF;
 RETURN NEW;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION openwatch_sudo_revocation_apply() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN UPDATE credprotect_sudo_account_gates SET epoch=NEW.to_epoch,last_event_id=NEW.id WHERE id=NEW.gate_id; RETURN NEW; END $$;
-- +goose StatementEnd
CREATE TRIGGER sudo_revocation_guard BEFORE INSERT ON credprotect_sudo_revocations FOR EACH ROW EXECUTE FUNCTION openwatch_sudo_revocation_guard();
CREATE TRIGGER sudo_revocation_apply AFTER INSERT ON credprotect_sudo_revocations FOR EACH ROW EXECUTE FUNCTION openwatch_sudo_revocation_apply();

-- +goose StatementBegin
CREATE FUNCTION openwatch_sudo_submission_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='UPDATE' THEN
  IF ROW(NEW.stage,NEW.kind) IS DISTINCT FROM ROW(OLD.stage,OLD.kind) THEN RAISE EXCEPTION 'submission stage and kind are immutable'; END IF;
 ELSIF NEW.stage='sudo' AND NOT EXISTS(SELECT 1 FROM credprotect_sudo_submission_bindings WHERE submission_id=NEW.id) THEN
  RAISE EXCEPTION 'sudo reservation requires durable binding';
 END IF;
 RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER sudo_submission_immutable BEFORE UPDATE ON credprotect_submissions FOR EACH ROW EXECUTE FUNCTION openwatch_sudo_submission_guard();
CREATE CONSTRAINT TRIGGER sudo_submission_whole AFTER INSERT ON credprotect_submissions DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION openwatch_sudo_submission_guard();

-- +goose Down
DROP TRIGGER sudo_source_guard ON hosts;
DROP TRIGGER sudo_source_event ON hosts;
DROP TRIGGER sudo_source_no_truncate ON hosts;
DROP TRIGGER sudo_entry ON host_system_info;
DROP TRIGGER sudo_source_guard ON host_system_info;
DROP TRIGGER sudo_source_event ON host_system_info;
DROP TRIGGER sudo_source_no_truncate ON host_system_info;
DROP TRIGGER sudo_entry ON host_intelligence_state;
DROP TRIGGER sudo_source_guard ON host_intelligence_state;
DROP TRIGGER sudo_source_event ON host_intelligence_state;
DROP TRIGGER sudo_source_no_truncate ON host_intelligence_state;
DROP TRIGGER sudo_entry ON host_connection_profile;
DROP TRIGGER sudo_source_guard ON host_connection_profile;
DROP TRIGGER sudo_source_event ON host_connection_profile;
DROP TRIGGER sudo_source_no_truncate ON host_connection_profile;
DROP TRIGGER sudo_submission_immutable ON credprotect_submissions;
DROP TRIGGER sudo_submission_whole ON credprotect_submissions;
ALTER TABLE credprotect_sudo_host_policy DROP CONSTRAINT credprotect_sudo_host_policy_last_event_id_fkey;
ALTER TABLE credprotect_sudo_account_gates DROP CONSTRAINT credprotect_sudo_account_gates_last_event_id_fkey;
ALTER TABLE credprotect_sudo_challenges DROP CONSTRAINT credprotect_sudo_challenges_prior_profile_id_fkey;
DROP TABLE credprotect_sudo_revocations;
DROP TABLE credprotect_sudo_policy_events;
DROP TABLE credprotect_sudo_submission_bindings;
DROP TABLE credprotect_sudo_profiles;
DROP TABLE credprotect_sudo_evidence;
DROP TABLE credprotect_sudo_challenges;
DROP TABLE credprotect_sudo_account_gates;
DROP TABLE credprotect_sudo_host_policy;
DROP FUNCTION openwatch_sudo_submission_guard();
DROP FUNCTION openwatch_sudo_revocation_apply();
DROP FUNCTION openwatch_sudo_revocation_guard();
DROP FUNCTION openwatch_sudo_chain_guard();
DROP FUNCTION openwatch_sudo_source_after();
DROP FUNCTION openwatch_sudo_source_before();
DROP FUNCTION openwatch_sudo_policy_event_apply();
DROP FUNCTION openwatch_sudo_policy_event_guard();
DROP FUNCTION openwatch_sudo_begin_policy_write(UUID);
DROP FUNCTION openwatch_sudo_coord_guard();
DROP FUNCTION openwatch_sudo_projection(UUID);
DROP FUNCTION openwatch_sudo_policy_branch(TEXT,JSONB);
DROP FUNCTION openwatch_sudo_groups(JSONB);
DROP FUNCTION openwatch_sudo_policy_guard(UUID,boolean);
DROP FUNCTION openwatch_sudo_has_guard(UUID,boolean);
DROP FUNCTION openwatch_sudo_policy_key(UUID);
DROP FUNCTION openwatch_sudo_immutable();
