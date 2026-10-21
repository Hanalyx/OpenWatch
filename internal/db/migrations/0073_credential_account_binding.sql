-- +goose Up
-- P6-02: account snapshots, revision ownership and retained classification history.
ALTER TABLE hosts ADD COLUMN auth_revision BIGINT NOT NULL DEFAULT 1 CHECK (auth_revision > 0);
ALTER TABLE credentials ADD COLUMN auth_revision BIGINT NOT NULL DEFAULT 1 CHECK (auth_revision > 0);

CREATE TABLE credprotect_classification_events (
    event_id UUID PRIMARY KEY,
    credential_id UUID NOT NULL,
    sequence BIGINT NOT NULL CHECK (sequence > 0),
    prior_event_id UUID,
    prior_sequence BIGINT,
    host_id UUID NOT NULL,
    effective_username TEXT NOT NULL CHECK (effective_username <> ''),
    prior_class JSONB NOT NULL CHECK (jsonb_typeof(prior_class) = 'object'),
    new_class JSONB NOT NULL CHECK (jsonb_typeof(new_class) = 'object'),
    actor_type TEXT NOT NULL CHECK (actor_type IN ('operator', 'service')),
    actor_id UUID NOT NULL,
    basis TEXT NOT NULL CHECK (btrim(basis) <> ''),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (credential_id, sequence),
    UNIQUE (credential_id, event_id),
    UNIQUE (credential_id, event_id, sequence),
    UNIQUE (credential_id, prior_event_id),
    CHECK ((sequence = 1 AND prior_event_id IS NULL AND prior_sequence IS NULL)
        OR (sequence > 1 AND prior_event_id IS NOT NULL AND prior_sequence IS NOT NULL AND prior_sequence = sequence - 1)),
    FOREIGN KEY (credential_id, prior_event_id, prior_sequence)
        REFERENCES credprotect_classification_events (credential_id, event_id, sequence)
);
CREATE TABLE credprotect_classification_heads (
    credential_id UUID PRIMARY KEY,
    last_event_id UUID NOT NULL,
    last_sequence BIGINT NOT NULL CHECK (last_sequence > 0),
    FOREIGN KEY (credential_id, last_event_id, last_sequence)
        REFERENCES credprotect_classification_events (credential_id, event_id, sequence)
);
ALTER TABLE credprotect_credential_classes
    ADD COLUMN classified_username TEXT,
    ADD COLUMN classification_event_id UUID,
    ADD CHECK ((classified_username IS NULL AND classification_event_id IS NULL)
        OR (classified_username IS NOT NULL AND classified_username <> '' AND classification_event_id IS NOT NULL)),
    ADD FOREIGN KEY (credential_id, classification_event_id)
        REFERENCES credprotect_classification_events (credential_id, event_id);

ALTER TABLE credprotect_submissions
    ADD COLUMN binding_version INTEGER,
    ADD COLUMN bound_host_id UUID,
    ADD COLUMN bound_credential_id UUID,
    ADD COLUMN bound_hostname TEXT,
    ADD COLUMN bound_ip INET,
    ADD COLUMN bound_port INTEGER,
    ADD COLUMN bound_login TEXT,
    ADD COLUMN bound_host_revision BIGINT,
    ADD COLUMN bound_credential_revision BIGINT,
    ADD COLUMN bound_root_id UUID REFERENCES credprotect_identities(id),
    ADD COLUMN bound_host_record_id UUID REFERENCES credprotect_identities(id),
    ADD COLUMN bound_keyring_generation BIGINT,
    ADD COLUMN bound_keyring_digest BYTEA,
    ADD CONSTRAINT credprotect_submission_binding_whole CHECK (
        (binding_version IS NULL AND bound_host_id IS NULL AND bound_credential_id IS NULL
         AND bound_hostname IS NULL AND bound_ip IS NULL AND bound_port IS NULL AND bound_login IS NULL
         AND bound_host_revision IS NULL AND bound_credential_revision IS NULL AND bound_root_id IS NULL
         AND bound_host_record_id IS NULL AND bound_keyring_generation IS NULL AND bound_keyring_digest IS NULL)
        OR
        (binding_version IS NOT NULL AND binding_version = 1 AND bound_host_id IS NOT NULL
         AND bound_credential_id IS NOT NULL AND bound_hostname IS NOT NULL AND bound_ip IS NOT NULL
         AND bound_port IS NOT NULL AND bound_port BETWEEN 1 AND 65535 AND bound_login IS NOT NULL
         AND bound_login <> '' AND bound_host_revision IS NOT NULL AND bound_host_revision > 0
         AND bound_credential_revision IS NOT NULL AND bound_credential_revision > 0 AND bound_root_id IS NOT NULL
         AND ((secret_kind = 'password' AND bound_keyring_generation IS NOT NULL AND bound_keyring_digest IS NOT NULL
               AND octet_length(bound_keyring_digest) = 32)
           OR (secret_kind = 'key' AND bound_keyring_generation IS NULL AND bound_keyring_digest IS NULL))));


-- +goose StatementBegin
CREATE FUNCTION openwatch_auth_revision_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE changed BOOLEAN;
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.auth_revision IS DISTINCT FROM 1::bigint THEN
            RAISE EXCEPTION 'auth revision must start at 1';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.auth_revision IS DISTINCT FROM OLD.auth_revision THEN
        RAISE EXCEPTION 'auth revision and row ID are database owned';
    END IF;
    IF TG_TABLE_NAME = 'hosts' THEN
        changed := ROW(NEW.hostname,NEW.ip_address,NEW.port,NEW.username,NEW.deleted_at)
            IS DISTINCT FROM ROW(OLD.hostname,OLD.ip_address,OLD.port,OLD.username,OLD.deleted_at);
    ELSE
        changed := ROW(NEW.username,NEW.auth_method,NEW.encrypted_password,NEW.encrypted_private_key,
                       NEW.encrypted_private_key_passphrase,NEW.is_active,NEW.scope,NEW.scope_id)
            IS DISTINCT FROM ROW(OLD.username,OLD.auth_method,OLD.encrypted_password,OLD.encrypted_private_key,
                       OLD.encrypted_private_key_passphrase,OLD.is_active,OLD.scope,OLD.scope_id);
    END IF;
    IF changed THEN
        IF OLD.auth_revision = 9223372036854775807 THEN
            RAISE EXCEPTION 'auth revision overflow';
        END IF;
        NEW.auth_revision := OLD.auth_revision + 1;
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER hosts_auth_revision_guard BEFORE INSERT OR UPDATE ON hosts
    FOR EACH ROW EXECUTE FUNCTION openwatch_auth_revision_guard();
CREATE TRIGGER credentials_auth_revision_guard BEFORE INSERT OR UPDATE ON credentials
    FOR EACH ROW EXECUTE FUNCTION openwatch_auth_revision_guard();

-- +goose StatementBegin
CREATE FUNCTION credprotect_binding_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.binding_version IS NOT NULL AND
           (NEW.host_id IS NULL OR NEW.credential_id IS NULL
            OR NEW.host_id IS DISTINCT FROM NEW.bound_host_id
            OR NEW.credential_id IS DISTINCT FROM NEW.bound_credential_id) THEN
            RAISE EXCEPTION 'account binding requires its live host and credential';
        END IF;
        RETURN NEW;
    END IF;
    IF ROW(NEW.binding_version,NEW.bound_host_id,NEW.bound_credential_id,NEW.bound_hostname,
           NEW.bound_ip,NEW.bound_port,NEW.bound_login,NEW.bound_host_revision,NEW.bound_credential_revision,
           NEW.bound_root_id,NEW.bound_host_record_id,NEW.bound_keyring_generation,NEW.bound_keyring_digest)
       IS DISTINCT FROM
       ROW(OLD.binding_version,OLD.bound_host_id,OLD.bound_credential_id,OLD.bound_hostname,
           OLD.bound_ip,OLD.bound_port,OLD.bound_login,OLD.bound_host_revision,OLD.bound_credential_revision,
           OLD.bound_root_id,OLD.bound_host_record_id,OLD.bound_keyring_generation,OLD.bound_keyring_digest) THEN
        RAISE EXCEPTION 'recorded account binding is immutable';
    END IF;
    IF OLD.binding_version IS NOT NULL AND
       (ROW(NEW.identity_id,NEW.class,NEW.username,NEW.secret_kind,NEW.alias_key_ids,NEW.alias_ids)
        IS DISTINCT FROM ROW(OLD.identity_id,OLD.class,OLD.username,OLD.secret_kind,OLD.alias_key_ids,OLD.alias_ids)
        OR (NEW.host_id IS NOT NULL AND NEW.host_id IS DISTINCT FROM OLD.host_id)
        OR (NEW.credential_id IS NOT NULL AND NEW.credential_id IS DISTINCT FROM OLD.credential_id)) THEN
        RAISE EXCEPTION 'recorded account target is immutable';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER credprotect_binding_guard BEFORE INSERT OR UPDATE ON credprotect_submissions
    FOR EACH ROW EXECUTE FUNCTION credprotect_binding_guard();

-- +goose StatementBegin
CREATE FUNCTION credprotect_classification_event_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'classification events are immutable';
END $$;
-- +goose StatementEnd
CREATE TRIGGER credprotect_classification_event_guard BEFORE UPDATE OR DELETE ON credprotect_classification_events
    FOR EACH ROW EXECUTE FUNCTION credprotect_classification_event_guard();

-- +goose StatementBegin
CREATE FUNCTION credprotect_classification_head_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'classification history head cannot be deleted';
    END IF;
    IF NEW.credential_id IS DISTINCT FROM OLD.credential_id
       OR OLD.last_sequence = 9223372036854775807
       OR NEW.last_sequence <> OLD.last_sequence + 1
       OR NOT EXISTS (SELECT 1 FROM credprotect_classification_events
                       WHERE credential_id=OLD.credential_id AND event_id=NEW.last_event_id
                         AND prior_event_id=OLD.last_event_id AND sequence=NEW.last_sequence) THEN
        RAISE EXCEPTION 'classification head must advance to its successor';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER credprotect_classification_head_guard BEFORE UPDATE OR DELETE ON credprotect_classification_heads
    FOR EACH ROW EXECUTE FUNCTION credprotect_classification_head_guard();

-- +goose Down

DROP TRIGGER credprotect_classification_head_guard ON credprotect_classification_heads;
DROP FUNCTION credprotect_classification_head_guard();
DROP TRIGGER credprotect_classification_event_guard ON credprotect_classification_events;
DROP FUNCTION credprotect_classification_event_guard();
DROP TRIGGER credprotect_binding_guard ON credprotect_submissions;
DROP FUNCTION credprotect_binding_guard();
DROP TRIGGER hosts_auth_revision_guard ON hosts;
DROP TRIGGER credentials_auth_revision_guard ON credentials;
DROP FUNCTION openwatch_auth_revision_guard();

ALTER TABLE credprotect_submissions
    DROP CONSTRAINT credprotect_submission_binding_whole,
    DROP COLUMN binding_version, DROP COLUMN bound_host_id, DROP COLUMN bound_credential_id,
    DROP COLUMN bound_hostname, DROP COLUMN bound_ip, DROP COLUMN bound_port, DROP COLUMN bound_login,
    DROP COLUMN bound_host_revision, DROP COLUMN bound_credential_revision, DROP COLUMN bound_root_id,
    DROP COLUMN bound_host_record_id, DROP COLUMN bound_keyring_generation, DROP COLUMN bound_keyring_digest;
ALTER TABLE credprotect_credential_classes DROP COLUMN classification_event_id, DROP COLUMN classified_username;
DROP TABLE credprotect_classification_heads;
DROP TABLE credprotect_classification_events;
ALTER TABLE credentials DROP COLUMN auth_revision;
ALTER TABLE hosts DROP COLUMN auth_revision;
