-- OW-122 owner recovery, step 4: native execution registrations and proofs.
-- Spec: system-credential-protection v1.3.0 C-24.
-- Legacy submissions keep a NULL registration. Never infer their domain.

-- +goose Up
CREATE TABLE credprotect_owner_registrations (
    id UUID PRIMARY KEY,
    machine_id TEXT NOT NULL CHECK (machine_id <> ''),
    boot_id TEXT NOT NULL CHECK (boot_id <> ''),
    pid_namespace TEXT NOT NULL CHECK (pid_namespace <> ''),
    pid INTEGER NOT NULL CHECK (pid > 0),
    start_time TEXT NOT NULL CHECK (start_time <> ''),
    registered_at TIMESTAMPTZ NOT NULL,
    UNIQUE (id, machine_id, pid, start_time),
    UNIQUE (id, machine_id, boot_id, pid_namespace)
);
CREATE INDEX idx_credprotect_owner_machine ON credprotect_owner_registrations(machine_id, boot_id);

ALTER TABLE credprotect_submissions
    ADD COLUMN owner_registration_id UUID,
    ADD CONSTRAINT credprotect_submissions_owner_registration
        FOREIGN KEY (owner_registration_id, owner_machine, owner_pid, owner_start)
        REFERENCES credprotect_owner_registrations(id, machine_id, pid, start_time),
    ADD CONSTRAINT credprotect_submissions_registered_owner UNIQUE (id, owner_registration_id);

CREATE TABLE credprotect_termination_proofs (
    submission_id UUID PRIMARY KEY,
    owner_registration_id UUID NOT NULL,
    source TEXT NOT NULL CHECK (source = 'native_proc'),
    machine_id TEXT NOT NULL,
    boot_id TEXT NOT NULL,
    pid_namespace TEXT NOT NULL,
    proved_at TIMESTAMPTZ NOT NULL,
    FOREIGN KEY (submission_id, owner_registration_id)
        REFERENCES credprotect_submissions(id, owner_registration_id),
    FOREIGN KEY (owner_registration_id, machine_id, boot_id, pid_namespace)
        REFERENCES credprotect_owner_registrations(id, machine_id, boot_id, pid_namespace)
);

-- +goose StatementBegin
CREATE FUNCTION credprotect_owner_identity_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_TABLE_NAME = 'credprotect_submissions' THEN
        IF NEW.owner_registration_id IS DISTINCT FROM OLD.owner_registration_id
           OR NEW.owner_machine IS DISTINCT FROM OLD.owner_machine
           OR NEW.owner_pid IS DISTINCT FROM OLD.owner_pid
           OR NEW.owner_start IS DISTINCT FROM OLD.owner_start THEN
            RAISE EXCEPTION 'credprotect: a reserved owner cannot change';
        END IF;
    ELSIF NEW IS DISTINCT FROM OLD THEN
        RAISE EXCEPTION 'credprotect: registered identity and native proof cannot change';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER credprotect_submissions_owner_guard BEFORE UPDATE ON credprotect_submissions
    FOR EACH ROW EXECUTE FUNCTION credprotect_owner_identity_guard();
CREATE TRIGGER credprotect_registration_guard BEFORE UPDATE ON credprotect_owner_registrations
    FOR EACH ROW EXECUTE FUNCTION credprotect_owner_identity_guard();
CREATE TRIGGER credprotect_termination_proof_guard BEFORE UPDATE ON credprotect_termination_proofs
    FOR EACH ROW EXECUTE FUNCTION credprotect_owner_identity_guard();

-- +goose Down
DROP TRIGGER credprotect_termination_proof_guard ON credprotect_termination_proofs;
DROP TRIGGER credprotect_registration_guard ON credprotect_owner_registrations;
DROP TRIGGER credprotect_submissions_owner_guard ON credprotect_submissions;
DROP FUNCTION credprotect_owner_identity_guard();
DROP TABLE credprotect_termination_proofs;
ALTER TABLE credprotect_submissions
    DROP CONSTRAINT credprotect_submissions_registered_owner,
    DROP CONSTRAINT credprotect_submissions_owner_registration,
    DROP COLUMN owner_registration_id;
DROP TABLE credprotect_owner_registrations;
