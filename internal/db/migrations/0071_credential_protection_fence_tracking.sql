-- OW-122 owner recovery, step 2: durable fence tracking.
--
-- Each submission records whether a fence admitted it. fence_tracking is a
-- three-state column rather than a nullable timestamp, so that a row
-- written by a version that does not track can never read as "never
-- fenced":
--
--   untracked  written by a version that does not track; unknown. This is
--              the column default, so existing rows and any writer that
--              omits the column get it.
--   unpassed   reserved by a tracking version; no fence has admitted it.
--   passed     a fence admitted it. fence_passed_at and fence_stage record
--              the first admission and are never changed.
--
-- The only transition is unpassed to passed. A trigger rejects every other
-- change, including passed back to unpassed and anything from untracked,
-- and an insert that claims passed.
--
-- Spec: system-credential-protection v1.3.0 C-22.

-- +goose Up
ALTER TABLE credprotect_submissions
    ADD COLUMN fence_tracking  TEXT NOT NULL DEFAULT 'untracked',
    ADD COLUMN fence_passed_at TIMESTAMPTZ,
    ADD COLUMN fence_stage     TEXT,
    ADD CONSTRAINT credprotect_submissions_fence_tracking_known
        CHECK (fence_tracking IN ('untracked', 'unpassed', 'passed')),
    ADD CONSTRAINT credprotect_submissions_fence_stage_known
        CHECK (fence_stage IS NULL OR fence_stage IN
               ('ssh_password', 'ssh_publickey', 'ssh_keyboard_interactive', 'sudo_launch', 'sudo_prompt')),
    ADD CONSTRAINT credprotect_submissions_fence_passage_whole
        CHECK ((fence_tracking = 'passed') = (fence_passed_at IS NOT NULL)
           AND (fence_tracking = 'passed') = (fence_stage IS NOT NULL));

-- +goose StatementBegin
CREATE FUNCTION credprotect_fence_tracking_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.fence_tracking = 'passed' THEN
            RAISE EXCEPTION 'credprotect: a submission cannot be inserted as fenced';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.fence_tracking IS DISTINCT FROM OLD.fence_tracking
       AND NOT (OLD.fence_tracking = 'unpassed' AND NEW.fence_tracking = 'passed') THEN
        RAISE EXCEPTION 'credprotect: fence tracking cannot change from % to %',
            OLD.fence_tracking, NEW.fence_tracking;
    END IF;
    IF OLD.fence_tracking = 'passed'
       AND (NEW.fence_passed_at IS DISTINCT FROM OLD.fence_passed_at
            OR NEW.fence_stage IS DISTINCT FROM OLD.fence_stage) THEN
        RAISE EXCEPTION 'credprotect: a recorded fence passage cannot change';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd

CREATE TRIGGER credprotect_submissions_fence_tracking_guard
    BEFORE INSERT OR UPDATE ON credprotect_submissions
    FOR EACH ROW EXECUTE FUNCTION credprotect_fence_tracking_guard();

-- +goose Down
DROP TRIGGER credprotect_submissions_fence_tracking_guard ON credprotect_submissions;
DROP FUNCTION credprotect_fence_tracking_guard();

ALTER TABLE credprotect_submissions
    DROP CONSTRAINT credprotect_submissions_fence_passage_whole,
    DROP CONSTRAINT credprotect_submissions_fence_stage_known,
    DROP CONSTRAINT credprotect_submissions_fence_tracking_known,
    DROP COLUMN fence_stage,
    DROP COLUMN fence_passed_at,
    DROP COLUMN fence_tracking;
