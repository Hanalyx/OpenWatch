-- OW-122 slice 6, step 1: verification origin and bounded recovery.
--
-- A verification submission records whether it is the automatic first
-- verification of a secret or follows an operator's request. An uncertain
-- initial verification (ambiguous or unknown) still blocks and starts the
-- cooldown, but does not spend the failed-verification allowance, so one
-- operator-authorized follow-up stays possible. A submission also records
-- how it ended, so "known ended" is not inferred from an outcome that expiry
-- wrote. A verification request that recovers an uncertain initial
-- verification records the prerequisite that admitted it.
--
-- Legacy rows keep NULL in every new column. NULL origin keeps the earlier,
-- conservative semantics; no allowance is refunded and no origin is guessed.
--
-- Unpublished: owner recovery step 3 adds untransmittable to both checks.
-- Its proof is recorded by migration 0071 and the store (C-23).
--
-- Spec: system-credential-protection v1.3.0 C-18 to C-20, C-23.

-- +goose Up
ALTER TABLE credprotect_submissions
    ADD COLUMN verification_origin     TEXT,
    ADD COLUMN verification_request_id UUID REFERENCES credprotect_verification_requests(id),
    ADD COLUMN ended_reason            TEXT,
    ADD CONSTRAINT credprotect_submissions_origin_known
        CHECK (verification_origin IS NULL OR verification_origin IN ('initial', 'operator')),
    ADD CONSTRAINT credprotect_submissions_origin_is_verification
        CHECK (verification_origin IS NULL OR kind = 'verification'),
    ADD CONSTRAINT credprotect_submissions_operator_names_request
        CHECK ((verification_request_id IS NOT NULL) = (verification_origin IS NOT DISTINCT FROM 'operator')),
    ADD CONSTRAINT credprotect_submissions_ended_reason_known
        CHECK (ended_reason IS NULL OR ended_reason IN ('owner', 'termination', 'untransmittable')),
    ADD CONSTRAINT credprotect_submissions_ended_reason_ended
        CHECK (ended_reason IS NULL OR ended_at IS NOT NULL);

ALTER TABLE credprotect_verification_requests
    ADD COLUMN initial_submission_id UUID REFERENCES credprotect_submissions(id),
    ADD COLUMN prerequisite          TEXT,
    ADD COLUMN bound_acknowledged    INTEGER,
    ADD CONSTRAINT credprotect_verification_requests_prerequisite_known
        CHECK (prerequisite IS NULL OR prerequisite IN ('owner', 'termination', 'override', 'untransmittable')),
    ADD CONSTRAINT credprotect_verification_requests_prerequisite_bound
        CHECK ((prerequisite IS NULL) = (initial_submission_id IS NULL)),
    ADD CONSTRAINT credprotect_verification_requests_override_acknowledged
        CHECK (prerequisite IS DISTINCT FROM 'override' OR bound_acknowledged IS NOT NULL);

-- +goose Down
ALTER TABLE credprotect_verification_requests
    DROP CONSTRAINT credprotect_verification_requests_override_acknowledged,
    DROP CONSTRAINT credprotect_verification_requests_prerequisite_bound,
    DROP CONSTRAINT credprotect_verification_requests_prerequisite_known,
    DROP COLUMN bound_acknowledged,
    DROP COLUMN prerequisite,
    DROP COLUMN initial_submission_id;

ALTER TABLE credprotect_submissions
    DROP CONSTRAINT credprotect_submissions_ended_reason_ended,
    DROP CONSTRAINT credprotect_submissions_ended_reason_known,
    DROP CONSTRAINT credprotect_submissions_operator_names_request,
    DROP CONSTRAINT credprotect_submissions_origin_is_verification,
    DROP CONSTRAINT credprotect_submissions_origin_known,
    DROP COLUMN ended_reason,
    DROP COLUMN verification_request_id,
    DROP COLUMN verification_origin;
