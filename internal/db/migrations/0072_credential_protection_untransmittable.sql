-- OW-122 owner recovery, step 3: proof that an attempt can no longer fence.
-- Spec: system-credential-protection v1.3.0 C-23.
--
-- One proof per submission records the tracking state and deadline observed
-- under its row lock. Expiry and release are recorded in that transaction.

-- +goose Up
CREATE TABLE credprotect_untransmittable_proofs (
    submission_id UUID PRIMARY KEY REFERENCES credprotect_submissions(id),
    fence_tracking TEXT NOT NULL CHECK (fence_tracking = 'unpassed'),
    deadline TIMESTAMPTZ NOT NULL,
    proved_at TIMESTAMPTZ NOT NULL CHECK (proved_at >= deadline)
);

-- +goose Down
DROP TABLE credprotect_untransmittable_proofs;
