-- +goose Up
-- Keep the exact serialized evidence envelope beside its JSONB projection
-- (OW-97; spec system-remediation-evidence C-01 to C-05).
--
-- Kensa schema v2 signs each number's exact spelling. JSONB respells numbers
-- (1e20 is returned as 100000000000000000000), so a v2 signature can fail
-- after storage in remediation_transactions.evidence alone. Measured on
-- b7614b48 with Kensa's published vectors: the three exponent-spelled v2
-- envelopes verify before storage and fail after it.
--
-- evidence_envelope_raw holds the envelope bytes the adapter serialized,
-- written in the same INSERT as the projection. It is NULL for a transaction
-- with no envelope and for every row written before this migration. Nothing
-- backfills it: re-encoding the JSONB would only reproduce the respelled
-- numbers, and history is never re-signed. For a v1 row without these
-- bytes, the reader offers the JSONB projection as legacy_v1_projection:
-- bytes an auditor can submit to Kensa's v1 verifier, with the original
-- signature unchanged, and the verifier's result decides. v1 reads numbers as
-- float64, so respelled numbers still verify, but a changed value does not:
-- JSONB stores negative zero as 0, and a v1 envelope signed over -0 fails
-- after storage (measured 2026-12-04 with Kensa v0.12.0 and v0.13.0).
--
-- Version and upgrade order. Main at b7614b48 ends at 0068. The unpublished
-- P6 chain (31f08c9d) uses 0069 to 0077, and its 0077 also alters
-- remediation_transactions (mutation_action_id, a journal guard trigger, and
-- a check comparing evidence with the mutation's stored execution JSON).
-- This migration takes 0069 only if it reaches main first. In that case the
-- P6 migrations are renumbered to 0070 to 0078 when P6 is integrated, P6's
-- second journal writer (internal/remediation/mutation.go) stores the same
-- envelope bytes, and an upgrade is tested from a database already at 0069.
-- If P6 lands first, this file is renumbered to the next free version above
-- P6's last. goose refuses a migration below the applied version unless
-- allow-missing is set, and OpenWatch does not set it, so two schema changes
-- never share a version and none lands below an applied one.
ALTER TABLE remediation_transactions
    ADD COLUMN evidence_envelope_raw BYTEA;

COMMENT ON COLUMN remediation_transactions.evidence_envelope_raw IS
    'Exact serialized Kensa evidence envelope as the adapter produced it. Auditors verify the signature over these bytes when present. When NULL, a signed v1 envelope in the evidence JSONB projection can be submitted to the Kensa v1 verifier and may fail verification; a v2 projection cannot substitute for the original. NULL when there is no envelope or the row predates migration 0069.';

-- +goose Down
-- Dropping the column discards the only copy of the signed bytes. Rows
-- written since 0069 then fall back to their JSONB projection, which may no
-- longer verify under Kensa v2.
ALTER TABLE remediation_transactions
    DROP COLUMN evidence_envelope_raw;
