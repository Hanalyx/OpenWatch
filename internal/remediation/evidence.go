package remediation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"
)

// EvidenceForm says what a journal row's evidence can be used for
// (spec system-remediation-evidence).
type EvidenceForm string

const (
	// EvidenceSignedOriginal: Bytes are the signed envelope exactly as the
	// adapter serialized it. Verify them under their schema version.
	EvidenceSignedOriginal EvidenceForm = "signed_original"
	// EvidenceLegacyV1Projection: the row predates stored envelope bytes and
	// holds a signed v1 envelope. Bytes are its JSONB projection. Kensa's v1
	// verifier decodes numbers as float64, so the projection verifies the
	// same as the original did, with v1's historical precision limits.
	EvidenceLegacyV1Projection EvidenceForm = "legacy_v1_projection"
	// EvidenceOriginalUnavailable: the row holds a signed envelope of a
	// schema other than v1 and no stored original bytes. Bytes is nil: the
	// JSONB projection may have respelled signed numbers, so it is not
	// offered for verification.
	EvidenceOriginalUnavailable EvidenceForm = "original_unavailable"
	// EvidenceUnsigned: a transaction summary or an envelope without a
	// signature. Bytes are the stored original when there is one, otherwise
	// the projection. There is nothing to verify.
	EvidenceUnsigned EvidenceForm = "unsigned"
	// EvidenceInvalid: the stored evidence is damaged or does not belong to
	// its row. Bytes is nil and Problem names the defect.
	EvidenceInvalid EvidenceForm = "invalid"
)

// ErrEvidenceMismatch is returned by RecordExecution when a transaction's
// envelope bytes are not a JSON object or sign another transaction id than
// the one being journaled. Nothing is written.
var ErrEvidenceMismatch = errors.New("remediation: evidence envelope does not belong to its transaction")

// TransactionEvidence is one journal row's evidence, for a verifier.
type TransactionEvidence struct {
	// ID is the remediation_transactions row id.
	ID uuid.UUID
	// Ordinal is the transaction's position within the request.
	Ordinal int
	// KensaTxnID is the Kensa transaction id the evidence belongs to.
	KensaTxnID string
	// Form says what Bytes may be used for.
	Form EvidenceForm
	// Bytes are the verification bytes for Form, or nil.
	Bytes []byte
	// Projection is the JSONB evidence column as PostgreSQL returns it, for
	// display and querying. Never verify a v2 signature over it.
	Projection []byte
	// Problem names the defect when Form is EvidenceInvalid, else "".
	Problem string
}

// TransactionEvidence returns the evidence of every journal row of a
// request, in ordinal order, classified for verification
// (system-remediation-evidence C-02):
//
//   - stored envelope bytes, signed: signed_original, Bytes are those bytes;
//   - stored envelope bytes, unsigned: unsigned, Bytes are those bytes;
//   - no stored bytes, signed v1 projection: legacy_v1_projection, Bytes are
//     the projection;
//   - no stored bytes, any other signed envelope: original_unavailable, no
//     Bytes;
//   - no stored bytes, no signature (a summary): unsigned, Bytes are the
//     projection.
func (s *Service) TransactionEvidence(ctx context.Context, requestID uuid.UUID) ([]TransactionEvidence, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, ordinal, COALESCE(kensa_txn_id, ''), evidence, evidence_envelope_raw
		  FROM remediation_transactions
		 WHERE request_id = $1
		 ORDER BY ordinal`, requestID)
	if err != nil {
		return nil, fmt.Errorf("remediation: evidence query: %w", err)
	}
	defer rows.Close()
	var out []TransactionEvidence
	for rows.Next() {
		var e TransactionEvidence
		var raw []byte
		if err := rows.Scan(&e.ID, &e.Ordinal, &e.KensaTxnID, &e.Projection, &raw); err != nil {
			return nil, fmt.Errorf("remediation: evidence scan: %w", err)
		}
		e.Form, e.Bytes = classifyEvidence(raw, e.Projection)
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("remediation: evidence rows: %w", err)
	}
	return out, nil
}

// classifyEvidence picks the verification form and bytes for one row from
// its stored envelope bytes (nil when absent) and its JSONB projection.
func classifyEvidence(raw, projection []byte) (EvidenceForm, []byte) {
	if raw != nil {
		if signed, _ := envelopeHead(raw); signed {
			return EvidenceSignedOriginal, raw
		}
		return EvidenceUnsigned, raw
	}
	signed, version := envelopeHead(projection)
	switch {
	case !signed:
		return EvidenceUnsigned, projection
	case version == "v1":
		return EvidenceLegacyV1Projection, projection
	default:
		return EvidenceOriginalUnavailable, nil
	}
}

// envelopeHead reports whether b is a signed evidence envelope and its
// schema version. A summary has neither field.
func envelopeHead(b []byte) (signed bool, schemaVersion string) {
	var head struct {
		SchemaVersion string `json:"schema_version"`
		Signature     []byte `json:"signature"`
	}
	if err := json.Unmarshal(b, &head); err != nil {
		return false, ""
	}
	return len(head.Signature) > 0 && head.SchemaVersion != "", head.SchemaVersion
}
