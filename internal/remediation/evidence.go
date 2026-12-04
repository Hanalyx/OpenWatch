package remediation

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"
)

// envelopeBelongsTo reports ErrEvidenceMismatch unless raw is empty or a
// JSON object whose transaction_id is txnID.
func envelopeBelongsTo(raw []byte, txnID uuid.UUID) error {
	if len(raw) == 0 {
		return nil
	}
	var head struct {
		TransactionID string `json:"transaction_id"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return fmt.Errorf("%w: envelope bytes are not a JSON object", ErrEvidenceMismatch)
	}
	signed, err := uuid.Parse(head.TransactionID)
	if err != nil || signed != txnID {
		return fmt.Errorf("%w: envelope signs another transaction id", ErrEvidenceMismatch)
	}
	return nil
}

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
//   - stored envelope bytes, signed for this row: signed_original, Bytes are
//     those bytes;
//   - no stored bytes, signed v1 projection: legacy_v1_projection, Bytes are
//     the projection;
//   - no stored bytes, any other signed envelope: original_unavailable, no
//     Bytes;
//   - a transaction summary, or an envelope Kensa leaves unsigned by design
//     (decision errored or recovered): unsigned, Bytes are the stored bytes
//     or else the projection;
//   - anything else (not a JSON object, missing or unknown schema_version,
//     a signature that is not 64 bytes, a missing signature on a decision
//     Kensa signs, or a signed transaction id other than the row's): invalid,
//     no Bytes, and Problem says which.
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
		e.Form, e.Bytes, e.Problem = classifyEvidence(raw, e.Projection, e.KensaTxnID)
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("remediation: evidence rows: %w", err)
	}
	return out, nil
}

// Problems the reader reports with EvidenceInvalid.
const (
	problemNotObject      = "not a JSON object"
	problemNoSchema       = "missing schema_version"
	problemUnknownSchema  = "unknown schema_version"
	problemBadSignature   = "malformed signature"
	problemNoSignature    = "signature missing"
	problemSignedOtherRow = "signed transaction id differs from the row"
)

// summaryKeys are the only keys of the adapter's transaction summary.
var summaryKeys = map[string]bool{"transaction_id": true, "status": true, "steps": true}

// classifyEvidence picks the verification form, bytes and problem for one row
// from its stored envelope bytes (nil when absent), its JSONB projection and
// its Kensa transaction id (system-remediation-evidence C-02).
func classifyEvidence(raw, projection []byte, kensaTxnID string) (EvidenceForm, []byte, string) {
	src := raw
	if len(raw) == 0 {
		src = projection
	}
	kind, version, problem := inspectEvidence(src, kensaTxnID)
	switch {
	case kind == evidenceDamaged:
		return EvidenceInvalid, nil, problem
	case kind == evidenceUnsigned:
		return EvidenceUnsigned, src, ""
	case len(raw) > 0:
		return EvidenceSignedOriginal, raw, ""
	case version == "v1":
		return EvidenceLegacyV1Projection, projection, ""
	default:
		return EvidenceOriginalUnavailable, nil, ""
	}
}

type evidenceKind int

const (
	evidenceDamaged evidenceKind = iota
	evidenceUnsigned
	evidenceSigned
)

// inspectEvidence decides whether b is a summary or unsigned-by-design
// envelope, a well-formed signed envelope for the row, or damaged.
func inspectEvidence(b []byte, kensaTxnID string) (evidenceKind, string, string) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(b, &fields); err != nil || fields == nil {
		return evidenceDamaged, "", problemNotObject
	}
	summary := true
	for k := range fields {
		if !summaryKeys[k] {
			summary = false
			break
		}
	}
	if summary {
		return evidenceUnsigned, "", ""
	}
	var version string
	if err := json.Unmarshal(fields["schema_version"], &version); err != nil || version == "" {
		return evidenceDamaged, "", problemNoSchema
	}
	if version != "v1" && version != "v2" {
		return evidenceDamaged, version, problemUnknownSchema
	}
	if sigRaw, ok := fields["signature"]; ok && string(sigRaw) != "null" && string(sigRaw) != `""` {
		var sig []byte
		if err := json.Unmarshal(sigRaw, &sig); err != nil || len(sig) != ed25519.SignatureSize {
			return evidenceDamaged, version, problemBadSignature
		}
	} else {
		// Kensa signs every decision except errored and recovered, which it
		// records unsigned by design. A missing signature on any other
		// decision means it was removed.
		var decision string
		_ = json.Unmarshal(fields["decision"], &decision)
		if decision == "errored" || decision == "recovered" {
			return evidenceUnsigned, version, ""
		}
		return evidenceDamaged, version, problemNoSignature
	}
	var signedID string
	_ = json.Unmarshal(fields["transaction_id"], &signedID)
	a, errA := uuid.Parse(signedID)
	r, errR := uuid.Parse(kensaTxnID)
	if errA != nil || errR != nil || a != r {
		return evidenceDamaged, version, problemSignedOtherRow
	}
	return evidenceSigned, version, ""
}
