package remediation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/google/uuid"
)

// envelopeBelongsTo reports ErrEvidenceMismatch unless raw is nil (the
// writer supplied no original) or passes the checks the reader applies to a
// stored original for txnID: not empty, and the transaction_id check
// (system-remediation-evidence C-06). The error names the reader's problem.
func envelopeBelongsTo(raw []byte, txnID uuid.UUID) error {
	if raw == nil {
		return nil
	}
	if len(raw) == 0 {
		return fmt.Errorf("%w: %s", ErrEvidenceMismatch, problemEmptyOriginal)
	}
	fields, problem := topLevelFields(raw)
	if problem == "" {
		problem = belongsToRow(fields, txnID.String())
	}
	if problem != "" {
		return fmt.Errorf("%w: %s", ErrEvidenceMismatch, problem)
	}
	return nil
}

// topLevelFields decodes b as one JSON object and returns its top-level
// fields. It refuses two keys equal under case folding: encoding/json matches
// struct fields case-insensitively and keeps the last duplicate, so such keys
// can make Kensa's verifier read a different value than an exact-key lookup.
func topLevelFields(b []byte) (map[string]json.RawMessage, string) {
	if !json.Valid(b) {
		return nil, problemNotObject
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, problemNotObject
	}
	fields := map[string]json.RawMessage{}
	keys := make([]string, 0, 16)
	for dec.More() {
		tok, err := dec.Token()
		k, ok := tok.(string)
		if err != nil || !ok {
			return nil, problemNotObject
		}
		for _, seen := range keys {
			if strings.EqualFold(seen, k) {
				return nil, problemKeyCollision
			}
		}
		keys = append(keys, k)
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, problemNotObject
		}
		fields[k] = v
	}
	return fields, ""
}

// canonicalUUID is the hyphenated 8-4-4-4-12 form, in either case. uuid.Parse
// also accepts braces, a urn:uuid: prefix and 32 bare hex digits, and at the
// braced length it discards the outer characters without checking them, so
// "(...)" parses too. The spelling is checked before the value.
var canonicalUUID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// belongsToRow is the transaction_id check shared by the writer and the
// reader: the exact key transaction_id holds a canonical UUID string equal to
// the row's Kensa transaction id, which must be canonical too. The writer
// always passes a canonical id, so a malformed one is a damaged row.
func belongsToRow(fields map[string]json.RawMessage, rowTxnID string) string {
	var named string
	if err := json.Unmarshal(fields["transaction_id"], &named); err != nil || !canonicalUUID.MatchString(named) {
		return problemTxnID
	}
	got, err := uuid.Parse(named)
	if err != nil {
		return problemTxnID
	}
	if !canonicalUUID.MatchString(rowTxnID) {
		return problemRowTxnID
	}
	if row, err := uuid.Parse(rowTxnID); err != nil || row != got {
		return problemOtherRow
	}
	return ""
}

// EvidenceForm says what a journal row's evidence can be used for
// (spec system-remediation-evidence).
type EvidenceForm string

const (
	// EvidenceSignedOriginal: Bytes are the signed envelope exactly as the
	// adapter serialized it. Verify them under their schema version.
	EvidenceSignedOriginal EvidenceForm = "signed_original"
	// EvidenceLegacyV1Projection: the row has no stored original and holds a
	// signed v1 envelope. Bytes are its JSONB projection, with the original
	// signature unchanged, for an auditor to submit to Kensa's v1 verifier,
	// whose result decides. v1 reads numbers as float64, so a respelled
	// number still verifies, but a value JSONB changed does not: JSONB stores
	// negative zero as 0, and such a projection fails verification.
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
// envelope bytes are empty but not nil, or fail the transaction_id check the
// reader also applies: one JSON object, no keys equal under case folding, an
// exact transaction_id key holding a canonical UUID string equal to the
// journaled id. Nothing is written.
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
//   - stored envelope bytes, a well-formed signed envelope for this row:
//     signed_original, Bytes are those bytes;
//   - evidence_envelope_raw NULL, signed v1 projection: legacy_v1_projection,
//     Bytes are the projection for Kensa's v1 verifier to judge;
//   - evidence_envelope_raw NULL, any other signed envelope:
//     original_unavailable, no Bytes;
//   - the adapter's summary or the writer's empty object, stored as a
//     projection, or an envelope Kensa leaves unsigned by design (decision
//     errored or recovered): unsigned, Bytes are the stored bytes or else the
//     projection;
//   - anything else, including a zero-byte stored original: invalid, no
//     Bytes, and Problem says which check failed.
//
// These are format checks. Whether a signature verifies is for Kensa's
// verifier to decide.
func (s *Service) TransactionEvidence(ctx context.Context, requestID uuid.UUID) ([]TransactionEvidence, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, ordinal, COALESCE(kensa_txn_id, ''), evidence,
		       evidence_envelope_raw IS NOT NULL, COALESCE(evidence_envelope_raw, ''::bytea)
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
		var hasRaw bool
		if err := rows.Scan(&e.ID, &e.Ordinal, &e.KensaTxnID, &e.Projection, &hasRaw, &raw); err != nil {
			return nil, fmt.Errorf("remediation: evidence scan: %w", err)
		}
		e.Form, e.Bytes, e.Problem = classifyEvidence(raw, hasRaw, e.Projection, e.KensaTxnID)
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("remediation: evidence rows: %w", err)
	}
	return out, nil
}

// Problems the reader reports with EvidenceInvalid. The writer refuses with
// the first four.
const (
	problemNotObject     = "not a JSON object"
	problemKeyCollision  = "duplicate or case-variant key"
	problemTxnID         = "transaction_id missing or not a UUID string"
	problemOtherRow      = "transaction id differs from the row"
	problemRowTxnID      = "journal transaction id is not a UUID string"
	problemEmptyOriginal = "stored original is empty"
	problemSummary       = "malformed summary"
	problemNoSchema      = "missing schema_version"
	problemUnknownSchema = "unknown schema_version"
	problemBadSignature  = "malformed signature"
	problemBadKeyID      = "malformed signing_key_id"
	problemNoSignature   = "signature missing"
)

// summaryKeys are the keys of the adapter's transaction summary.
var summaryKeys = map[string]bool{"transaction_id": true, "status": true, "steps": true}

// keyIDFormat is the only signing_key_id form Kensa's signer emits and its
// verifier can select a trust key by: lowercase hex SHA-256.
var keyIDFormat = regexp.MustCompile(`^[a-f0-9]{64}$`)

// stepsFormat is a non-negative JSON integer, as len(steps) serializes.
var stepsFormat = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)

// classifyEvidence picks the verification form, bytes and problem for one row
// from its stored envelope bytes, whether that column is non-NULL, its JSONB
// projection and its Kensa transaction id (system-remediation-evidence C-02).
func classifyEvidence(raw []byte, hasRaw bool, projection []byte, kensaTxnID string) (EvidenceForm, []byte, string) {
	if hasRaw && len(raw) == 0 {
		return EvidenceInvalid, nil, problemEmptyOriginal
	}
	src := projection
	if hasRaw {
		src = raw
	}
	kind, version, problem := inspectEvidence(src, !hasRaw, kensaTxnID)
	switch {
	case kind == evidenceDamaged:
		return EvidenceInvalid, nil, problem
	case kind == evidenceUnsigned:
		return EvidenceUnsigned, src, ""
	case hasRaw:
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

// inspectEvidence decides whether b is unsigned (a summary or the empty
// object, accepted only as a projection, or an envelope unsigned by design),
// a well-formed signed envelope for the row, or damaged.
func inspectEvidence(b []byte, projection bool, kensaTxnID string) (evidenceKind, string, string) {
	fields, problem := topLevelFields(b)
	if problem != "" {
		return evidenceDamaged, "", problem
	}
	if projection && len(fields) == 0 {
		// The writer stores {} when it is given no evidence at all.
		return evidenceUnsigned, "", ""
	}
	if problem := belongsToRow(fields, kensaTxnID); problem != "" {
		return evidenceDamaged, "", problem
	}
	if _, ok := fields["schema_version"]; !ok {
		if projection && isSummaryShape(fields) {
			return evidenceUnsigned, "", ""
		}
		if projection && onlySummaryKeys(fields) {
			return evidenceDamaged, "", problemSummary
		}
		return evidenceDamaged, "", problemNoSchema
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
		var keyID string
		if err := json.Unmarshal(fields["signing_key_id"], &keyID); err != nil || !keyIDFormat.MatchString(keyID) {
			return evidenceDamaged, version, problemBadKeyID
		}
		return evidenceSigned, version, ""
	}
	// Kensa signs every decision except errored and recovered, which it
	// records unsigned by design. A missing signature on any other decision
	// means it was removed.
	var decision string
	_ = json.Unmarshal(fields["decision"], &decision)
	if decision == "errored" || decision == "recovered" {
		return evidenceUnsigned, version, ""
	}
	return evidenceDamaged, version, problemNoSignature
}

// onlySummaryKeys reports whether every key is one of the summary's.
func onlySummaryKeys(fields map[string]json.RawMessage) bool {
	for k := range fields {
		if !summaryKeys[k] {
			return false
		}
	}
	return true
}

// isSummaryShape reports whether fields are exactly the adapter's summary: a
// transaction_id (checked by belongsToRow), a non-empty status string and a
// non-negative integer steps.
func isSummaryShape(fields map[string]json.RawMessage) bool {
	if len(fields) != len(summaryKeys) || !onlySummaryKeys(fields) {
		return false
	}
	var status string
	if err := json.Unmarshal(fields["status"], &status); err != nil || status == "" {
		return false
	}
	return stepsFormat.Match(bytes.TrimSpace(fields["steps"]))
}
