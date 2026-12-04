// Package evidencecheck verifies a serialized Kensa evidence envelope against
// an Ed25519 public key, for tests that must check a v2 signature while
// OpenWatch pins Kensa v0.12.0, whose verifier accepts only v1 and is not
// exposed with a caller-supplied key.
//
// It reproduces Kensa's versioned signing contract (internal/evidence/signer.go
// at v0.13.0, whose v1 form is unchanged from the released v0.12.0 signer):
//
//   - v1: canonical JSON of the v1 field set (no rollback_results, signature or
//     signing_key_id), keys sorted, top-level times as UTC RFC 3339 with
//     nanoseconds, nil lists as []. Signed bytes are
//     "kensa-evidence-envelope-v1\x00" followed by the canonical JSON. A v1
//     record is decoded the way Kensa's released verifier decodes it, with
//     generic numbers as float64, so v1 keeps its historical precision limits.
//   - v2: the v1 canonical fields plus rollback_results (executed_at in UTC),
//     re-sorted with numbers kept as their exact tokens. Signed bytes are
//     "kensa-evidence-envelope-v2\x00" followed by the canonical JSON. A v2
//     record is decoded with json.Decoder.UseNumber, so a number keeps its
//     signed spelling.
//
// The envelope types are the pinned github.com/Hanalyx/kensa/api types; they
// are identical in v0.12.0 and v0.13.0. TestKensaVectors checks this package
// against Kensa's published v1, v2 and numeric vectors byte for byte, so a
// divergence from Kensa's contract fails there first.
//
// This package is for tests. Production code must not use it to decide that
// evidence is authentic: that is Kensa's verifier's job.
package evidencecheck

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/google/uuid"

	kensaapi "github.com/Hanalyx/kensa/api"
)

var (
	tagV1 = []byte("kensa-evidence-envelope-v1\x00")
	tagV2 = []byte("kensa-evidence-envelope-v2\x00")

	// ErrSignature means the bytes decode to an envelope whose signature does
	// not verify under the given key.
	ErrSignature = errors.New("evidencecheck: signature does not verify")
	// ErrUnsigned means the envelope carries no signature.
	ErrUnsigned = errors.New("evidencecheck: envelope carries no signature")
)

// Result describes a verified envelope.
type Result struct {
	SchemaVersion string
	// Hash is the SHA-256 of the canonical JSON, as Kensa reports it.
	Hash [32]byte
}

// Verify decodes raw as one evidence envelope, selects its schema version, and
// checks its Ed25519 signature under pub. It never retries another version or
// decoding after a mismatch.
func Verify(raw []byte, pub ed25519.PublicKey) (Result, error) {
	env, err := Decode(raw)
	if err != nil {
		return Result{}, err
	}
	if len(env.Signature) == 0 {
		return Result{SchemaVersion: env.SchemaVersion}, ErrUnsigned
	}
	if len(env.Signature) != ed25519.SignatureSize {
		return Result{SchemaVersion: env.SchemaVersion}, fmt.Errorf("%w: signature length %d", ErrSignature, len(env.Signature))
	}
	canonical, err := Canonical(env)
	if err != nil {
		return Result{SchemaVersion: env.SchemaVersion}, err
	}
	res := Result{SchemaVersion: env.SchemaVersion, Hash: sha256.Sum256(canonical)}
	if !ed25519.Verify(pub, append(domainTag(env.SchemaVersion), canonical...), env.Signature) {
		return res, ErrSignature
	}
	return res, nil
}

// Decode reads exactly one envelope from raw, choosing the number decoding by
// schema version: exact tokens for v2, float64 for v1 as Kensa's released
// verifier does.
func Decode(raw []byte) (*kensaapi.EvidenceEnvelope, error) {
	var head struct {
		SchemaVersion string `json:"schema_version"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return nil, fmt.Errorf("evidencecheck: malformed envelope JSON")
	}
	var env kensaapi.EvidenceEnvelope
	dec := json.NewDecoder(bytes.NewReader(raw))
	switch head.SchemaVersion {
	case "v2":
		dec.UseNumber()
	case "v1":
	case "":
		return nil, errors.New("evidencecheck: envelope missing schema_version")
	default:
		return nil, errors.New("evidencecheck: unknown schema_version")
	}
	if err := dec.Decode(&env); err != nil {
		return nil, fmt.Errorf("evidencecheck: malformed envelope JSON")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, errors.New("evidencecheck: expected exactly one envelope")
	}
	return &env, nil
}

// Canonical returns the canonical JSON Kensa signs for env's schema version.
func Canonical(env *kensaapi.EvidenceEnvelope) ([]byte, error) {
	switch env.SchemaVersion {
	case "v1":
		return canonicalV1(env)
	case "v2":
		return canonicalV2(env)
	default:
		return nil, errors.New("evidencecheck: unknown schema_version")
	}
}

// Tagged returns the exact bytes Kensa signs: the domain tag, then the
// canonical JSON.
func Tagged(env *kensaapi.EvidenceEnvelope) ([]byte, error) {
	c, err := Canonical(env)
	if err != nil {
		return nil, err
	}
	return append(domainTag(env.SchemaVersion), c...), nil
}

func domainTag(version string) []byte {
	if version == "v2" {
		return append([]byte(nil), tagV2...)
	}
	return append([]byte(nil), tagV1...)
}

type canonicalFields struct {
	SchemaVersion    string                     `json:"schema_version"`
	TransactionID    uuid.UUID                  `json:"transaction_id"`
	RuleID           string                     `json:"rule_id"`
	HostID           string                     `json:"host_id"`
	FleetID          string                     `json:"fleet_id,omitempty"`
	Severity         string                     `json:"severity,omitempty"`
	StartedAt        string                     `json:"started_at"`
	FinishedAt       string                     `json:"finished_at"`
	PreStateBundle   []kensaapi.PreState        `json:"pre_state_bundle"`
	ApplySteps       []kensaapi.StepResult      `json:"apply_steps"`
	ValidatorResults []kensaapi.ValidatorResult `json:"validator_results"`
	Decision         kensaapi.TransactionStatus `json:"decision"`
	PostStateBundle  []kensaapi.PreState        `json:"post_state_bundle"`
	FrameworkRefs    []kensaapi.FrameworkRef    `json:"framework_refs"`
}

func canonicalV1(env *kensaapi.EvidenceEnvelope) ([]byte, error) {
	c := canonicalFields{
		SchemaVersion:    env.SchemaVersion,
		TransactionID:    env.TransactionID,
		RuleID:           env.RuleID,
		HostID:           env.HostID,
		FleetID:          env.FleetID,
		Severity:         env.Severity,
		StartedAt:        env.StartedAt.UTC().Format(time.RFC3339Nano),
		FinishedAt:       env.FinishedAt.UTC().Format(time.RFC3339Nano),
		PreStateBundle:   orEmpty(env.PreStateBundle),
		ApplySteps:       orEmpty(env.ApplySteps),
		ValidatorResults: orEmpty(env.ValidatorResults),
		Decision:         env.Decision,
		PostStateBundle:  orEmpty(env.PostStateBundle),
		FrameworkRefs:    orEmpty(env.FrameworkRefs),
	}
	first, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	fields, err := decodeNumbers(first)
	if err != nil {
		return nil, err
	}
	return json.Marshal(fields)
}

func canonicalV2(env *kensaapi.EvidenceEnvelope) ([]byte, error) {
	base, err := canonicalV1(env)
	if err != nil {
		return nil, err
	}
	fields, err := decodeNumbers(base)
	if err != nil {
		return nil, err
	}
	rollbacks := make([]kensaapi.RollbackResult, len(env.RollbackResults))
	copy(rollbacks, env.RollbackResults)
	for i := range rollbacks {
		rollbacks[i].ExecutedAt = rollbacks[i].ExecutedAt.UTC()
	}
	encoded, err := json.Marshal(rollbacks)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(encoded))
	dec.UseNumber()
	var entries any
	if err := dec.Decode(&entries); err != nil {
		return nil, err
	}
	fields["rollback_results"] = entries
	return json.Marshal(fields)
}

func decodeNumbers(b []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	return m, nil
}

func orEmpty[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
