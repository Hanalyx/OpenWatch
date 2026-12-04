package evidencecheck

import (
	"crypto/ed25519"
	"embed"
	"encoding/json"
	"fmt"
)

//go:embed testdata/v1-vectors.json testdata/v2-vectors.json testdata/numeric-vectors.json
var vectorFS embed.FS

// Vector is one of Kensa's published signing vectors (testdata/README.md).
type Vector struct {
	Name string
	// Envelope is the envelope exactly as the vector file spells it, so its
	// numeric tokens keep their signed spelling.
	Envelope  []byte
	PublicKey ed25519.PublicKey
	// Hash is the lower-hex SHA-256 of the canonical JSON.
	Hash string
}

// NumericVectors returns Kensa's numeric vectors keyed by name, such as
// "v2/number-exponent".
func NumericVectors() (map[string]Vector, error) {
	raw, err := vectorFS.ReadFile("testdata/numeric-vectors.json")
	if err != nil {
		return nil, err
	}
	var f struct {
		Vectors []struct {
			Name      string          `json:"name"`
			Envelope  json.RawMessage `json:"envelope"`
			PublicKey []byte          `json:"public_key"`
			Hash      string          `json:"hash"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("evidencecheck: numeric vectors: %w", err)
	}
	out := make(map[string]Vector, len(f.Vectors))
	for _, v := range f.Vectors {
		out[v.Name] = Vector{Name: v.Name, Envelope: []byte(v.Envelope), PublicKey: ed25519.PublicKey(v.PublicKey), Hash: v.Hash}
	}
	return out, nil
}

//go:embed testdata/distinct-transaction-vectors.json
var distinctFS embed.FS

// DistinctTransactionVectors returns two signed v2 envelopes whose signed
// transaction ids differ, keyed by name (testdata/README.md). Kensa's published
// vectors all sign one transaction id, so they cannot show that a signature
// belongs to the journal row it is stored on.
func DistinctTransactionVectors() (map[string]Vector, error) {
	raw, err := distinctFS.ReadFile("testdata/distinct-transaction-vectors.json")
	if err != nil {
		return nil, err
	}
	var f struct {
		Vectors []struct {
			Name      string          `json:"name"`
			Envelope  json.RawMessage `json:"envelope"`
			PublicKey []byte          `json:"public_key"`
			Hash      string          `json:"hash"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("evidencecheck: distinct transaction vectors: %w", err)
	}
	out := make(map[string]Vector, len(f.Vectors))
	for _, v := range f.Vectors {
		out[v.Name] = Vector{Name: v.Name, Envelope: []byte(v.Envelope), PublicKey: ed25519.PublicKey(v.PublicKey), Hash: v.Hash}
	}
	return out, nil
}

//go:embed testdata/v1-negative-zero-vector.json
var negativeZeroFS embed.FS

// NegativeZeroV1Vector returns a signed v1 envelope whose pre-state number is
// negative zero, produced by Kensa v0.12.0's own signer (testdata/README.md).
// PostgreSQL JSONB stores -0 as 0, so its projection carries a different value
// than the one Kensa signed.
func NegativeZeroV1Vector() (Vector, error) {
	raw, err := negativeZeroFS.ReadFile("testdata/v1-negative-zero-vector.json")
	if err != nil {
		return Vector{}, err
	}
	var f struct {
		Vectors []struct {
			Name      string          `json:"name"`
			Envelope  json.RawMessage `json:"envelope"`
			PublicKey []byte          `json:"public_key"`
			Hash      string          `json:"hash"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		return Vector{}, fmt.Errorf("evidencecheck: negative zero vector: %w", err)
	}
	if len(f.Vectors) != 1 {
		return Vector{}, fmt.Errorf("evidencecheck: negative zero vector: %d vectors, want 1", len(f.Vectors))
	}
	v := f.Vectors[0]
	return Vector{Name: v.Name, Envelope: []byte(v.Envelope), PublicKey: ed25519.PublicKey(v.PublicKey), Hash: v.Hash}, nil
}

// SignedTransactionID returns the transaction id an envelope's bytes carry.
func SignedTransactionID(raw []byte) (string, error) {
	env, err := Decode(raw)
	if err != nil {
		return "", err
	}
	return env.TransactionID.String(), nil
}
