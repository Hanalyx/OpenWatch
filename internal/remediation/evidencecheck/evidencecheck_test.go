package evidencecheck

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// vectorFile is the layout of Kensa's signing vectors (see testdata/README.md).
type vectorFile struct {
	Vectors []struct {
		Name      string          `json:"name"`
		Envelope  json.RawMessage `json:"envelope"`
		Canonical []byte          `json:"canonical"`
		Tagged    []byte          `json:"tagged"`
		Hash      string          `json:"hash"`
		PublicKey []byte          `json:"public_key"`
		Signature []byte          `json:"signature"`
	} `json:"vectors"`
}

// v1Lossy are the v1 vectors that Kensa's released v1 verifier cannot verify
// from their serialized form: it decodes generic numbers as float64, so a
// number whose spelling or value float64 cannot hold no longer reproduces the
// signed canonical bytes.
//
//   - Numeric vectors: Kensa expects only integer, float-tiny, float-large,
//     float-exponent and exact-large-integer to verify under v1
//     (cmd/kensa/verify_numeric_test.go at v0.13.0).
//   - v1-vectors "multiple" and "empty": their pre-state holds
//     9007199254740993, which float64 reads as 9007199254740992. The v0.13.0
//     `kensa verify --accept-legacy-v1` command rejects both too (measured
//     2026-12-04).
var v1Lossy = map[string]bool{
	"v1/decimal":               true,
	"v1/precise-decimal":       true,
	"v1/number-exponent":       true,
	"v1/inexact-large-integer": true,
	"v1/multiple":              true,
	"v1/empty":                 true,
}

// TestKensaVectors checks this package against every published vector: the
// canonical bytes, the domain-tagged bytes, the canonical hash and the
// signature, from the envelope exactly as the vector file spells it.
func TestKensaVectors(t *testing.T) {
	for _, file := range []string{"v1-vectors.json", "v2-vectors.json", "numeric-vectors.json"} {
		raw, err := os.ReadFile(filepath.Join("testdata", file))
		if err != nil {
			t.Fatal(err)
		}
		var vf vectorFile
		if err := json.Unmarshal(raw, &vf); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		if len(vf.Vectors) == 0 {
			t.Fatalf("%s: no vectors", file)
		}
		for _, v := range vf.Vectors {
			name := v.Name
			if !strings.Contains(name, "/") {
				name = strings.TrimSuffix(file, "-vectors.json") + "/" + name
			}
			t.Run(file+"/"+name, func(t *testing.T) {
				pub := ed25519.PublicKey(v.PublicKey)
				if !ed25519.Verify(pub, v.Tagged, v.Signature) {
					t.Fatal("vector's own tagged bytes do not verify")
				}
				env, err := Decode(v.Envelope)
				if err != nil {
					t.Fatalf("decode: %v", err)
				}
				canonical, err := Canonical(env)
				if err != nil {
					t.Fatalf("canonical: %v", err)
				}
				res, verr := Verify(v.Envelope, pub)
				if v1Lossy[name] {
					if bytes.Equal(canonical, v.Canonical) {
						t.Fatal("lossy v1 vector reproduced the signed canonical bytes; expected the released float64 behavior")
					}
					if !errors.Is(verr, ErrSignature) {
						t.Fatalf("lossy v1 vector: got %v, want ErrSignature", verr)
					}
					return
				}
				if !bytes.Equal(canonical, v.Canonical) {
					t.Fatalf("canonical bytes differ from the vector (%d vs %d bytes)", len(canonical), len(v.Canonical))
				}
				tagged, err := Tagged(env)
				if err != nil || !bytes.Equal(tagged, v.Tagged) {
					t.Fatalf("tagged bytes differ from the vector: %v", err)
				}
				if verr != nil {
					t.Fatalf("verify: %v", verr)
				}
				if hex.EncodeToString(res.Hash[:]) != v.Hash {
					t.Fatal("canonical hash differs from the vector")
				}
			})
		}
	}
}

// TestVerifyRejectsChangedSpelling: changing only how a signed v2 number is
// spelled must fail verification, in both directions.
func TestVerifyRejectsChangedSpelling(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "numeric-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vf vectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatal(err)
	}
	cases := map[string][2]string{
		"v2/number-exponent": {`"number": 1e20`, `"number": 100000000000000000000`},
		"v2/decimal":         {`"number": 1.0`, `"number": 1.00`},
	}
	for _, v := range vf.Vectors {
		c, ok := cases[v.Name]
		if !ok {
			continue
		}
		t.Run(v.Name, func(t *testing.T) {
			pub := ed25519.PublicKey(v.PublicKey)
			if _, err := Verify(v.Envelope, pub); err != nil {
				t.Fatalf("original: %v", err)
			}
			changed := bytes.Replace(v.Envelope, []byte(c[0]), []byte(c[1]), 1)
			if bytes.Equal(changed, v.Envelope) {
				t.Fatalf("fixture does not contain %q", c[0])
			}
			if _, err := Verify(changed, pub); !errors.Is(err, ErrSignature) {
				t.Fatalf("respelled: got %v, want ErrSignature", err)
			}
		})
	}
}

// TestDistinctTransactionVectors: the two Kensa-signed fixtures verify, carry
// the hash Kensa reported, and sign different transaction ids.
func TestDistinctTransactionVectors(t *testing.T) {
	vs, err := DistinctTransactionVectors()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"v2/distinct-a-number-exponent":       "0b7e2f10-5c4d-4e3a-8f21-6d9c0a1b2c3d",
		"v2/distinct-b-inexact-large-integer": "5d1c9e8a-2b3f-4a6d-9c7e-1f0a2b3c4d5e",
	}
	if len(vs) != len(want) {
		t.Fatalf("got %d vectors, want %d", len(vs), len(want))
	}
	for name, id := range want {
		v, ok := vs[name]
		if !ok {
			t.Fatalf("missing %s", name)
		}
		res, err := Verify(v.Envelope, v.PublicKey)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if hex.EncodeToString(res.Hash[:]) != v.Hash {
			t.Errorf("%s: canonical hash differs from Kensa's", name)
		}
		got, err := SignedTransactionID(v.Envelope)
		if err != nil || got != id {
			t.Errorf("%s: signed transaction id %q (%v), want %q", name, got, err, id)
		}
	}
}

func TestNegativeZeroV1Vector(t *testing.T) {
	v, err := NegativeZeroV1Vector()
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`"number":\s*-0[\s,}]`).Match(v.Envelope) {
		t.Fatal("fixture does not spell -0")
	}
	res, err := Verify(v.Envelope, v.PublicKey)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if res.SchemaVersion != "v1" || hex.EncodeToString(res.Hash[:]) != v.Hash {
		t.Errorf("schema %q or canonical hash differs from Kensa's", res.SchemaVersion)
	}
}
