package ssh

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

type invocationVectors struct {
	StringFields []string `json:"string_fields"`
	Vectors      []struct {
		Name       string                     `json:"name"`
		Fields     map[string]json.RawMessage `json:"fields"`
		ByteLength int                        `json:"byte_length"`
		Hex        string                     `json:"canonical_hex"`
		Hash       string                     `json:"sha256"`
	} `json:"vectors"`
}

// @spec system-ssh-connectivity
// @ac AC-46
func TestInvocationCanonicalVectors(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-46", func(t *testing.T) {
		raw, err := os.ReadFile("testdata/sudo-invocation-v1.json")
		if err != nil {
			t.Fatal(err)
		}
		var all invocationVectors
		if err = json.Unmarshal(raw, &all); err != nil {
			t.Fatal(err)
		}
		if len(all.Vectors) != 21 || len(all.StringFields) != 29 {
			t.Fatal("incomplete fixed expectations")
		}
		for _, v := range all.Vectors {
			t.Run(v.Name, func(t *testing.T) {
				var d invocationData
				for i, name := range all.StringFields {
					if err := json.Unmarshal(v.Fields[name], &d.text[i]); err != nil {
						t.Fatal(err)
					}
				}
				for name, dest := range map[string]any{"sudo_flags": &d.flags, "args": &d.args, "endpoint_port": &d.port, "timeout_ms": &d.limits.TimeoutMillis, "stdout_bytes": &d.limits.StdoutBytes, "stderr_bytes": &d.limits.StderrBytes} {
					if err := json.Unmarshal(v.Fields[name], dest); err != nil {
						t.Fatal(err)
					}
				}
				got, err := canonicalInvocation(d)
				if err != nil {
					t.Fatalf("valid canonical bytes refused: %v", err)
				}
				if len(got) != v.ByteLength || hex.EncodeToString(got) != v.Hex || hex.EncodeToString(hashBytes(got)) != v.Hash {
					t.Fatal("canonical bytes or fixed hash changed")
				}
			})
		}
	})
}
func hashBytes(b []byte) []byte { h := sha256.Sum256(b); return h[:] }

// @spec system-ssh-connectivity
// @ac AC-46
func TestInvocationCanonicalBounds(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-46", func(t *testing.T) {
		for _, tc := range []struct {
			name            string
			strings, counts []uint64
			allocation      uint64
		}{
			{"string-overflow", []uint64{1 << 32}, nil, ^uint64(0)},
			{"count-overflow", nil, []uint64{1 << 32}, ^uint64(0)},
			{"allocation-overflow", []uint64{100}, nil, 64},
			{"fixed-header-overflow", nil, nil, 1},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := checkedWireSize(tc.strings, tc.counts, tc.allocation); err == nil {
					t.Fatal("unchecked wire size accepted")
				}
			})
		}
	})
}
