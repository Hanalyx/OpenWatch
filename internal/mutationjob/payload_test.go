package mutationjob

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/google/uuid"
)

// @spec api-remediation
// @ac AC-36
func TestMutationJobV2(t *testing.T) {
	t.Run("api-remediation/AC-36", func(t *testing.T) {
		key := bytes.Repeat([]byte{0x42}, 32)
		p := Payload{ActionID: uuid.New(), RequestID: uuid.New(), HostID: uuid.New(), Kind: Apply, RuleID: "rule-fixture", Actor: audit.Actor{Type: audit.ActorAPIKey, ID: uuid.NewString()}}
		raw, err := Marshal(key, p)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := Verify(key, raw)
		if err != nil || decoded != p {
			t.Fatalf("roundtrip: %+v %v", decoded, err)
		}
		var fields map[string]any
		if err = json.Unmarshal(raw, &fields); err != nil {
			t.Fatal(err)
		}
		for _, field := range []string{"action_id", "request_id", "host_id", "rule_id", "actor_id", "actor_type", "kind"} {
			copy := map[string]any{}
			for k, v := range fields {
				copy[k] = v
			}
			copy[field] = "changed"
			changed, _ := json.Marshal(copy)
			if _, err = Verify(key, changed); err == nil {
				t.Errorf("accepted modified %s", field)
			}
		}
		if _, err = Verify(key, append([]byte(`{"action_id":"`+uuid.NewString()+`",`), raw[1:]...)); err == nil {
			t.Error("duplicate key accepted")
		}
		if _, err = Verify(key, []byte(strings.Replace(string(raw), `"version":2`, `"version":1`, 1))); err == nil {
			t.Error("legacy version accepted")
		}
		if _, err = Verify(bytes.Repeat([]byte{0x41}, 32), raw); err == nil {
			t.Error("wrong key accepted")
		}
		p.Kind = Rollback
		p.TargetTxnID = uuid.New()
		raw, err = Marshal(key, p)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := Verify(key, raw); err != nil || got != p {
			t.Fatal("rollback target changed", err)
		}
		p.TargetTxnID = uuid.Nil
		if _, err = Marshal(key, p); err == nil {
			t.Error("targetless rollback accepted")
		}
	})
}

// @spec api-remediation
// @ac AC-36
func TestMutationJobIndependentVectors(t *testing.T) {
	t.Run("api-remediation/AC-36", func(t *testing.T) {
		raw, e := os.ReadFile("testdata/v2_vectors.json")
		if e != nil {
			t.Fatal(e)
		}
		var vectors []struct {
			Envelope envelope `json:"envelope"`
			BytesHex string   `json:"bytes_hex"`
			SHA256   string   `json:"sha256"`
		}
		if e = json.Unmarshal(raw, &vectors); e != nil || len(vectors) != 4 {
			t.Fatal(e)
		}
		for _, v := range vectors {
			encoded, e := json.Marshal(v.Envelope)
			if e != nil {
				t.Fatal(e)
			}
			p, e := Verify(bytes.Repeat([]byte{0x42}, 32), encoded)
			if e != nil {
				t.Fatal("independent tag rejected", e)
			}
			binary, e := encode(p)
			if e != nil {
				t.Fatal(e)
			}
			digest := sha256.Sum256(binary)
			if hex.EncodeToString(binary) != v.BytesHex || hex.EncodeToString(digest[:]) != v.SHA256 {
				t.Fatal("signed layout drifted")
			}
			round, e := Marshal(bytes.Repeat([]byte{0x42}, 32), p)
			if e != nil || !bytes.Equal(round, encoded) {
				t.Fatal("independent envelope mismatch", e)
			}
			fields := map[string]json.RawMessage{}
			if e = json.Unmarshal(encoded, &fields); e != nil {
				t.Fatal(e)
			}
			for key := range fields {
				copy := map[string]json.RawMessage{}
				for k, value := range fields {
					if k != key {
						copy[k] = value
					}
				}
				missing, _ := json.Marshal(copy)
				if _, e = Verify(bytes.Repeat([]byte{0x42}, 32), missing); e == nil {
					t.Error("missing field accepted", key)
				}
			}
		}
	})
}
