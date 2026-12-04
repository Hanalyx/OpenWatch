// @spec system-remediation-evidence

package kensa

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/google/uuid"

	kensaapi "github.com/Hanalyx/kensa/api"

	"github.com/Hanalyx/openwatch/internal/remediation/evidencecheck"
)

// @ac AC-08
// mapTxns serializes a typed envelope once and returns those bytes as both
// the envelope bytes and the projection; without an envelope it returns a
// summary and no envelope bytes.
func TestMapTxns_EnvelopeBytes(t *testing.T) {
	t.Run("system-remediation-evidence/AC-08", func(t *testing.T) {
		vs, err := evidencecheck.NumericVectors()
		if err != nil {
			t.Fatalf("vectors: %v", err)
		}
		t.Run("signed_v2", func(t *testing.T) {
			v := vs["v2/number-exponent"]
			var env kensaapi.EvidenceEnvelope
			dec := json.NewDecoder(bytes.NewReader(v.Envelope))
			dec.UseNumber()
			if err := dec.Decode(&env); err != nil {
				t.Fatalf("decode fixture into api.EvidenceEnvelope: %v", err)
			}
			out := mapTxns([]kensaapi.TransactionResult{{
				TransactionID: env.TransactionID, Status: kensaapi.StatusCommitted, Envelope: &env,
			}})
			if len(out) != 1 {
				t.Fatalf("mapTxns returned %d transactions, want 1", len(out))
			}
			if out[0].EnvelopeRaw == nil {
				t.Fatal("EnvelopeRaw is nil for a transaction with an envelope")
			}
			if !bytes.Equal(out[0].EnvelopeRaw, out[0].Evidence) {
				t.Errorf("EnvelopeRaw (%d bytes) and Evidence (%d bytes) differ; want one serialization",
					len(out[0].EnvelopeRaw), len(out[0].Evidence))
			}
			res, err := evidencecheck.Verify(out[0].EnvelopeRaw, v.PublicKey)
			if err != nil {
				t.Fatalf("EnvelopeRaw verification: %v", err)
			}
			if res.SchemaVersion != "v2" {
				t.Errorf("schema_version %q, want v2", res.SchemaVersion)
			}
		})
		t.Run("no_envelope", func(t *testing.T) {
			id := uuid.MustParse("3c2b1a09-8f7e-4d6c-b5a4-938271605f4e")
			out := mapTxns([]kensaapi.TransactionResult{{TransactionID: id, Status: kensaapi.StatusErrored}})
			if len(out) != 1 {
				t.Fatalf("mapTxns returned %d transactions, want 1", len(out))
			}
			if out[0].EnvelopeRaw != nil {
				t.Errorf("EnvelopeRaw is %d bytes, want nil without an envelope", len(out[0].EnvelopeRaw))
			}
			var summary map[string]any
			if err := json.Unmarshal(out[0].Evidence, &summary); err != nil {
				t.Fatalf("summary is not a JSON object: %v", err)
			}
			want := map[string]any{"transaction_id": id.String(), "status": "errored", "steps": float64(0)}
			if len(summary) != len(want) {
				t.Errorf("summary has %d keys, want %d", len(summary), len(want))
			}
			for k, w := range want {
				if summary[k] != w {
					t.Errorf("summary %s does not match", k)
				}
			}
		})
	})
}
