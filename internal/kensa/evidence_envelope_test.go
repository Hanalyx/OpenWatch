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

// countingNumber stands in for one number inside a fixture envelope. Its
// MarshalJSON emits the number's original token and counts each time
// encoding/json visits it, so every serialization of the envelope is counted,
// however it is called.
type countingNumber struct {
	token  json.Number
	visits *int
}

func (c countingNumber) MarshalJSON() ([]byte, error) {
	*c.visits++
	return []byte(c.token), nil
}

// @ac AC-08
// mapTxns serializes a typed envelope exactly once and returns those bytes as
// both the envelope bytes and the projection.
func TestMapTxns_EnvelopeSerializedOnce(t *testing.T) {
	t.Run("system-remediation-evidence/AC-08", func(t *testing.T) {
		vs, err := evidencecheck.NumericVectors()
		if err != nil {
			t.Fatalf("vectors: %v", err)
		}
		v := vs["v2/number-exponent"]
		var env kensaapi.EvidenceEnvelope
		dec := json.NewDecoder(bytes.NewReader(v.Envelope))
		dec.UseNumber()
		if err := dec.Decode(&env); err != nil {
			t.Fatalf("decode fixture into api.EvidenceEnvelope: %v", err)
		}
		if len(env.PreStateBundle) != 1 {
			t.Fatalf("fixture has %d pre-states, want 1", len(env.PreStateBundle))
		}
		tok, ok := env.PreStateBundle[0].Data["number"].(json.Number)
		if !ok {
			t.Fatal("fixture pre-state has no number to count with")
		}
		visits := 0
		env.PreStateBundle[0].Data["number"] = countingNumber{token: tok, visits: &visits}
		out := mapTxns([]kensaapi.TransactionResult{{
			TransactionID: env.TransactionID, Status: kensaapi.StatusCommitted, Envelope: &env,
		}})
		if visits != 1 {
			t.Errorf("envelope serialized %d times, want exactly 1", visits)
		}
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
}

// @ac AC-11
// Without an envelope mapTxns returns the summary and no envelope bytes.
func TestMapTxns_SummaryWithoutEnvelope(t *testing.T) {
	t.Run("system-remediation-evidence/AC-11", func(t *testing.T) {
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
}
