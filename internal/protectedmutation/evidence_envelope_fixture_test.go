//go:build openwatch_adapter_fixture

package protectedmutation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	kensaapi "github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/openwatch/internal/mutationresult"
	"github.com/Hanalyx/openwatch/internal/remediation"
	"github.com/Hanalyx/openwatch/internal/remediation/evidencecheck"
	gossh "github.com/gliderlabs/ssh"
	"github.com/google/uuid"
)

// envelopeApply runs a protected apply whose engine returns txns, converted by
// the same function the native engine path uses, and freezes its terminal.
// The error joins the Apply, Finish and FreezeTerminal errors; frozen is usable
// whenever FreezeTerminal succeeded.
func envelopeApply(t *testing.T, txns ...kensaapi.TransactionResult) (*storeFixture, Claim, FrozenTerminal, error) {
	t.Helper()
	f, c, op, claim, _ := networkMutation(t, func(s gossh.Session) {
		if s.RawCommand() == "cat /etc/os-release" {
			_, _ = fmt.Fprintln(s, "fixture-os")
		} else {
			_, _ = fmt.Fprintln(s, "0")
		}
		_ = s.Exit(0)
	})
	if _, e := f.pool.Exec(f.ctx, `INSERT INTO host_rule_state(host_id,rule_id,current_status,severity,last_scan_id,last_checked_at,first_seen_at,last_changed_at,framework_refs) VALUES($1,'mutation-fixture','fail','critical',$2,now(),now(),now(),'{"fixture":["control"]}')`, f.host, uuid.New()); e != nil {
		t.Fatal(e)
	}
	c.state.run = func(ctx context.Context, o *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
		factory, e := newMutationFactory(o)
		if e != nil {
			return nil, nil, e
		}
		transport, e := factory.Connect(ctx, o.hostConfig())
		if e != nil {
			return nil, nil, e
		}
		defer transport.Close()
		if _, e = transport.Run(ctx, "cat /etc/os-release"); e != nil {
			return nil, nil, e
		}
		result := &mutationresult.ApplyResult{HostID: f.host, RuleID: "mutation-fixture"}
		for _, raw := range txns {
			txn, e := nativeApplyTransaction(raw)
			if e != nil {
				return nil, nil, e
			}
			result.Transactions = append(result.Transactions, txn)
		}
		return result, nil, nil
	}
	_, applyErr := c.Apply(f.ctx, op)
	out, finishErr := op.Finish(nil)
	frozen, freezeErr := f.store.FreezeTerminal(claim, out)
	return f, claim, frozen, errors.Join(applyErr, finishErr, freezeErr)
}

// signedVector decodes a Kensa vector into the engine's envelope type and
// returns it with the bytes the protected path serializes from it.
func signedVector(t *testing.T, v evidencecheck.Vector) (*kensaapi.EvidenceEnvelope, []byte) {
	t.Helper()
	env, err := evidencecheck.Decode(v.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return env, raw
}

var numberSpelling = regexp.MustCompile(`"number":\s*(-?[0-9][0-9eE+.\-]*)`)

func wantNumber(t *testing.T, what string, b []byte, token string) {
	t.Helper()
	for _, m := range numberSpelling.FindAllSubmatch(b, -1) {
		if string(m[1]) == token {
			return
		}
	}
	t.Errorf("%s: no number spelled %s", what, token)
}

func wantVerified(t *testing.T, what string, b []byte, v evidencecheck.Vector, schema string) {
	t.Helper()
	res, err := evidencecheck.Verify(b, v.PublicKey)
	if err != nil {
		t.Errorf("%s: signature verification failed: %v", what, err)
		return
	}
	if res.SchemaVersion != schema {
		t.Errorf("%s: schema_version %q, want %q", what, res.SchemaVersion, schema)
	}
}

// @spec system-remediation-evidence
// @ac AC-23
// The protected journal writer stores the envelope bytes the native path
// serialized, and every place that reads the sealed input back keeps them.
func TestProtectedWriterStoresEnvelopeBytes(t *testing.T) {
	t.Run("system-remediation-evidence/AC-23", func(t *testing.T) {
		numeric, err := evidencecheck.NumericVectors()
		if err != nil {
			t.Fatal(err)
		}
		negativeZero, err := evidencecheck.NegativeZeroV1Vector()
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			name, schema, token string
			v                   evidencecheck.Vector
		}{
			{"v2-number-exponent", "v2", "1e20", numeric["v2/number-exponent"]},
			{"v1-negative-zero", "v1", "-0", negativeZero},
		} {
			t.Run(c.name, func(t *testing.T) {
				env, want := signedVector(t, c.v)
				wantNumber(t, "serialized envelope", want, c.token)
				wantVerified(t, "serialized envelope", want, c.v, c.schema)
				f, claim, frozen, err := envelopeApply(t, kensaapi.TransactionResult{TransactionID: env.TransactionID, Status: kensaapi.StatusCommitted, Envelope: env})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := f.store.Finalize(f.ctx, claim, frozen); err != nil {
					t.Fatal(err)
				}

				var stored []byte
				var projection string
				if err := f.pool.QueryRow(f.ctx, `SELECT evidence_envelope_raw, evidence::text FROM remediation_transactions WHERE request_id=$1`, f.request).Scan(&stored, &projection); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(stored, want) {
					t.Fatalf("journal evidence_envelope_raw is %d bytes, want the %d serialized bytes", len(stored), len(want))
				}
				wantNumber(t, "journal evidence_envelope_raw", stored, c.token)
				wantVerified(t, "journal evidence_envelope_raw", stored, c.v, c.schema)

				got, err := remediation.NewService(f.pool, nil).TransactionEvidence(f.ctx, f.request)
				if err != nil {
					t.Fatal(err)
				}
				if len(got) != 1 || got[0].Form != remediation.EvidenceSignedOriginal || !bytes.Equal(got[0].Bytes, want) {
					t.Fatalf("reader returned %d records, first form %q", len(got), firstForm(got))
				}

				// Rebuild in Go: the receipt's sealed input decoded from input_bytes.
				receipt, found, err := f.store.Lookup(f.ctx, claim)
				if err != nil || !found {
					t.Fatal("receipt lookup", found, err)
				}
				apply := receipt.state.input.Execution.Apply
				if apply == nil || len(apply.Transactions) != 1 || !bytes.Equal(apply.Transactions[0].EnvelopeRaw, want) {
					t.Fatal("sealed input read back through the receipt lost the envelope bytes")
				}
				wantVerified(t, "receipt input", apply.Transactions[0].EnvelopeRaw, c.v, c.schema)

				// Rebuild in SQL: the sealed input parsed to JSONB by the
				// function the mutation triggers use.
				var fromJSONB []byte
				if err := f.pool.QueryRow(f.ctx, `SELECT decode(openwatch_mutation_document(input_bytes,'OW-MUTATION-INPUT/v1')->'execution'->'apply'->'Transactions'->0->>'envelope_raw','base64') FROM mutation_receipts WHERE action_id=$1`, claim.state.payload.ActionID).Scan(&fromJSONB); err != nil {
					t.Fatalf("envelope bytes from the JSONB parse of the sealed input: %v", err)
				}
				if !bytes.Equal(fromJSONB, want) {
					t.Fatal("JSONB parse of the sealed input changed the envelope bytes")
				}
				wantVerified(t, "sealed input via JSONB", fromJSONB, c.v, c.schema)
			})
		}
	})
}

func firstForm(got []remediation.TransactionEvidence) remediation.EvidenceForm {
	if len(got) == 0 {
		return ""
	}
	return got[0].Form
}

// @spec system-remediation-evidence
// @ac AC-24
// Envelope bytes signed for another transaction stop the whole terminal
// write: no journal row, no receipt, and the request is untouched.
func TestProtectedWriterRefusesForeignEnvelope(t *testing.T) {
	t.Run("system-remediation-evidence/AC-24", func(t *testing.T) {
		numeric, err := evidencecheck.NumericVectors()
		if err != nil {
			t.Fatal(err)
		}
		env, _ := signedVector(t, numeric["v2/number-exponent"])
		f, claim, frozen, err := envelopeApply(t, kensaapi.TransactionResult{TransactionID: uuid.New(), Status: kensaapi.StatusCommitted, Envelope: env})
		if err != nil {
			t.Fatal(err)
		}
		before := mutationTerminalSnapshot(t, f)
		if _, err := f.store.Finalize(f.ctx, claim, frozen); !errors.Is(err, remediation.ErrEvidenceMismatch) {
			t.Fatalf("Finalize error %v, want ErrEvidenceMismatch", err)
		}
		if string(before) != string(mutationTerminalSnapshot(t, f)) {
			t.Fatal("refused write left terminal effects")
		}
		var rows int
		if err := f.pool.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM remediation_transactions WHERE request_id=$1)+(SELECT count(*) FROM mutation_receipts WHERE action_id=$2)`, f.request, claim.state.payload.ActionID).Scan(&rows); err != nil || rows != 0 {
			t.Fatal("journal or receipt rows after refusal", rows, err)
		}
		// The refusal is deterministic, so the recording loop does not retry
		// it: it returns at once, outcome unknown, with the cause kept.
		deadline := time.Now().Add(5 * time.Second)
		if end := time.Unix(0, frozen.state.input.Bounds.End); end.Before(deadline) {
			deadline = end
		}
		window := time.Until(deadline)
		if window < time.Second {
			t.Fatalf("recording window %v is too short to tell a retry from a refusal", window)
		}
		ctx, cancel := context.WithDeadline(f.ctx, deadline)
		defer cancel()
		began := time.Now()
		_, err = f.store.RecordFrozen(ctx, claim, frozen)
		took := time.Since(began)
		if !errors.Is(err, ErrRecordingUnknown) || !errors.Is(err, remediation.ErrEvidenceMismatch) {
			t.Fatalf("RecordFrozen error %v, want ErrRecordingUnknown carrying ErrEvidenceMismatch", err)
		}
		if took > window/4 {
			t.Fatalf("RecordFrozen took %v of a %v recording window: the refusal was retried", took, window)
		}
		if string(before) != string(mutationTerminalSnapshot(t, f)) {
			t.Fatal("refused recording left terminal effects")
		}
	})
}

// sizedEnvelope is an unsigned envelope for txn whose JSON is about n bytes.
func sizedEnvelope(txn uuid.UUID, n int) *kensaapi.EvidenceEnvelope {
	pre := kensaapi.PreState{StepIndex: 0, Mechanism: "fixture", Capturable: true, Data: map[string]any{"padding": strings.Repeat("x", n)}}
	return &kensaapi.EvidenceEnvelope{SchemaVersion: "v2", TransactionID: txn, RuleID: "mutation-fixture", HostID: "mutation-host", PreStateBundle: []kensaapi.PreState{pre}, Decision: kensaapi.StatusCommitted}
}

// @spec system-remediation-evidence
// @ac AC-25
// Carrying the envelope bytes beside the projection counts against the 16 MiB
// sealed-input budget. Under it the bytes are stored; over it nothing is.
func TestProtectedWriterEnvelopeSizeBudget(t *testing.T) {
	t.Run("system-remediation-evidence/AC-25", func(t *testing.T) {
		const budget = 16 << 20
		for _, c := range []struct {
			name string
			size int
			fits bool
		}{
			// The fixture's sealed input is about 5.9 times the envelope:
			// Evidence, EnvelopeRaw in base64, and the native return (both
			// again) in base64. These sizes sit either side of 16 MiB.
			{"under", 2600 << 10, true},
			{"over", 2900 << 10, false},
		} {
			t.Run(c.name, func(t *testing.T) {
				txn := uuid.New()
				env := sizedEnvelope(txn, c.size)
				want, err := json.Marshal(env)
				if err != nil {
					t.Fatal(err)
				}
				f, claim, frozen, err := envelopeApply(t, kensaapi.TransactionResult{TransactionID: txn, Status: kensaapi.StatusCommitted, Envelope: env})
				if c.fits {
					if err != nil {
						t.Fatal(err)
					}
					t.Logf("envelope %d bytes, sealed input %d bytes of %d", len(want), len(frozen.state.raw), budget)
					if _, err := f.store.Finalize(f.ctx, claim, frozen); err != nil {
						t.Fatal(err)
					}
					var stored []byte
					if err := f.pool.QueryRow(f.ctx, `SELECT evidence_envelope_raw FROM remediation_transactions WHERE request_id=$1`, f.request).Scan(&stored); err != nil || !bytes.Equal(stored, want) {
						t.Fatal("envelope bytes under the budget not stored", len(stored), err)
					}
					return
				}
				t.Logf("envelope %d bytes: apply/finish/freeze error: %v", len(want), err)
				if frozen.state != nil {
					t.Logf("result_state %s, primary reason %s, sealed input %d bytes", frozen.state.input.Execution.ResultState, frozen.state.input.Execution.Failure.PrimaryReason, len(frozen.state.raw))
					if frozen.state.input.Execution.Apply != nil || frozen.state.input.Execution.ResultState == "captured_present" {
						t.Fatal("over-budget envelope sealed as captured")
					}
					if _, err := f.store.Finalize(f.ctx, claim, frozen); err != nil {
						t.Logf("Finalize of the over-budget terminal: %v", err)
					}
				} else if !errors.Is(err, ErrEvidenceUnavailable) {
					t.Fatal("FreezeTerminal failed for another reason", err)
				}
				var rows int
				if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM remediation_transactions WHERE request_id=$1 AND evidence_envelope_raw IS NOT NULL`, f.request).Scan(&rows); err != nil || rows != 0 {
					t.Fatal("over-budget envelope bytes stored", rows, err)
				}
			})
		}
	})
}
