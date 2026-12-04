// @spec system-remediation-evidence

package worker

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/Hanalyx/openwatch/internal/remediation"
	"github.com/Hanalyx/openwatch/internal/remediation/evidencecheck"
	"github.com/Hanalyx/openwatch/internal/transactionlog"
)

// @ac AC-09
// The worker passes the adapter's envelope bytes to the writer unchanged, so
// the reader returns bytes that verify after a full job.
func TestRemediationWorker_KeepsEnvelopeBytes(t *testing.T) {
	t.Run("system-remediation-evidence/AC-09", func(t *testing.T) {
		vs, err := evidencecheck.NumericVectors()
		if err != nil {
			t.Fatalf("vectors: %v", err)
		}
		v := vs["v2/float-exponent"]
		pool := freshPool(t)
		user := seedUser(t, pool)
		hostID := seedHost(t, pool, user)
		const ruleID = "ev-ac09"
		rec := &emitRecorder{}
		svc := recordingSvc(pool, rec)
		reqID := seedApprovedRequest(t, pool, svc, hostID, ruleID)

		rem := func(ctx context.Context, h uuid.UUID, r string) (*kensa.RemediationRunResult, kensa.FailureReason, error) {
			now := time.Now().UTC()
			return &kensa.RemediationRunResult{
				HostID: h, RuleID: r, StartedAt: now, CompletedAt: now,
				Transactions: []kensa.RemediationTxn{{
					TxnID: uuid.MustParse("11111111-2222-3333-4444-555555555555"), Status: "committed",
					Evidence: bytes.Clone(v.Envelope), EnvelopeRaw: bytes.Clone(v.Envelope),
				}},
			}, "", nil
		}
		exec := kensa.NewExecutor(stubBridge{plain: []byte("x")}, rec.executorEmit()).
			WithRemediateFunc(rem, noopRollback())
		key := remediationKey(t)
		rw := NewRemediationWorker(RemediationConfig{
			Pool: pool, Executor: exec, Service: svc,
			Writer: transactionlog.NewWriter(pool, rec.writerEmit()), QueueKey: key, Emit: rec.Emit(),
		})
		enqueueRemediationJob(t, pool, key, reqID, hostID, ruleID)
		job, jobCtx, err := queue.Dequeue(context.Background(), pool)
		if err != nil {
			t.Fatalf("dequeue: %v", err)
		}
		rw.ProcessJob(jobCtx, job)

		if st := requestStatus(t, pool, reqID); st != "executed" {
			t.Errorf("request status %q, want executed", st)
		}
		got, err := svc.TransactionEvidence(context.Background(), reqID)
		if err != nil {
			t.Fatalf("reader: %v", err)
		}
		if len(got) != 1 {
			t.Fatalf("reader returned %d records, want 1", len(got))
		}
		res, verr := evidencecheck.Verify(got[0].Bytes, v.PublicKey)
		if verr != nil {
			t.Errorf("signature verification failed: %v", verr)
		} else if res.SchemaVersion != "v2" {
			t.Errorf("schema_version %q, want v2", res.SchemaVersion)
		}
		if !bytes.Equal(got[0].Bytes, v.Envelope) {
			t.Errorf("reader bytes: %d bytes, want the %d bytes the adapter returned", len(got[0].Bytes), len(v.Envelope))
		}
		if got[0].Form != remediation.EvidenceSignedOriginal {
			t.Errorf("form %q, want %q", got[0].Form, remediation.EvidenceSignedOriginal)
		}
	})
}
