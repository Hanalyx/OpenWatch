package worker

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/Hanalyx/openwatch/internal/transactionlog"
	"github.com/google/uuid"
)

// @spec api-remediation
// @ac AC-22
func TestMutationWorkerRetainsFailedPartial(t *testing.T) {
	t.Run("api-remediation/AC-22", func(t *testing.T) {
		pool := dbtest.FreshPool(t)
		host := seedHost(t, pool, seedUniqueUser(t, pool))
		recorder := &emitRecorder{}
		svc := recordingSvc(pool, recorder)
		request := seedApprovedRequest(t, pool, svc, host, "mutation-fixture")
		txn := uuid.New()
		var calls atomic.Int64
		exec := kensa.NewExecutor(nil, recorder.executorEmit()).WithRemediateFunc(func(context.Context, uuid.UUID, string) (*kensa.RemediationRunResult, kensa.FailureReason, error) {
			calls.Add(1)
			return &kensa.RemediationRunResult{HostID: host, RuleID: "mutation-fixture", Transactions: []kensa.RemediationTxn{{TxnID: txn, Status: "committed", Evidence: []byte(`{"returned_progress":1}`)}}}, kensa.ReasonKensaError, errors.New("engine failed after returning progress")
		}, noopRollback())
		key := remediationKey(t)
		enqueueRemediationJob(t, pool, key, request, host, "mutation-fixture")
		job, ctx, err := queue.Dequeue(context.Background(), pool)
		if err != nil {
			t.Fatal(err)
		}
		w := NewRemediationWorker(RemediationConfig{Pool: pool, Executor: exec, Service: svc, Writer: transactionlog.NewWriter(pool, recorder.writerEmit()), QueueKey: key, Emit: recorder.Emit()})
		w.ProcessJob(ctx, job)
		if calls.Load() != 1 {
			t.Errorf("engine calls=%d", calls.Load())
		}
		if n := journalCount(t, pool, request); n != 1 {
			t.Errorf("partial journal rows=%d, want 1", n)
		}
		if st := requestStatus(t, pool, request); st == "executed" {
			t.Error("failed partial promoted to executed")
		}
		if st, exists := ruleStateStatus(t, pool, host, "mutation-fixture"); exists && st == "pass" {
			t.Error("failed partial projected pass")
		}
	})
}
