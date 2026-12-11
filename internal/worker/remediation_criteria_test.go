// @spec api-remediation
//
// Worker criteria added by the v1.9.0 concrete backfill (DSN-gated). Each
// test exercises a clause the earlier worker tests did not reach.
//
//	AC-07  TestRemediationWorker_CommittedJournalColumns
//	AC-07  TestRemediationWorker_HostSideFailureIsFailedNoFlip
//	AC-08  TestRemediationWorker_BusyHostRequeues
//	AC-09  TestRemediationWorker_StagedDoesNotFlipAndRollsBackFromItsRow
//	AC-17  TestRemediationWorker_RollbackEventRetainsActor
package worker

import (
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/Hanalyx/openwatch/internal/remediation"
	"github.com/Hanalyx/openwatch/internal/transactionlog"
)

// remediateWithTxn returns a RemediateFunc producing one transaction with the
// given status and id.
func remediateWithTxn(status string, txnID uuid.UUID, calls *atomic.Int64) kensa.RemediateFunc {
	return func(ctx context.Context, hostID uuid.UUID, ruleID string) (*kensa.RemediationRunResult, kensa.FailureReason, error) {
		calls.Add(1)
		ev, _ := json.Marshal(map[string]string{"status": status})
		return &kensa.RemediationRunResult{
			HostID: hostID, RuleID: ruleID, StartedAt: time.Now().UTC(), CompletedAt: time.Now().UTC(),
			Transactions: []kensa.RemediationTxn{{TxnID: txnID, Status: status, Evidence: ev}},
		}, "", nil
	}
}

// recordingRollback records the transaction handle it was asked to revert.
func recordingRollback(got *uuid.UUID) kensa.RollbackFunc {
	return func(ctx context.Context, hostID, txnID uuid.UUID) (*kensa.RollbackRunResult, kensa.FailureReason, error) {
		*got = txnID
		return &kensa.RollbackRunResult{Status: "rolled_back"}, "", nil
	}
}

type remHarness struct {
	pool   *pgxpool.Pool
	rec    *emitRecorder
	svc    *remediation.Service
	key    []byte
	hostID uuid.UUID
}

func newRemHarness(t *testing.T) *remHarness {
	t.Helper()
	pool := freshPool(t)
	user := seedUser(t, pool)
	rec := &emitRecorder{}
	return &remHarness{pool: pool, rec: rec, svc: recordingSvc(pool, rec), key: remediationKey(t), hostID: seedHost(t, pool, user)}
}

func (h *remHarness) worker(exec *kensa.Executor) *RemediationWorker {
	return NewRemediationWorker(RemediationConfig{
		Pool: h.pool, Executor: exec, Service: h.svc,
		Writer:   transactionlog.NewWriter(h.pool, h.rec.writerEmit()),
		QueueKey: h.key, Emit: h.rec.Emit(),
	})
}

func (h *remHarness) executor(rem kensa.RemediateFunc, rb kensa.RollbackFunc) *kensa.Executor {
	return kensa.NewExecutor(stubBridge{plain: []byte("x")}, h.rec.executorEmit()).WithRemediateFunc(rem, rb)
}

// run enqueues one signed job and drives it through ProcessJob.
func (h *remHarness) run(t *testing.T, rw *RemediationWorker, p RemediationPayload) uuid.UUID {
	t.Helper()
	ctx := correlation.Set(context.Background(), correlation.Generate("test"))
	jobID, err := queue.Enqueue(ctx, h.pool, RemediationJobType, MarshalRemediationJob(h.key, p))
	if err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	job, jobCtx, err := queue.Dequeue(context.Background(), h.pool)
	if err != nil {
		t.Fatalf("dequeue: %v", err)
	}
	if job.ID != jobID {
		t.Fatal("dequeued a different job than the one enqueued")
	}
	rw.ProcessJob(jobCtx, job)
	return jobID
}

func reviewNote(t *testing.T, pool *pgxpool.Pool, id uuid.UUID) string {
	t.Helper()
	var note string
	if err := pool.QueryRow(context.Background(),
		`SELECT coalesce(review_note, '') FROM remediation_requests WHERE id = $1`, id).Scan(&note); err != nil {
		t.Fatalf("read review_note: %v", err)
	}
	return note
}

// @ac AC-07
// AC-07: a committed execute journals one row whose phase_result is committed
// and whose kensa_txn_id is the transaction Kensa returned.
func TestRemediationWorker_CommittedJournalColumns(t *testing.T) {
	t.Run("api-remediation/AC-07", func(t *testing.T) {
		h := newRemHarness(t)
		const ruleID = "sshd-permit-root-no"
		reqID := seedApprovedRequest(t, h.pool, h.svc, h.hostID, ruleID)
		txnID := uuid.MustParse("0193a5c2-0000-7000-8000-000000000701")
		var calls atomic.Int64
		h.run(t, h.worker(h.executor(remediateWithTxn("committed", txnID, &calls), noopRollback())),
			RemediationPayload{RequestID: reqID, HostID: h.hostID, RuleID: ruleID, Action: RemediationActionExecute})

		var phase, kensaTxn string
		if err := h.pool.QueryRow(context.Background(),
			`SELECT phase_result, coalesce(kensa_txn_id, '') FROM remediation_transactions WHERE request_id = $1`,
			reqID).Scan(&phase, &kensaTxn); err != nil {
			t.Fatalf("read journal row: %v", err)
		}
		if phase != "committed" {
			t.Errorf("phase_result = %q, want committed", phase)
		}
		if kensaTxn != txnID.String() {
			t.Error("kensa_txn_id is not the transaction Kensa returned")
		}
		if st := requestStatus(t, h.pool, reqID); st != "executed" {
			t.Errorf("request status = %q, want executed", st)
		}
	})
}

// @ac AC-07
// AC-07: a host-side failure (an executor error that is not a lost race for
// the host) drives the request to failed, journals nothing and flips nothing.
// The note does not claim the host is unchanged: the engine failed, so
// OpenWatch cannot know how far it got.
func TestRemediationWorker_HostSideFailureIsFailedNoFlip(t *testing.T) {
	t.Run("api-remediation/AC-07", func(t *testing.T) {
		h := newRemHarness(t)
		const ruleID = "auditd-enabled"
		reqID := seedApprovedRequest(t, h.pool, h.svc, h.hostID, ruleID)
		var calls atomic.Int64
		unreachable := func(ctx context.Context, hostID uuid.UUID, ruleID string) (*kensa.RemediationRunResult, kensa.FailureReason, error) {
			calls.Add(1)
			return nil, kensa.ReasonKensaError, errors.New("ssh: connect: no route to host")
		}
		jobID := h.run(t, h.worker(h.executor(unreachable, noopRollback())),
			RemediationPayload{RequestID: reqID, HostID: h.hostID, RuleID: ruleID, Action: RemediationActionExecute})

		if calls.Load() != 1 {
			t.Fatalf("remediate calls = %d, want 1", calls.Load())
		}
		if st := requestStatus(t, h.pool, reqID); st != "failed" {
			t.Errorf("request status = %q, want failed", st)
		}
		if note := reviewNote(t, h.pool, reqID); note != "Remediation stopped after an engine failure. Host changes may have occurred." {
			t.Errorf("review_note = %q, want the engine-failure sentence", note)
		}
		if n := journalCount(t, h.pool, reqID); n != 0 {
			t.Errorf("journal rows = %d, want 0", n)
		}
		if _, ok := ruleStateStatus(t, h.pool, h.hostID, ruleID); ok {
			t.Error("host_rule_state row exists for the rule; a host-side failure must flip nothing")
		}
		if js := jobStatus(t, h.pool, jobID); js != queue.StatusCompleted {
			t.Errorf("job status = %q, want completed", js)
		}
	})
}

// pendingRemediationJobs counts remediation jobs still waiting, and how many
// of those are held back to a future available_at.
func pendingRemediationJobs(t *testing.T, pool *pgxpool.Pool) (pending, deferred int) {
	t.Helper()
	if err := pool.QueryRow(context.Background(), `
		SELECT count(*), count(*) FILTER (WHERE available_at > now())
		  FROM job_queue WHERE job_type = 'remediation' AND status = 'pending'`).Scan(&pending, &deferred); err != nil {
		t.Fatalf("count pending jobs: %v", err)
	}
	return pending, deferred
}

// @ac AC-08
// AC-08: a second execute on a busy host requeues with a backoff instead of
// failing. Two ways a host is busy: another request is already executing on
// it, or the executor's per-host guard is held when this one reaches it.
func TestRemediationWorker_BusyHostRequeues(t *testing.T) {
	t.Run("api-remediation/AC-08", func(t *testing.T) {
		t.Run("executing_request_on_host", func(t *testing.T) {
			h := newRemHarness(t)
			const ruleID = "rule-busy"
			reqID := seedApprovedRequest(t, h.pool, h.svc, h.hostID, ruleID)
			other := seedApprovedRequest(t, h.pool, h.svc, h.hostID, "rule-other")
			if _, err := h.svc.MarkExecuting(context.Background(), other); err != nil {
				t.Fatalf("mark other executing: %v", err)
			}
			var calls atomic.Int64
			jobID := h.run(t, h.worker(h.executor(remediateWithTxn("committed", uuid.New(), &calls), noopRollback())),
				RemediationPayload{RequestID: reqID, HostID: h.hostID, RuleID: ruleID, Action: RemediationActionExecute})

			if calls.Load() != 0 {
				t.Errorf("remediate calls = %d, want 0 while the host is busy", calls.Load())
			}
			if st := requestStatus(t, h.pool, reqID); st != "approved" {
				t.Errorf("request status = %q, want approved", st)
			}
			if js := jobStatus(t, h.pool, jobID); js != queue.StatusCompleted {
				t.Errorf("original job status = %q, want completed", js)
			}
			if pending, deferred := pendingRemediationJobs(t, h.pool); pending != 1 || deferred != 1 {
				t.Errorf("requeued jobs = %d pending, %d deferred; want 1 and 1", pending, deferred)
			}
		})

		t.Run("lost_race_for_host_guard", func(t *testing.T) {
			h := newRemHarness(t)
			const ruleID = "rule-race"
			reqID := seedApprovedRequest(t, h.pool, h.svc, h.hostID, ruleID)
			entered, release := make(chan struct{}), make(chan struct{})
			var calls atomic.Int64
			blocking := func(ctx context.Context, hostID uuid.UUID, r string) (*kensa.RemediationRunResult, kensa.FailureReason, error) {
				if calls.Add(1) == 1 {
					close(entered)
					<-release
				}
				return &kensa.RemediationRunResult{HostID: hostID, RuleID: r}, "", nil
			}
			exec := h.executor(blocking, noopRollback())
			holder := make(chan error, 1)
			go func() { _, err := exec.Remediate(context.Background(), h.hostID, "rule-holder"); holder <- err }()
			<-entered

			jobID := h.run(t, h.worker(exec),
				RemediationPayload{RequestID: reqID, HostID: h.hostID, RuleID: ruleID, Action: RemediationActionExecute})
			close(release)
			if err := <-holder; err != nil {
				t.Fatalf("guard holder: %v", err)
			}

			if calls.Load() != 1 {
				t.Errorf("remediate calls = %d, want 1 (the holder only)", calls.Load())
			}
			if st := requestStatus(t, h.pool, reqID); st != "approved" {
				t.Errorf("request status = %q, want approved (reverted from executing)", st)
			}
			if js := jobStatus(t, h.pool, jobID); js != queue.StatusCompleted {
				t.Errorf("original job status = %q, want completed", js)
			}
			if pending, deferred := pendingRemediationJobs(t, h.pool); pending != 1 || deferred != 1 {
				t.Errorf("requeued jobs = %d pending, %d deferred; want 1 and 1", pending, deferred)
			}
		})
	})
}

// @ac AC-09
// AC-09: a staged execute does not flip the rule to pass, and a rollback of
// it resolves the transaction handle from the staged journal row.
func TestRemediationWorker_StagedDoesNotFlipAndRollsBackFromItsRow(t *testing.T) {
	t.Run("api-remediation/AC-09", func(t *testing.T) {
		h := newRemHarness(t)
		const ruleID = "audit-immutable"
		reqID := seedApprovedRequest(t, h.pool, h.svc, h.hostID, ruleID)
		txnID := uuid.MustParse("0193a5c2-0000-7000-8000-000000000901")
		var calls atomic.Int64
		var reverted uuid.UUID
		rw := h.worker(h.executor(remediateWithTxn("staged", txnID, &calls), recordingRollback(&reverted)))
		h.run(t, rw, RemediationPayload{RequestID: reqID, HostID: h.hostID, RuleID: ruleID, Action: RemediationActionExecute})

		if st := requestStatus(t, h.pool, reqID); st != "staged" {
			t.Fatalf("request status = %q, want staged", st)
		}
		if _, ok := ruleStateStatus(t, h.pool, h.hostID, ruleID); ok {
			t.Error("host_rule_state row exists for the rule; staged has not converged and must not flip")
		}

		// No txn id in the payload: the worker must resolve it from the
		// staged row.
		h.run(t, rw, RemediationPayload{RequestID: reqID, HostID: h.hostID, RuleID: ruleID, Action: RemediationActionRollback})
		if reverted != txnID {
			t.Error("rollback did not resolve the staged journal row's transaction handle")
		}
		if st := requestStatus(t, h.pool, reqID); st != "rolled_back" {
			t.Errorf("request status after rollback = %q, want rolled_back", st)
		}
	})
}

// @ac AC-17
// AC-17: the rolled-back terminal event keeps the initiating user, and a
// rollback no user initiated is recorded as system with no actor id.
func TestRemediationWorker_RollbackEventRetainsActor(t *testing.T) {
	t.Run("api-remediation/AC-17", func(t *testing.T) {
		for _, c := range []struct {
			name     string
			actor    uuid.UUID
			wantType string
			wantID   string
		}{
			{"user", uuid.MustParse("0193a5c2-0000-7000-8000-000000001701"), "user", "0193a5c2-0000-7000-8000-000000001701"},
			{"system", uuid.Nil, "system", ""},
		} {
			t.Run(c.name, func(t *testing.T) {
				h := newRemHarness(t)
				const ruleID = "audit-sudo-log"
				reqID := seedApprovedRequest(t, h.pool, h.svc, h.hostID, ruleID)
				var calls atomic.Int64
				var reverted uuid.UUID
				rw := h.worker(h.executor(remediateWithTxn("committed", uuid.New(), &calls), recordingRollback(&reverted)))
				h.run(t, rw, RemediationPayload{RequestID: reqID, HostID: h.hostID, RuleID: ruleID,
					Action: RemediationActionExecute, ActorID: c.actor})
				h.run(t, rw, RemediationPayload{RequestID: reqID, HostID: h.hostID, RuleID: ruleID,
					Action: RemediationActionRollback, ActorID: c.actor})

				ev, _ := terminalDetail(t, h.rec, audit.RemediationRolledBack)
				if ev.ActorType != c.wantType || ev.ActorID != c.wantID {
					t.Errorf("rolled_back actor = (%q, %q), want (%q, %q)", ev.ActorType, ev.ActorID, c.wantType, c.wantID)
				}
			})
		}
	})
}
