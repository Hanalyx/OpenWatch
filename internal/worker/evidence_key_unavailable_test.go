// @spec system-kensa-evidence-key

package worker

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/Hanalyx/openwatch/internal/remediation"
	"github.com/Hanalyx/openwatch/internal/transactionlog"
)

// processOne dequeues the next job and runs it through rw.
func processOne(t *testing.T, pool *pgxpool.Pool, rw *RemediationWorker) {
	t.Helper()
	job, jobCtx, err := queue.Dequeue(context.Background(), pool)
	if err != nil {
		t.Fatalf("dequeue: %v", err)
	}
	rw.ProcessJob(jobCtx, job)
}

func requestNote(t *testing.T, pool *pgxpool.Pool, id uuid.UUID) string {
	t.Helper()
	var note string
	if err := pool.QueryRow(context.Background(),
		`SELECT COALESCE(review_note, '') FROM remediation_requests WHERE id = $1`, id).Scan(&note); err != nil {
		t.Fatalf("read review_note: %v", err)
	}
	return note
}

func jobLastError(t *testing.T, pool *pgxpool.Pool, id uuid.UUID) string {
	t.Helper()
	var s string
	if err := pool.QueryRow(context.Background(),
		`SELECT COALESCE(last_error, '') FROM job_queue WHERE id = $1`, id).Scan(&s); err != nil {
		t.Fatalf("read last_error: %v", err)
	}
	return s
}

// @ac AC-06
// When startup could not compose remediation, a claimed execute job fails
// its request with the stable reason, before any host contact.
func TestRemediationWorker_ApplyRefused_FailsBeforeHost(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-06", func(t *testing.T) {
		const key = "/etc/openwatch/keys/kensa-evidence.key"
		cases := []struct{ code, message string }{
			{kensa.EvidenceKeyMissing, "the Kensa evidence signing key " + key + " does not exist"},
			{kensa.EvidenceKeyNotConfigured, "no Kensa evidence signing key is configured"},
			{kensa.EvidencePublicKeyMissing, "the public key for the Kensa evidence signing key " + key + " (key ID ab12) is not in /etc/openwatch/keys/kensa-evidence-public"},
			{kensa.EvidenceKeyUnreadable, "the Kensa evidence signing key " + key + " cannot be read"},
			{kensa.RuleCorpusUnavailable, "the Kensa rule corpus is not loaded on this server"},
		}
		for _, c := range cases {
			t.Run(c.code, func(t *testing.T) {
				pool := freshPool(t)
				user := seedUser(t, pool)
				hostID := seedHost(t, pool, user)
				const ruleID = "sshd-permit-root-no"

				rec := &emitRecorder{}
				svc := recordingSvc(pool, rec)
				reqID := seedApprovedRequest(t, pool, svc, hostID, ruleID)

				// A remediate seam that would count a host contact. It must
				// not be reachable once remediation is marked unavailable.
				var calls atomic.Int64
				exec := kensa.NewExecutor(stubBridge{plain: []byte("x")}, rec.executorEmit()).
					WithRemediateFunc(fakeRemediate("committed", &calls), noopRollback()).
					WithRemediationUnavailable(c.code, c.message)
				qkey := remediationKey(t)
				rw := NewRemediationWorker(RemediationConfig{
					Pool: pool, Executor: exec, Service: svc,
					Writer:   transactionlog.NewWriter(pool, rec.writerEmit()),
					QueueKey: qkey, Emit: rec.Emit(),
				})

				jobID := enqueueRemediationJob(t, pool, qkey, reqID, hostID, ruleID)
				processOne(t, pool, rw)

				if calls.Load() != 0 {
					t.Errorf("remediate calls = %d, want 0 (no host contact)", calls.Load())
				}
				if st := requestStatus(t, pool, reqID); st != string(remediation.StatusFailed) {
					t.Errorf("request status = %q, want failed", st)
				}
				wantNote := "Remediation did not start: " + c.message + ". No host change was made."
				note := requestNote(t, pool, reqID)
				if note != wantNote {
					t.Errorf("review_note = %q, want %q", note, wantNote)
				}
				for _, raw := range []string{"permission denied", "lstat", "open ", "kensa:"} {
					if strings.Contains(note, raw) {
						t.Errorf("review_note %q carries raw error text %q", note, raw)
					}
				}
				if n := journalCount(t, pool, reqID); n != 0 {
					t.Errorf("journal rows = %d, want 0", n)
				}
				if js := jobStatus(t, pool, jobID); js != queue.StatusCompleted {
					t.Errorf("job status = %q, want completed", js)
				}
				_, detail := terminalDetail(t, rec, audit.RemediationExecuted)
				if detail["outcome"] != "failed" || detail["reason_code"] != c.code {
					t.Errorf("audit detail = %v, want outcome failed and reason_code %s", detail, c.code)
				}
			})
		}
	})
}

// countingRollback records each rollback handle it is called with.
func countingRollback(calls *atomic.Int64, handle *atomic.Value) kensa.RollbackFunc {
	return func(ctx context.Context, hostID uuid.UUID, txnID uuid.UUID) (*kensa.RollbackRunResult, kensa.FailureReason, error) {
		calls.Add(1)
		handle.Store(txnID)
		return &kensa.RollbackRunResult{Status: "rolled_back"}, "", nil
	}
}

func enqueueRollbackJob(t *testing.T, pool *pgxpool.Pool, key []byte, requestID, hostID uuid.UUID, ruleID string) uuid.UUID {
	t.Helper()
	body := MarshalRemediationJob(key, RemediationPayload{
		RequestID: requestID, HostID: hostID, RuleID: ruleID, Action: RemediationActionRollback,
	})
	id, err := queue.Enqueue(correlation.Set(context.Background(), correlation.Generate("test")), pool, RemediationJobType, body)
	if err != nil {
		t.Fatalf("enqueue rollback: %v", err)
	}
	return id
}

// @ac AC-07
// A refused rollback says it did not start and leaves the apply record
// intact; once remediation is available the same handle rolls back.
func TestRemediationWorker_RollbackRefused_PreservesApply(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-07", func(t *testing.T) {
		pool := freshPool(t)
		user := seedUser(t, pool)
		hostID := seedHost(t, pool, user)
		const ruleID = "sshd-permit-root-no"
		rec := &emitRecorder{}
		svc := recordingSvc(pool, rec)
		reqID := seedApprovedRequest(t, pool, svc, hostID, ruleID)
		qkey := remediationKey(t)
		base := kensa.NewExecutor(stubBridge{plain: []byte("x")}, rec.executorEmit())
		worker := func(exec *kensa.Executor) *RemediationWorker {
			return NewRemediationWorker(RemediationConfig{
				Pool: pool, Executor: exec, Service: svc,
				Writer:   transactionlog.NewWriter(pool, rec.writerEmit()),
				QueueKey: qkey, Emit: rec.Emit(),
			})
		}

		// Apply commits one transaction: the record a rollback must keep.
		var applied atomic.Int64
		enqueueRemediationJob(t, pool, qkey, reqID, hostID, ruleID)
		processOne(t, pool, worker(base.WithRemediateFunc(fakeRemediate("committed", &applied), noopRollback())))
		if st := requestStatus(t, pool, reqID); st != string(remediation.StatusExecuted) {
			t.Fatalf("setup: request status = %q, want executed", st)
		}
		handle, ok, err := svc.FirstReversibleTxn(context.Background(), reqID)
		if err != nil || !ok {
			t.Fatalf("setup: no reversible transaction: %v", err)
		}
		noteBefore := requestNote(t, pool, reqID)

		// Rollback while remediation is unavailable.
		var rolled atomic.Int64
		var got atomic.Value
		const message = "the Kensa evidence signing key /etc/openwatch/keys/kensa-evidence.key does not exist"
		refused := enqueueRollbackJob(t, pool, qkey, reqID, hostID, ruleID)
		processOne(t, pool, worker(base.WithRemediateFunc(fakeRemediate("committed", &applied), countingRollback(&rolled, &got)).
			WithRemediationUnavailable(kensa.EvidenceKeyMissing, message)))

		if rolled.Load() != 0 {
			t.Errorf("rollback calls = %d, want 0 (no host contact)", rolled.Load())
		}
		if st := requestStatus(t, pool, reqID); st != string(remediation.StatusExecuted) {
			t.Errorf("request status = %q, want executed", st)
		}
		if note := requestNote(t, pool, reqID); note != noteBefore {
			t.Errorf("review_note changed to %q", note)
		}
		if n := journalCount(t, pool, reqID); n != 1 {
			t.Errorf("journal rows = %d, want 1", n)
		}
		if h, ok, _ := svc.FirstReversibleTxn(context.Background(), reqID); !ok || h != handle {
			t.Errorf("recovery handle = %v (%v), want %v", h, ok, handle)
		}
		if js := jobStatus(t, pool, refused); js != queue.StatusFailed {
			t.Errorf("job status = %q, want failed", js)
		}
		if le := jobLastError(t, pool, refused); le != "rollback did not start: "+message {
			t.Errorf("job last_error = %q, want %q", le, "rollback did not start: "+message)
		}
		_, detail := terminalDetail(t, rec, audit.RemediationRolledBack)
		if detail["outcome"] != "not_started" || detail["reason_code"] != kensa.EvidenceKeyMissing {
			t.Errorf("audit detail = %v, want outcome not_started and reason_code %s", detail, kensa.EvidenceKeyMissing)
		}

		// The key is restored: the same handle rolls back.
		enqueueRollbackJob(t, pool, qkey, reqID, hostID, ruleID)
		processOne(t, pool, worker(base.WithRemediateFunc(fakeRemediate("committed", &applied), countingRollback(&rolled, &got))))
		if rolled.Load() != 1 {
			t.Fatalf("rollback calls = %d, want 1", rolled.Load())
		}
		if h := got.Load().(uuid.UUID); h != handle {
			t.Errorf("rollback handle = %v, want %v", h, handle)
		}
		if st := requestStatus(t, pool, reqID); st != string(remediation.StatusRolledBack) {
			t.Errorf("request status = %q, want rolled_back", st)
		}
	})
}
