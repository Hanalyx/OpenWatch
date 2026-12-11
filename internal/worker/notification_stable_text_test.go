// @spec api-remediation
//
// AC traceability (this file):
//
//	AC-27  TestRemediationWorker_NotificationsCarryStableTextOnly

package worker

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	kensaapi "github.com/Hanalyx/kensa/api"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Hanalyx/openwatch/internal/auth"
	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/Hanalyx/openwatch/internal/notifyfeed"
	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/Hanalyx/openwatch/internal/transactionlog"
)

// sentinel stands for engine text that must never reach the bell: host
// paths and internals. Each case puts it in the engine error or the
// result's Err.
const sentinel = "SENTINEL-kensa-internal-/etc/x"

const notifyGuidance = "An automated fix did not complete successfully. Review the host and re-run or remediate manually."

// processOne dequeues one job and runs it through the worker. Main kept it
// in evidence_key_unavailable_test.go, which the protected path retired.
func processOne(t *testing.T, pool *pgxpool.Pool, rw *RemediationWorker) {
	t.Helper()
	job, jobCtx, err := queue.Dequeue(context.Background(), pool)
	if err != nil {
		t.Fatalf("dequeue: %v", err)
	}
	rw.ProcessJob(jobCtx, job)
}

// jobLastError and enqueueRollbackJob came from the same retired file.
func jobLastError(t *testing.T, pool *pgxpool.Pool, id uuid.UUID) string {
	t.Helper()
	var s string
	if err := pool.QueryRow(context.Background(),
		`SELECT COALESCE(last_error, '') FROM job_queue WHERE id = $1`, id).Scan(&s); err != nil {
		t.Fatalf("read last_error: %v", err)
	}
	return s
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

// notifyRecipient grants a user a role that holds remediation:execute, so
// the projector writes that user a row.
func notifyRecipient(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	roles := auth.RolesWithPermission(auth.RemediationExecute)
	if len(roles) == 0 {
		t.Fatal("no role holds remediation:execute")
	}
	// Not seedUser: its username is a time-based prefix that can repeat
	// within one millisecond.
	id := uuid.New()
	if _, err := pool.Exec(context.Background(),
		`INSERT INTO users (id, username, email, password_hash) VALUES ($1, $2, $3, $4)`,
		id, "notify-recipient-"+id.String(), "recipient@example.com", "argon2id$dummy"); err != nil { // pragma: allowlist secret
		t.Fatalf("seed recipient: %v", err)
	}
	if _, err := pool.Exec(context.Background(),
		`INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2)`, id, string(roles[0])); err != nil {
		t.Fatalf("grant %s: %v", roles[0], err)
	}
}

// storedNotifications returns every remediation_failed row's title and body.
func storedNotifications(t *testing.T, pool *pgxpool.Pool) []string {
	t.Helper()
	rows, err := pool.Query(context.Background(),
		`SELECT title, body FROM notifications WHERE kind = 'remediation_failed'`)
	if err != nil {
		t.Fatalf("read notifications: %v", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var title, body string
		if err := rows.Scan(&title, &body); err != nil {
			t.Fatalf("scan notification: %v", err)
		}
		out = append(out, title+"\n"+body)
	}
	return out
}

func checkStoredNotification(t *testing.T, pool *pgxpool.Pool, wantReason string) {
	t.Helper()
	got := storedNotifications(t, pool)
	if len(got) != 1 {
		t.Fatalf("notification rows = %d, want 1: %q", len(got), got)
	}
	if strings.Contains(got[0], sentinel) {
		t.Errorf("the stored notification carries engine text: %q", got[0])
	}
	want := notifyGuidance + " Reason: " + wantReason
	if body := got[0][strings.Index(got[0], "\n")+1:]; body != want {
		t.Errorf("body = %q, want %q", body, want)
	}
}

// @ac AC-27
// AC-27, stable text only: whatever Kensa or the engine reported, the bell
// gets a fixed message per outcome. Kensa's text stays on the request's
// review note (execute) and in the job's last_error (rollback).
func TestRemediationWorker_NotificationsCarryStableTextOnly(t *testing.T) {
	t.Run("api-remediation/AC-27", func(t *testing.T) {
		const ruleID = "audit-sudo-log"
		const (
			execFailed   = "Remediation did not complete. Open the request for the reason."
			execPartial  = "Remediation did not complete, and the host may have been changed. Inspect this host and open the request for the reason."
			rollbackNot  = "rollback did not restore the host. The request stays executed; the job's error has the reason."
			rollbackPart = "rollback restored the host only in part. Inspect this host. The request stays executed; the job's error has the reason."
		)

		kensaResult := func(txn kensaapi.TransactionResult) kensa.RemediateFunc {
			return func(ctx context.Context, h uuid.UUID, r string) (*kensa.RemediationRunResult, kensa.FailureReason, error) {
				now := time.Now().UTC()
				txn.TransactionID = uuid.Must(uuid.NewV7())
				txn.StartedAt, txn.FinishedAt = now, now
				return kensa.NewRemediationRunResult(h, r, now, now,
					&kensaapi.RemediationResult{Transactions: []kensaapi.TransactionResult{txn}}), "", nil
			}
		}
		execCase := func(t *testing.T, exec *kensa.Executor, wantReason string) {
			t.Helper()
			pool := freshPool(t)
			notifyRecipient(t, pool)
			hostID := seedHost(t, pool, seedUser(t, pool))
			rec := &emitRecorder{}
			svc := recordingSvc(pool, rec)
			reqID := seedApprovedRequest(t, pool, svc, hostID, ruleID)
			key := remediationKey(t)
			rw := NewRemediationWorker(RemediationConfig{
				Pool: pool, Service: svc, QueueKey: key, Emit: rec.Emit(),
				Governance: notifyfeed.NewGovernanceProjector(notifyfeed.NewStore(pool)),
				Executor:   exec,
				Writer:     transactionlog.NewWriter(pool, rec.writerEmit()),
			})
			enqueueRemediationJob(t, pool, key, reqID, hostID, ruleID)
			processOne(t, pool, rw)
			checkStoredNotification(t, pool, wantReason)
		}
		base := func() *kensa.Executor {
			return kensa.NewExecutor(stubBridge{plain: []byte("x")}, nil)
		}

		t.Run("execute_held_host", func(t *testing.T) {
			execCase(t, base().WithRemediateFunc(kensaResult(kensaapi.TransactionResult{
				Status: kensaapi.StatusErrored, HostUnchanged: true, Error: errors.New(sentinel),
			}), noopRollback()), execFailed)
		})
		t.Run("execute_unconfirmed_host", func(t *testing.T) {
			execCase(t, base().WithRemediateFunc(kensaResult(kensaapi.TransactionResult{
				Status: kensaapi.StatusErrored, HostUnchanged: false, Error: errors.New(sentinel),
			}), noopRollback()), execPartial)
		})
		t.Run("execute_engine_error", func(t *testing.T) {
			fn := func(ctx context.Context, h uuid.UUID, r string) (*kensa.RemediationRunResult, kensa.FailureReason, error) {
				return nil, kensa.ReasonKensaError, errors.New(sentinel)
			}
			execCase(t, base().WithRemediateFunc(fn, noopRollback()), execFailed)
		})
		rollbackCase := func(t *testing.T, exec func(*emitRecorder) *kensa.Executor, wantReason string, detailInJob bool) {
			t.Helper()
			actor := uuid.New()
			rec, reqID, pool := runExecute(t, "committed", actor)
			notifyRecipient(t, pool)
			hostID, rid := requestHostAndRule(t, pool, reqID)
			key := remediationKey(t)
			rw := NewRemediationWorker(RemediationConfig{
				Pool: pool, Service: recordingSvc(pool, rec), QueueKey: key, Emit: rec.Emit(),
				Governance: notifyfeed.NewGovernanceProjector(notifyfeed.NewStore(pool)),
				Executor:   exec(rec),
				Writer:     transactionlog.NewWriter(pool, rec.writerEmit()),
			})
			jobID := enqueueRollbackJob(t, pool, key, reqID, hostID, rid)
			processOne(t, pool, rw)
			checkStoredNotification(t, pool, wantReason)
			// Kensa's detail is not lost: the job's error keeps it. (An
			// engine error is already mapped to a fixed text by the
			// executor, so there is none to keep.)
			if detailInJob && !strings.Contains(jobLastError(t, pool, jobID), sentinel) {
				t.Errorf("job last_error = %q, want it to keep the engine's detail", jobLastError(t, pool, jobID))
			}
		}
		withRollback := func(rb kensa.RollbackFunc) func(*emitRecorder) *kensa.Executor {
			return func(rec *emitRecorder) *kensa.Executor {
				return kensa.NewExecutor(stubBridge{plain: []byte("x")}, rec.executorEmit()).
					WithRemediateFunc(fakeRemediate("committed", new(atomic.Int64)), rb)
			}
		}

		t.Run("rollback_failed_with_detail", func(t *testing.T) {
			rollbackCase(t, withRollback(func(ctx context.Context, h uuid.UUID, txn uuid.UUID) (*kensa.RollbackRunResult, kensa.FailureReason, error) {
				return &kensa.RollbackRunResult{Status: "failed", Err: sentinel}, "", nil
			}), rollbackNot, true)
		})
		t.Run("rollback_partially_restored", func(t *testing.T) {
			rollbackCase(t, withRollback(func(ctx context.Context, h uuid.UUID, txn uuid.UUID) (*kensa.RollbackRunResult, kensa.FailureReason, error) {
				return &kensa.RollbackRunResult{Status: "partially_restored", Err: sentinel}, "", nil
			}), rollbackPart, true)
		})
		t.Run("rollback_engine_error", func(t *testing.T) {
			rollbackCase(t, withRollback(func(ctx context.Context, h uuid.UUID, txn uuid.UUID) (*kensa.RollbackRunResult, kensa.FailureReason, error) {
				return nil, kensa.ReasonKensaError, errors.New(sentinel)
			}), rollbackNot, false)
		})
	})
}
