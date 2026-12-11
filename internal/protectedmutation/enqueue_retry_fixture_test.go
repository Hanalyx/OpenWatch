//go:build openwatch_adapter_fixture

package protectedmutation

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/mutationjob"
	"github.com/google/uuid"
)

// @spec api-remediation
// @ac AC-36
func TestMutationRollbackImplicitRetry(t *testing.T) {
	t.Run("api-remediation/AC-36", func(t *testing.T) {
		for _, staged := range []bool{false, true} {
			t.Run(fmt.Sprint(staged), func(t *testing.T) {
				f, _, _, claim, _ := preparedRollback(t, true, staged)
				request := EnqueueRequest{RequestID: f.request, TargetTxnID: claim.state.payload.TargetTxnID, Kind: mutationjob.Rollback, Actor: audit.SystemActor()}
				explicit, e := f.store.Enqueue(f.ctx, request)
				if e != nil || !explicit.Existing {
					t.Fatal(explicit, e)
				}
				request.TargetTxnID = uuid.Nil
				for range 3 {
					got, e := f.store.Enqueue(f.ctx, request)
					if e != nil || !got.Existing || got.ActionID != explicit.ActionID || got.JobID != explicit.JobID {
						t.Error("implicit retry lost original identity", got, e)
					}
				}
				var before []byte
				if e = f.pool.QueryRow(f.ctx, "SELECT payload FROM job_queue WHERE id=$1", explicit.JobID).Scan(&before); e != nil {
					t.Fatal(e)
				}
				request.Actor = audit.Actor{Type: audit.ActorUser, ID: uuid.NewString()}
				if _, e = f.store.Enqueue(f.ctx, request); !errors.Is(e, ErrTerminalConflict) {
					t.Fatal("implicit retry accepted a different actor", e)
				}
				request.Actor = audit.SystemActor()
				request.TargetTxnID = uuid.New()
				if _, e = f.store.Enqueue(f.ctx, request); e == nil {
					t.Fatal("foreign explicit target reused original action")
				}
				var after []byte
				var actions, jobs, intents int
				if e = f.pool.QueryRow(f.ctx, "SELECT payload,(SELECT count(*) FROM mutation_actions WHERE request_id=$2 AND kind='rollback'),(SELECT count(*) FROM job_queue WHERE job_type='remediation'),(SELECT count(*) FROM audit_events WHERE action='remediation.rolled_back' AND detail->>'outcome'='queued') FROM job_queue WHERE id=$1", explicit.JobID, f.request).Scan(&after, &actions, &jobs, &intents); e != nil {
					t.Fatal(e)
				}
				if string(before) != string(after) || actions != 1 || jobs != 2 || intents != 1 {
					t.Fatal("retry rewrote payload or duplicated effects", actions, jobs, intents)
				}
			})
		}
	})
}

// @spec api-remediation
// @ac AC-36
func TestMutationConcurrentRollbackImplicitEnqueue(t *testing.T) {
	t.Run("api-remediation/AC-36", func(t *testing.T) {
		f, _, op, claim, frozen := mutationTerminalFixture(t, false)
		if _, e := f.store.Finalize(f.ctx, claim, frozen); e != nil {
			t.Fatal(e)
		}
		_ = op.Close()
		target := frozen.state.input.Execution.Apply.Transactions[0].TxnID
		ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
		defer cancel()
		blocker, e := f.pool.Begin(ctx)
		if e != nil {
			t.Fatal(e)
		}
		defer func() { _ = blocker.Rollback(context.Background()) }()
		if _, e = blocker.Exec(ctx, "SELECT id FROM remediation_requests WHERE id=$1 FOR UPDATE", f.request); e != nil {
			t.Fatal(e)
		}
		const count = 2
		results := make(chan EnqueueResult, count)
		failures := make(chan error, count)
		var wg sync.WaitGroup
		for range count {
			wg.Add(1)
			go func() {
				defer wg.Done()
				request := EnqueueRequest{RequestID: f.request, Kind: mutationjob.Rollback, Actor: audit.SystemActor()}
				r, e := f.store.Enqueue(ctx, request)
				if e != nil {
					failures <- e
				} else {
					results <- r
				}
			}()
		}
		deadline := time.Now().Add(3 * time.Second)
		waiting := 0
		for time.Now().Before(deadline) {
			if e = f.pool.QueryRow(ctx, "SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND query='SELECT host_id,rule_id,status FROM remediation_requests WHERE id=$1 FOR UPDATE'").Scan(&waiting); e != nil {
				t.Fatal(e)
			}
			if waiting == count {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if waiting != count {
			t.Fatal("enqueue callers did not reach request barrier", waiting)
		}
		if e = blocker.Commit(ctx); e != nil {
			t.Fatal(e)
		}
		wg.Wait()
		close(results)
		close(failures)
		for e := range failures {
			t.Error("concurrent retry failed", e)
		}
		var first EnqueueResult
		fresh, total := 0, 0
		for r := range results {
			if total == 0 {
				first = r
			}
			total++
			if !r.Existing {
				fresh++
			}
			if r.ActionID != first.ActionID || r.JobID != first.JobID {
				t.Fatal("concurrent retry changed identity", first, r)
			}
		}
		if total != count || fresh != 1 {
			t.Fatal("concurrent enqueue created or lost work", total, fresh)
		}
		var actions, intents, entries, receipts int
		var actual uuid.UUID
		if e = f.pool.QueryRow(ctx, "SELECT target_txn_id,(SELECT count(*) FROM mutation_actions WHERE request_id=$2 AND kind='rollback'),(SELECT count(*) FROM audit_events WHERE action='remediation.rolled_back' AND detail->>'outcome'='queued'),(SELECT count(*) FROM mutation_entries),(SELECT count(*) FROM mutation_receipts) FROM mutation_actions WHERE id=$1", first.ActionID, f.request).Scan(&actual, &actions, &intents, &entries, &receipts); e != nil || actual != target || actions != 1 || intents != 1 || entries != 1 || receipts != 1 {
			t.Fatal("enqueue repeated execution or selected a new target", actual, actions, intents, entries, receipts, e)
		}
	})
}

// @spec api-remediation
// @ac AC-36
func TestMutationRollbackRetryLocksQueueBeforeRequest(t *testing.T) {
	t.Run("api-remediation/AC-36", func(t *testing.T) {
		f, _, _, claim, _ := preparedRollback(t, true)
		ctx, cancel := context.WithTimeout(f.ctx, 6*time.Second)
		defer cancel()
		blocker, e := f.pool.Begin(ctx)
		if e != nil {
			t.Fatal(e)
		}
		defer func() { _ = blocker.Rollback(context.Background()) }()
		if _, e = blocker.Exec(ctx, "SELECT id FROM job_queue WHERE id=$1 FOR UPDATE", claim.Lease().JobID); e != nil {
			t.Fatal(e)
		}
		done := make(chan error, 1)
		go func() {
			_, e := f.store.Enqueue(ctx, EnqueueRequest{RequestID: f.request, Kind: mutationjob.Rollback, Actor: audit.SystemActor()})
			done <- e
		}()
		deadline := time.Now().Add(3 * time.Second)
		waiting := false
		for time.Now().Before(deadline) {
			if e = f.pool.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND query='SELECT id FROM job_queue WHERE id=$1 FOR UPDATE')").Scan(&waiting); e != nil {
				t.Fatal(e)
			}
			if waiting {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if !waiting {
			t.Fatal("implicit retry did not acquire queue prefix before request")
		}
		requestLock, e := f.pool.Begin(ctx)
		if e != nil {
			t.Fatal(e)
		}
		defer func() { _ = requestLock.Rollback(context.Background()) }()
		if _, e = requestLock.Exec(ctx, "SELECT id FROM remediation_requests WHERE id=$1 FOR UPDATE NOWAIT", f.request); e != nil {
			t.Fatal("retry holds request while waiting on queue", e)
		}
		if e = requestLock.Commit(ctx); e != nil {
			t.Fatal(e)
		}
		if e = blocker.Commit(ctx); e != nil {
			t.Fatal(e)
		}
		if e = <-done; e != nil {
			t.Fatal("queue-first retry failed", e)
		}
	})
}
