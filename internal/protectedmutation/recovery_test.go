package protectedmutation

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/mutationresult"
	"github.com/Hanalyx/openwatch/internal/queue"
)

// @spec api-remediation
// @ac AC-35
func TestMutationRecordOnlyAndSignals(t *testing.T) {
	t.Run("api-remediation/AC-35", func(t *testing.T) {
		f := newStoreFixture(t, true)
		c, op, claim := fixtureOperation(t, f)
		calls := 0
		c.state.run = func(context.Context, *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
			calls++
			return nil, nil, errors.New("uncertain remote result")
		}
		_, _ = c.Apply(f.ctx, op)
		out, _ := op.Finish(nil)
		frozen, e := f.store.FreezeTerminal(claim, out)
		if e != nil {
			t.Fatal(e)
		}
		var result FinalizeResult
		e = claim.state.budget.Record(func(ctx context.Context) error {
			var e error
			result, e = f.store.RecordFrozen(ctx, claim, frozen)
			return e
		})
		if e != nil {
			t.Fatal(e)
		}
		e = claim.state.budget.Record(func(ctx context.Context) error {
			r, e := f.store.RecordFrozen(ctx, claim, frozen)
			if e == nil && !r.Replayed {
				t.Fatal("retry ran writers")
			}
			return e
		})
		if e != nil {
			t.Fatal(e)
		}
		permit, ok, e := f.store.ClaimSignals(f.ctx, result.Receipt)
		if e != nil || !ok {
			t.Fatal(ok, e)
		}
		emitted := 0
		copied := permit
		fn := func(Signal) { emitted++ }
		if !permit.Consume(fn) || copied.Consume(fn) || emitted != 1 {
			t.Fatal("signal replay")
		}
		if _, ok, e = f.store.ClaimSignals(f.ctx, result.Receipt); e != nil || ok {
			t.Fatal("claim replay", ok, e)
		}
		if calls != 1 {
			t.Fatal("engine replay", calls)
		}
	})
}

// @spec system-job-queue
// @ac AC-18
func TestMutationPreEntryDeferral(t *testing.T) {
	t.Run("system-job-queue/AC-18", func(t *testing.T) {
		f := newStoreFixture(t, true)
		c, op, claim := fixtureOperation(t, f)
		guard, held, e := f.store.TryGuard(f.ctx, claim)
		if e != nil || !held {
			t.Fatal(held, e)
		}
		if _, e = c.Apply(f.ctx, op); !errors.Is(e, ErrPreEntryBusy) {
			t.Fatal(e)
		}
		out, _ := op.Finish(nil)
		_ = op.Close()
		_ = guard.Close()
		if e = f.store.DeferUnentered(f.ctx, claim, out, time.Now().Add(time.Second)); e != nil {
			t.Fatal(e)
		}
		var status string
		var count int
		e = f.pool.QueryRow(f.ctx, "SELECT status,(SELECT count(*) FROM mutation_entries WHERE action_id=$2) FROM job_queue WHERE id=$1", claim.state.lease.JobID, claim.state.payload.ActionID).Scan(&status, &count)
		if e != nil || status != "pending" || count != 0 {
			t.Fatal(status, count, e)
		}
		if e = f.store.DeferUnentered(f.ctx, claim, out, time.Now().Add(time.Second)); e == nil {
			t.Fatal("lease reused")
		}
	})
}

// @spec api-remediation
// @ac AC-35
func TestMutationExpiredEntryRecovery(t *testing.T) {
	t.Run("api-remediation/AC-35", func(t *testing.T) {
		f := newStoreFixture(t, true)
		f.ceiling = 12 * time.Second
		c, op, claim := fixtureOperation(t, f)
		calls := 0
		c.state.run = func(context.Context, *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
			calls++
			return nil, nil, errors.New("completion unavailable")
		}
		_, _ = c.Apply(f.ctx, op)
		out, _ := op.Finish(nil)
		frozen, e := f.store.FreezeTerminal(claim, out)
		if e != nil {
			t.Fatal(e)
		}
		_ = op.Close()
		early, e := f.store.ReconcileUnknown(f.ctx, 10)
		if e != nil || early.Recorded != 0 {
			t.Fatal("recovered before original end", early, e)
		}
		timer := time.NewTimer(time.Until(claim.state.budget.Bounds().End) + 20*time.Millisecond)
		defer timer.Stop()
		<-timer.C
		recovered, e := f.store.ReconcileUnknown(f.ctx, 10)
		if e != nil || recovered.Recorded != 1 {
			t.Fatal(recovered, e)
		}
		var verdict, reason string
		var held bool
		e = f.pool.QueryRow(f.ctx, `SELECT r.decision,r.reason,h.active_entry_id IS NOT NULL FROM mutation_receipts r JOIN mutation_actions a ON a.id=r.action_id JOIN mutation_host_heads h ON h.host_record_id=a.host_record_id WHERE r.action_id=$1`, claim.state.payload.ActionID).Scan(&verdict, &reason, &held)
		if e != nil || verdict != "progress_unknown" || reason != "recording_unknown" || !held {
			t.Fatal(verdict, reason, held, e)
		}
		if _, e = f.store.Finalize(f.ctx, claim, frozen); !errors.Is(e, ErrTerminalConflict) {
			t.Fatal("late frozen result replaced unknown", e)
		}
		if _, e = c.Apply(f.ctx, op); e == nil || calls != 1 {
			t.Fatal("execution recovered", calls, e)
		}
		again, e := f.store.ReconcileUnknown(f.ctx, 10)
		if e != nil || again.Recorded != 0 {
			t.Fatal(again, e)
		}
	})
}

// @spec system-job-queue
// @ac AC-18
func TestMutationRecordOnlyCannotDeferIntoAuthority(t *testing.T) {
	t.Run("system-job-queue/AC-18", func(t *testing.T) {
		f := newStoreFixture(t, true)
		c, _, original := fixtureOperation(t, f)
		job := &queue.Job{ID: original.Lease().JobID, LeaseToken: original.Lease().Token, JobType: "remediation", CorrelationID: original.state.correlation}
		if e := f.pool.QueryRow(f.ctx, "SELECT payload FROM job_queue WHERE id=$1", job.ID).Scan(&job.Payload); e != nil {
			t.Fatal(e)
		}
		verified, e := f.store.VerifyJob(job)
		if e != nil {
			t.Fatal(e)
		}
		budget, e := credprotect.NewMutationBudget(f.ctx, time.Minute)
		if e != nil {
			t.Fatal(e)
		}
		defer budget.Close()
		rebound, e := f.store.BindClaim(f.ctx, job, verified, budget)
		if e != nil || !rebound.RecordOnly {
			t.Fatal("rebound restored authority", e)
		}
		op, _ := c.Prepare(f.ctx, rebound.Claim, rebound.Budget)
		if op == nil {
			t.Fatal("missing record-only outcome")
		}
		out, _ := op.Finish(ErrPreEntryBusy)
		_ = op.Close()
		if e = f.store.DeferUnentered(f.ctx, rebound.Claim, out, time.Now().Add(time.Second)); e == nil {
			t.Fatal("record-only claim regained execution eligibility by deferral")
		}
		var status string
		if e = f.pool.QueryRow(f.ctx, "SELECT status FROM job_queue WHERE id=$1", job.ID).Scan(&status); e != nil || status != "processing" {
			t.Fatal(status, e)
		}
	})
}

// @spec system-worker-subcommand
// @ac AC-25
func TestMutationUnboundDequeueRecovery(t *testing.T) {
	t.Run("system-worker-subcommand/AC-25", func(t *testing.T) {
		f := newStoreFixture(t, true)
		action := f.enqueue(t)
		job, _, e := queue.Dequeue(f.ctx, f.pool)
		if e != nil {
			t.Fatal(e)
		}
		early, e := f.store.ReconcileUnknown(f.ctx, 10)
		if e != nil || early.Recorded != 0 {
			t.Fatal("live unbound dequeue retired", early, e)
		}
		// Simulate a process dying immediately after an old authenticated dequeue.
		// There is no claim, budget tuple, entry, result or replacement authority.
		if _, e = f.pool.Exec(f.ctx, "UPDATE job_queue SET locked_at=clock_timestamp()-interval '6 minutes' WHERE id=$1", job.ID); e != nil {
			t.Fatal(e)
		}
		recovered, e := f.store.ReconcileUnknown(f.ctx, 10)
		if e != nil || recovered.Recorded != 1 {
			t.Fatal("unbound dequeue remained stuck", recovered, e)
		}
		var verdict, reason, verification, status string
		var timed, entered bool
		e = f.pool.QueryRow(f.ctx, `SELECT r.decision,r.reason,c.verification,q.status,a.start_ns IS NOT NULL,EXISTS(SELECT 1 FROM mutation_entries WHERE action_id=a.id) FROM mutation_actions a JOIN mutation_receipts r ON r.action_id=a.id JOIN mutation_claims c ON c.id=r.claim_id JOIN job_queue q ON q.id=a.job_id WHERE a.id=$1`, action.ActionID).Scan(&verdict, &reason, &verification, &status, &timed, &entered)
		if e != nil || verdict != "not_started" || reason != "recording_unknown" || verification != "rejected" || status != "failed" || timed || entered {
			t.Fatal(verdict, reason, verification, status, timed, entered, e)
		}
	})
}

// @spec system-kensa-executor
// @ac AC-35
func TestMutationTerminalCannotOutliveOriginalEnd(t *testing.T) {
	t.Run("system-kensa-executor/AC-35", func(t *testing.T) {
		f := newStoreFixture(t, true)
		f.ceiling = 11 * time.Second
		c, op, claim := fixtureOperation(t, f)
		c.state.run = func(context.Context, *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
			return nil, nil, errors.New("fixture unknown")
		}
		_, _ = c.Apply(f.ctx, op)
		out, _ := op.Finish(nil)
		frozen, e := f.store.FreezeTerminal(claim, out)
		if e != nil {
			t.Fatal(e)
		}
		timer := time.NewTimer(time.Until(claim.state.budget.Bounds().End) + time.Millisecond)
		defer timer.Stop()
		<-timer.C
		if _, e = f.store.Finalize(f.ctx, claim, frozen); e == nil {
			t.Fatal("new receipt committed after original End")
		}
		var count int
		if e = f.pool.QueryRow(f.ctx, "SELECT count(*) FROM mutation_receipts").Scan(&count); e != nil || count != 0 {
			t.Fatal("late terminal effects", count, e)
		}
	})
}
