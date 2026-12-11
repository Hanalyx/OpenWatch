//go:build openwatch_adapter_fixture

package protectedmutation

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credential"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/mutationresult"
	"github.com/Hanalyx/openwatch/internal/queue"
)

// @spec api-remediation
// @ac AC-35
func TestMutationConcurrentTerminalReceipt(t *testing.T) {
	t.Run("api-remediation/AC-35", func(t *testing.T) {
		f, _, _, claim, frozen := mutationTerminalFixture(t, false)
		var e error
		start := make(chan struct{})
		var wg sync.WaitGroup
		results := make(chan FinalizeResult, 8)
		failures := make(chan error, 8)
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				r, e := f.store.Finalize(f.ctx, claim, frozen)
				if e != nil {
					failures <- e
				} else {
					results <- r
				}
			}()
		}
		close(start)
		wg.Wait()
		close(results)
		close(failures)
		for e := range failures {
			t.Error(e)
		}
		fresh, replay := 0, 0
		var digest [32]byte
		for r := range results {
			if r.Replayed {
				replay++
			} else {
				fresh++
			}
			if digest == ([32]byte{}) {
				digest = r.Receipt.state.digest
			}
			if r.Receipt.state.digest != digest {
				t.Fatal("concurrent receipt changed")
			}
		}
		if fresh != 1 || replay != 7 {
			t.Fatal("terminal ownership was repeated", fresh, replay)
		}
		var receipts, journal, audits int
		if e = f.pool.QueryRow(f.ctx, "SELECT (SELECT count(*) FROM mutation_receipts),(SELECT count(*) FROM remediation_transactions),(SELECT count(*) FROM audit_events WHERE action='remediation.executed')").Scan(&receipts, &journal, &audits); e != nil || receipts != 1 || journal != 2 || audits != 2 {
			t.Fatal(receipts, journal, audits, e)
		}
	})
}

// @spec api-remediation
// @ac AC-34
func TestMutationConcurrentRollbackClaims(t *testing.T) {
	t.Run("api-remediation/AC-34", func(t *testing.T) {
		f, c, original, claim, _ := preparedRollback(t, true)
		var applyBefore string
		if e := f.pool.QueryRow(f.ctx, "SELECT to_jsonb(t)::text FROM remediation_transactions t WHERE id=(SELECT source_journal_id FROM mutation_actions WHERE id=$1)", claim.state.payload.ActionID).Scan(&applyBefore); e != nil {
			t.Fatal(e)
		}
		job := &queue.Job{ID: claim.Lease().JobID, LeaseToken: claim.Lease().Token, JobType: "remediation", CorrelationID: claim.state.correlation}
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
		second, e := f.store.BindClaim(f.ctx, job, verified, budget)
		if e != nil || !second.RecordOnly {
			t.Fatal("duplicate rollback gained authority", e)
		}
		duplicate, _ := c.Prepare(f.ctx, second.Claim, second.Budget)
		if duplicate == nil {
			t.Fatal("missing record-only handle")
		}
		defer func() { _ = duplicate.Close() }()
		var calls atomic.Int32
		entered, release := make(chan struct{}), make(chan struct{})
		c.state.run = func(ctx context.Context, o *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
			calls.Add(1)
			close(entered)
			select {
			case <-release:
			case <-ctx.Done():
			}
			return nil, &mutationresult.RollbackResult{Status: "partially_restored", Evidence: []byte(`{"fixture_partial":true}`)}, errors.New("synthetic restore stopped")
		}
		done := make(chan error, 1)
		go func() { _, e := c.Rollback(f.ctx, original); done <- e }()
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("original rollback not entered")
		}
		if _, e = c.Rollback(f.ctx, duplicate); e == nil {
			t.Fatal("duplicate rollback executed")
		}
		close(release)
		if e = <-done; e == nil || calls.Load() != 1 {
			t.Fatal("rollback execution count", calls.Load(), e)
		}
		out, _ := original.Finish(nil)
		frozen, e := f.store.FreezeTerminal(claim, out)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = f.store.Finalize(f.ctx, claim, frozen); e != nil {
			t.Fatal(e)
		}
		var applyAfter string
		var entries int
		if e = f.pool.QueryRow(f.ctx, "SELECT to_jsonb(t)::text,(SELECT count(*) FROM mutation_entries WHERE action_id=$2) FROM remediation_transactions t WHERE id=(SELECT source_journal_id FROM mutation_actions WHERE id=$1)", claim.state.payload.ActionID, claim.state.payload.ActionID).Scan(&applyAfter, &entries); e != nil || entries != 1 || applyAfter != applyBefore {
			t.Fatal("rollback rewrote original evidence", entries, e)
		}
	})
}

// @spec system-credential-protection
// @ac AC-115
func TestMutationQueuePrefixCoordinatesAccountAndSettlement(t *testing.T) {
	t.Run("system-credential-protection/AC-115", func(t *testing.T) {
		f, _, _, claim, frozen := mutationTerminalFixture(t, false)
		ctx, cancel := context.WithTimeout(f.ctx, 4*time.Second)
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
		go func() { _, e := f.store.Finalize(ctx, claim, frozen); done <- e }()
		// Actual account writer and original settlement must finish while the
		// terminal writer waits at its queue prefix. No observer lock may precede it.
		origin := frozen.state.input.Origin
		next := "changed-by-real-writer"
		if _, e = credential.NewService(f.pool).Update(ctx, credential.UpdateParams{ID: origin.CredentialID, Username: &next}); e != nil {
			t.Fatal("account writer blocked behind terminal prefix", e)
		}
		sub := frozen.state.input.Report.Settlements[0]
		if _, e = f.store.state.deps.Observations.Settle(ctx, sub.SubmissionID, credprotect.Outcome(sub.Outcome)); e != nil {
			t.Fatal("settlement blocked behind terminal prefix", e)
		}
		select {
		case e := <-done:
			t.Fatal("terminal bypassed queue lock", e)
		default:
		}
		if e = blocker.Commit(ctx); e != nil {
			t.Fatal(e)
		}
		if e = <-done; e != nil {
			t.Fatal("terminal deadlocked with account or settlement writer", e)
		}
		receipt, ok, e := f.store.Lookup(ctx, claim)
		if e != nil || !ok || receipt.state.decision.OriginDisposition != "account_changed" || receipt.state.decision.ProjectCurrent || receipt.state.decision.ClearHold {
			t.Fatal("concurrent origin edit promoted result", ok, e)
		}
	})
}
