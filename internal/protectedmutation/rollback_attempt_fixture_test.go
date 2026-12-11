//go:build openwatch_adapter_fixture

package protectedmutation

import (
	"context"
	"strings"
	"sync"
	"testing"

	kensaapi "github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/mutationjob"
	"github.com/Hanalyx/openwatch/internal/mutationresult"
	"github.com/google/uuid"
)

func rollbackOf(f *storeFixture, txn uuid.UUID) EnqueueRequest {
	return EnqueueRequest{RequestID: f.request, TargetTxnID: txn, Kind: mutationjob.Rollback, Actor: audit.SystemActor()}
}

// refuseRollback claims the pending rollback job and records it as refused
// before host contact, either for refused or, when refused is nil, for an
// unavailable catalog.
func refuseRollback(t *testing.T, f *storeFixture, c *Coordinator, refused *mutationresult.Refusal) FinalizeResult {
	t.Helper()
	c.state.deps.Signing.Refused = refused
	if refused == nil {
		f.store.state.catalogReady = false
	}
	defer func() {
		c.state.deps.Signing.Refused = nil
		f.store.state.catalogReady = true
	}()
	claim, budget := f.claimPending(t)
	op, e := c.Prepare(f.ctx, claim, budget)
	if op == nil || e == nil {
		t.Fatal("the refused rollback started", e)
	}
	out, _ := op.Finish(nil)
	frozen, e := f.store.FreezeTerminal(claim, out)
	if e != nil {
		t.Fatal(e)
	}
	result, e := f.store.Finalize(f.ctx, claim, frozen)
	if e != nil {
		t.Fatal(e)
	}
	if d := result.Receipt.state.decision; d.Disposition != "not_started" || d.RequestAfter != "executed" {
		t.Fatalf("refused rollback decision %+v", d)
	}
	var entered bool
	if e = f.pool.QueryRow(f.ctx, "SELECT entry_id IS NOT NULL FROM mutation_receipts WHERE action_id=$1", claim.state.payload.ActionID).Scan(&entered); e != nil || entered {
		t.Fatal("refused rollback recorded an entry", entered, e)
	}
	return result
}

// rollbackAttempts counts the rollback actions recorded for a handle.
func rollbackAttempts(t *testing.T, f *storeFixture, txn uuid.UUID) int {
	t.Helper()
	var n int
	if e := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM mutation_actions WHERE request_id=$1 AND kind='rollback' AND target_txn_id=$2", f.request, txn).Scan(&n); e != nil {
		t.Fatal(e)
	}
	return n
}

// insertAttempt copies a recorded rollback action as a new attempt, with no
// budget, so that only the attempt guard decides whether it is admitted.
func insertAttempt(f *storeFixture, from uuid.UUID, attempt int) error {
	_, e := f.pool.Exec(f.ctx, `INSERT INTO mutation_actions SELECT (jsonb_populate_record(NULL::mutation_actions, to_jsonb(a)
		|| jsonb_build_object('id',gen_random_uuid(),'attempt',$2::int,'start_ns',NULL,'preentry_ns',NULL,'work_ns',NULL,'end_ns',NULL,'ceiling_ns',NULL,'command_limits',NULL))).*
		FROM mutation_actions a WHERE a.id=$1`, from, attempt)
	return e
}

// @spec system-kensa-evidence-key
// @ac AC-07
// C-06: once the key is usable, a later rollback of the same handle runs. A
// rollback that refused before host contact is followed by a second attempt
// on the same handle; concurrent requests for it create exactly one, and the
// database admits it only because every earlier attempt did not start. Once
// an attempt has reached the host, nothing creates another, and a repeated
// request reports the finished outcome instead of a new acceptance.
func TestRollbackAttemptAfterRefusal(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-07", func(t *testing.T) {
		f, c, txn := appliedRollbackTarget(t, documentVersion, false)
		c.state.selectVariant = func(*Operation) (*kensaapi.Rule, error) { return &kensaapi.Rule{ID: "mutation-fixture"}, nil }
		c.state.prepare = prepareNative
		first, e := f.store.Enqueue(f.ctx, rollbackOf(f, txn))
		if e != nil || first.Existing || first.Attempt != 1 {
			t.Fatal("first rollback", first, e)
		}
		queued, e := f.store.Enqueue(f.ctx, rollbackOf(f, txn))
		if e != nil || !queued.Existing || queued.Finished != "" || queued.ActionID != first.ActionID {
			t.Fatal("a queued rollback must replay as accepted", queued, e)
		}
		refuseRollback(t, f, c, &mutationresult.Refusal{Code: mutationresult.RefusalEvidenceKeyMissing, Message: missingKeyMessage})

		if e = insertAttempt(f, first.ActionID, 3); e == nil || !strings.Contains(e.Error(), "rollback attempt is out of sequence") {
			t.Fatal("an attempt out of sequence was admitted:", e)
		}

		var wg sync.WaitGroup
		results := make([]EnqueueResult, 4)
		errs := make([]error, 4)
		for i := range results {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				results[i], errs[i] = f.store.Enqueue(f.ctx, rollbackOf(f, txn))
			}(i)
		}
		wg.Wait()
		created := 0
		for i, r := range results {
			if errs[i] != nil || r.Attempt != 2 || r.ActionID != results[0].ActionID || r.ActionID == first.ActionID || r.Finished != "" {
				t.Fatal("concurrent second rollback", i, r, errs[i])
			}
			if !r.Existing {
				created++
			}
		}
		if created != 1 || rollbackAttempts(t, f, txn) != 2 {
			t.Fatal("concurrent requests after a refused rollback created", created, "attempts; recorded", rollbackAttempts(t, f, txn))
		}
		second := results[0]

		claim, budget := f.claimPending(t)
		if claim.state.payload.ActionID != second.ActionID || claim.state.payload.TargetTxnID != txn {
			t.Fatal("the second attempt does not target the same handle", claim.state.payload.TargetTxnID, txn)
		}
		op, e := c.Prepare(f.ctx, claim, budget)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { _ = op.Close() })
		calls := 0
		c.state.run = func(ctx context.Context, o *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
			calls++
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
			return nil, &mutationresult.RollbackResult{Status: "rolled_back", Evidence: []byte(`{"restored":true}`)}, nil
		}
		if _, e = c.Rollback(f.ctx, op); e != nil {
			t.Fatal(e)
		}
		out, _ := op.Finish(nil)
		frozen, e := f.store.FreezeTerminal(claim, out)
		if e != nil {
			t.Fatal(e)
		}
		done, e := f.store.Finalize(f.ctx, claim, frozen)
		if e != nil {
			t.Fatal(e)
		}
		if d := done.Receipt.state.decision; calls != 1 || d.Disposition != "restored" || d.RequestAfter != "rolled_back" {
			t.Fatal("second attempt", calls, d)
		}

		replay, e := f.store.Enqueue(f.ctx, rollbackOf(f, txn))
		if e != nil || !replay.Existing || replay.Finished != "restored" || replay.ActionID != second.ActionID || replay.Attempt != 2 {
			t.Fatal("a finished rollback must replay with its outcome", replay, e)
		}
		if e = insertAttempt(f, second.ActionID, 3); e == nil || !strings.Contains(e.Error(), "only after attempts that did not start") {
			t.Fatal("an attempt after one that reached the host was admitted:", e)
		}
		if n := rollbackAttempts(t, f, txn); n != 2 {
			t.Fatal("attempts recorded", n)
		}
		var apply uuid.UUID
		if e = f.pool.QueryRow(f.ctx, "SELECT id FROM mutation_actions WHERE request_id=$1 AND kind='apply'", f.request).Scan(&apply); e != nil {
			t.Fatal(e)
		}
		if e = insertAttempt(f, apply, 2); e == nil || !strings.Contains(e.Error(), "mutation_apply_single_attempt") {
			t.Fatal("a second apply attempt was admitted:", e)
		}
		if _, e = f.pool.Exec(f.ctx, "UPDATE mutation_actions SET attempt=1 WHERE id=$1", second.ActionID); e == nil {
			t.Fatal("an attempt number changed")
		}
	})
}

// @spec system-kensa-evidence-key
// @ac AC-07
// 0078 allows one rollback per handle, so 0079 down refuses while a repeated
// attempt exists and leaves it in place. Receipts here are version 1, so the
// version 2 refusal cannot be what stops the down.
func TestRollbackAttemptDownRefuses(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-07", func(t *testing.T) {
		f, c, txn := appliedRollbackTarget(t, 1, false)
		c.state.selectVariant = func(*Operation) (*kensaapi.Rule, error) { return &kensaapi.Rule{ID: "mutation-fixture"}, nil }
		c.state.prepare = prepareNative
		if _, e := f.store.Enqueue(f.ctx, rollbackOf(f, txn)); e != nil {
			t.Fatal(e)
		}
		refuseRollback(t, f, c, nil)
		second, e := f.store.Enqueue(f.ctx, rollbackOf(f, txn))
		if e != nil || second.Attempt != 2 {
			t.Fatal(second, e)
		}
		_, down := migration0079(t)
		tx, e := f.pool.Begin(f.ctx)
		if e != nil {
			t.Fatal(e)
		}
		_, e = tx.Exec(f.ctx, down)
		_ = tx.Rollback(f.ctx)
		if e == nil || !strings.Contains(e.Error(), "repeated rollback attempts exist") {
			t.Fatal("down did not refuse with a second attempt stored:", e)
		}
		if n := rollbackAttempts(t, f, txn); n != 2 {
			t.Fatal("refused down changed the attempts", n)
		}
	})
}
