package protectedmutation

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/mutationresult"
	"github.com/google/uuid"
)

// @spec api-remediation
// @ac AC-33
func TestMutationEntryReplyLossCannotMintExecution(t *testing.T) {
	t.Run("api-remediation/AC-33", func(t *testing.T) {
		f := newStoreFixture(t, true)
		c, op, claim := fixtureOperation(t, f)
		calls := 0
		sentinel := errors.New("reply lost after committed entry")
		c.state.run = func(context.Context, *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
			calls++
			return nil, nil, nil
		}
		c.state.enter = func(ctx context.Context, o *Operation, g *HostGuard) (entryPermit, string, error) {
			permit, state, e := f.store.enter(ctx, o, g)
			if e != nil {
				return permit, state, e
			}
			if state != "committed" {
				t.Fatal(state)
			}
			// The real transaction committed. Discard its local execution authority,
			// then simulate only the lost return, retaining the lookup identifier.
			return entryPermit{id: permit.id}, "unknown", sentinel
		}
		if _, e := c.Apply(f.ctx, op); !errors.Is(e, sentinel) || calls != 0 {
			t.Fatal("uncertain entry ran engine", calls, e)
		}
		out, e := op.Finish(nil)
		if !errors.Is(e, sentinel) {
			t.Fatal(e)
		}
		if _, e = f.store.FreezeTerminal(claim, out); e == nil {
			t.Fatal("unknown entry frozen without resolution")
		}
		var resolved Outcome
		e = claim.state.budget.Record(func(ctx context.Context) error {
			var e error
			resolved, e = f.store.ResolveEntry(ctx, claim, out)
			return e
		})
		if e != nil {
			t.Fatal(e)
		}
		if resolved.state.entryState != "committed" {
			t.Fatal("real entry not found")
		}
		if _, e = newMutationFactory(op); e == nil {
			t.Fatal("entry lookup minted transport authority")
		}
		if _, e = c.Apply(f.ctx, op); e == nil || calls != 0 {
			t.Fatal("entry lookup replayed engine", calls, e)
		}
		frozen, e := f.store.FreezeTerminal(claim, resolved)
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
		if result.Receipt.Decision() != "progress_unknown" || result.Receipt.state.decision.Reason != "recording_unknown" || result.Receipt.state.decision.ClearHold {
			t.Fatal(result.Receipt.state.decision)
		}
		if calls != 0 {
			t.Fatal("recording called engine")
		}
	})
}

// @spec api-remediation
// @ac AC-33
func TestMutationKnownEntryRollbackSpendsAttempt(t *testing.T) {
	t.Run("api-remediation/AC-33", func(t *testing.T) {
		f := newStoreFixture(t, true)
		c, op, claim := fixtureOperation(t, f)
		calls := 0
		c.state.run = func(context.Context, *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
			calls++
			return nil, nil, nil
		}
		if _, e := f.pool.Exec(f.ctx, `CREATE FUNCTION fixture_entry_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'entry insert failure'; END $$; CREATE TRIGGER fixture_entry_failure BEFORE INSERT ON mutation_entries FOR EACH ROW EXECUTE FUNCTION fixture_entry_failure()`); e != nil {
			t.Fatal(e)
		}
		if _, e := c.Apply(f.ctx, op); e == nil || calls != 0 {
			t.Fatal(calls, e)
		}
		if _, e := f.pool.Exec(f.ctx, "DROP TRIGGER fixture_entry_failure ON mutation_entries"); e != nil {
			t.Fatal(e)
		}
		if _, e := c.Apply(f.ctx, op); e == nil || calls != 0 {
			t.Fatal("rolled back attempt replayed", calls, e)
		}
		out, _ := op.Finish(ErrPreEntryBusy)
		_ = op.Close()
		if out.state.deferrable {
			t.Fatal("failed entry attempt became deferrable")
		}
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
		if result.Receipt.Decision() != "not_started" {
			t.Fatal(result.Receipt.state.decision)
		}
	})
}

// @spec api-remediation
// @ac AC-33
func TestMutationCommittedEntryCannotSpendExpiredPermit(t *testing.T) {
	t.Run("api-remediation/AC-33", func(t *testing.T) {
		for _, mode := range []string{"deadline", "canceled"} {
			t.Run(mode, func(t *testing.T) {
				f := newStoreFixture(t, true)
				if mode == "deadline" {
					f.ceiling = 11 * time.Second
				}
				c, op, claim := fixtureOperation(t, f)
				caller, cancel := context.WithCancel(f.ctx)
				defer cancel()
				c.state.enter = func(ctx context.Context, o *Operation, g *HostGuard) (entryPermit, string, error) {
					permit, state, e := f.store.enter(ctx, o, g)
					if e != nil {
						return permit, state, e
					}
					if mode == "canceled" {
						cancel()
					} else {
						timer := time.NewTimer(time.Until(claim.state.budget.Bounds().PreEntry) + time.Millisecond)
						defer timer.Stop()
						<-timer.C
					}
					return permit, state, nil
				}
				calls := 0
				c.state.run = func(context.Context, *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
					calls++
					return nil, nil, errors.New("synthetic engine entered")
				}
				_, e := c.Apply(caller, op)
				want := context.DeadlineExceeded
				if mode == "canceled" {
					want = context.Canceled
				}
				if calls != 0 || !errors.Is(e, want) {
					t.Fatal("expired committed permit entered engine", calls, e)
				}
				if _, e = c.Apply(f.ctx, op); e == nil || calls != 0 {
					t.Fatal("spent entry retried engine", calls, e)
				}
				out, _ := op.Finish(nil)
				frozen, e := f.store.FreezeTerminal(claim, out)
				if e != nil {
					t.Fatal(e)
				}
				if _, e = f.store.Finalize(f.ctx, claim, frozen); e != nil {
					t.Fatal(e)
				}
				var entryCount int
				var hold *uuid.UUID
				if e = f.pool.QueryRow(f.ctx, "SELECT (SELECT count(*) FROM mutation_entries WHERE action_id=$1),active_entry_id FROM mutation_host_heads WHERE host_record_id=$2", claim.state.payload.ActionID, f.host).Scan(&entryCount, &hold); e != nil || entryCount != 1 || hold == nil {
					t.Fatal("committed entry history lost", entryCount, hold, e)
				}
			})
		}
	})
}
