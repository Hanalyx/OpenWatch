package scanterminal

import (
	"context"
	"errors"
	"testing"
	"time"
)

// @spec system-worker-subcommand
// @ac AC-21
func TestTerminalLostAcknowledgmentOnlyRetriesDatabase(t *testing.T) {
	t.Run("system-worker-subcommand/AC-21", func(t *testing.T) {
		s, p, job, ctx := fixture(t)
		c, f := completedFixture(t, s, job, ctx)
		calls := 0
		recordCtx, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		// The bridge delegates the real database commit, then loses its result.
		finalizer := func(ctx context.Context, c ScanClaim, f FrozenTerminal) (FinalizeResult, error) {
			calls++
			r, e := s.Finalize(ctx, c, f)
			if e != nil {
				return r, e
			}
			return FinalizeResult{}, ErrRecordingUnknown
		}
		r, e := recordFrozen(recordCtx, c, f, s.Lookup, finalizer)
		if e != nil || r.Receipt.Decision() != DispositionCompleted || !r.Replayed || calls != 1 {
			t.Fatal("lost acknowledgment replayed terminal writers", r, e, calls)
		}
		var receipts, checks int
		if e = p.QueryRow(ctx, `SELECT (SELECT count(*) FROM scan_terminal_receipts),(SELECT check_count FROM host_rule_state WHERE host_id=$1)`, c.HostID()).Scan(&receipts, &checks); e != nil {
			t.Fatal(e)
		}
		if receipts != 1 || checks != 1 {
			t.Fatal("duplicate durable effects", receipts, checks)
		}
		changed := f
		state := *f.state
		state.raw = append(append([]byte{}, state.raw...), byte(' '))
		changed.state = &state
		if _, e = recordFrozen(recordCtx, c, changed, s.Lookup, finalizer); !errors.Is(e, ErrTerminalConflict) || calls != 1 {
			t.Fatal("lookup accepted changed frozen input", e, calls)
		}
	})
}

// @spec system-worker-subcommand
// @ac AC-21
func TestTerminalRecordingBudgetNeverRenews(t *testing.T) {
	t.Run("system-worker-subcommand/AC-21", func(t *testing.T) {
		s, _, job, ctx := fixture(t)
		c, f := unstarted(t, s, job, ctx, true)
		recordCtx, cancel := context.WithTimeout(ctx, 60*time.Millisecond)
		defer cancel()
		calls := 0
		deadline, _ := recordCtx.Deadline()
		lookup := func(received context.Context, c ScanClaim) (Receipt, bool, error) {
			d, ok := received.Deadline()
			if !ok || !d.Equal(deadline) {
				t.Error("recording deadline renewed")
			}
			calls++
			return s.Lookup(received, c)
		}
		finalize := func(context.Context, ScanClaim, FrozenTerminal) (FinalizeResult, error) {
			return FinalizeResult{}, ErrRecordingUnknown
		}
		_, e := recordFrozen(recordCtx, c, f, lookup, finalize)
		if !errors.Is(e, context.DeadlineExceeded) || !errors.Is(e, ErrRecordingUnknown) || calls < 2 {
			t.Fatal("unknown commit did not retain original budget", e, calls)
		}
		if _, found, e := s.Lookup(ctx, c); e != nil || found {
			t.Fatal("failed recording invented receipt", e)
		}
	})
}

// @spec system-worker-subcommand
// @ac AC-21
func TestTerminalDatabaseRetryAfterRealRollback(t *testing.T) {
	t.Run("system-worker-subcommand/AC-21", func(t *testing.T) {
		s, p, j, ctx := fixture(t)
		c, f := completedFixture(t, s, j, ctx)
		// Sequence advancement survives rollback. The first real terminal transaction
		// fails after its earlier writes, and the identical database-only retry succeeds.
		if _, e := p.Exec(ctx, `CREATE SEQUENCE terminal_retry_probe; CREATE FUNCTION terminal_retry_once() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF nextval('terminal_retry_probe')=1 THEN RAISE EXCEPTION 'fixture first terminal rollback'; END IF; RETURN NEW; END $$; CREATE TRIGGER terminal_retry_once BEFORE INSERT ON scan_terminal_receipts FOR EACH ROW EXECUTE FUNCTION terminal_retry_once()`); e != nil {
			t.Fatal(e)
		}
		record, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		result, e := s.RecordFrozen(record, c, f)
		if e != nil || result.Replayed || result.Receipt.Decision() != DispositionCompleted {
			t.Fatalf("real rollback recovery: %+v %v", result, e)
		}
		var tries, receipts, checks, history, audits int
		if e = p.QueryRow(ctx, `SELECT (SELECT last_value FROM terminal_retry_probe),(SELECT count(*) FROM scan_terminal_receipts),(SELECT check_count FROM host_rule_state WHERE host_id=$1),(SELECT count(*) FROM scan_results),(SELECT count(*) FROM audit_events WHERE action='scan.completed')`, c.HostID()).Scan(&tries, &receipts, &checks, &history, &audits); e != nil {
			t.Fatal(e)
		}
		if tries != 2 || receipts != 1 || checks != 1 || history != 1 || audits != 1 {
			t.Fatalf("retry duplicated or skipped effects: tries=%d receipts=%d checks=%d history=%d audits=%d", tries, receipts, checks, history, audits)
		}
	})
}
