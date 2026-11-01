package scanterminal

import (
	"context"
	"errors"
	"testing"

	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/google/uuid"
)

// @spec system-worker-subcommand
// @ac AC-21
func TestTerminalRestartBindsRetainedReceipt(t *testing.T) {
	t.Run("system-worker-subcommand/AC-21", func(t *testing.T) {
		s, p, j, ctx := fixture(t)
		c, f := unstarted(t, s, j, ctx, true)
		first, err := s.Finalize(ctx, c, f)
		if err != nil {
			t.Fatal(err)
		}
		// Reconstruct all in-memory capabilities as a new process would.
		restarted, err := New(s.state.deps)
		if err != nil {
			t.Fatal(err)
		}
		v, err := restarted.VerifyJob(j)
		if err != nil {
			t.Fatal(err)
		}
		rebound, err := restarted.BindClaim(ctx, j, v)
		if err != nil {
			t.Fatalf("retained receipt cannot be rebound: %v", err)
		}
		receipt, found, err := restarted.Lookup(ctx, rebound)
		if err != nil || !found || receipt.Decision() != first.Receipt.Decision() {
			t.Fatalf("replay: found=%v err=%v", found, err)
		}
		if _, err = restarted.AcquireGuard(context.Background(), ScanClaim{}); err == nil {
			t.Fatal("empty claim gained guard")
		}
		if _, err = restarted.MarkRunning(ctx, rebound); !errors.Is(err, queue.ErrLeaseLost) && !errors.Is(err, ErrTerminalConflict) {
			t.Fatalf("receipt gained execution authority: %v", err)
		}
		// A newer owner cannot be overwritten using the old retained receipt.
		newer := uuid.New()
		if _, err = p.Exec(ctx, "UPDATE job_queue SET status='processing',lease_token=$2 WHERE id=$1", j.ID, newer); err != nil {
			t.Fatal(err)
		}
		if _, err = restarted.BindClaim(ctx, j, v); !errors.Is(err, queue.ErrLeaseLost) {
			t.Fatalf("old receipt bypassed newer lease: %v", err)
		}
	})
}
