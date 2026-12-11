package worker

import (
	"context"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/Hanalyx/openwatch/internal/kensa"
)

// @spec system-worker-subcommand
// @ac AC-21
func TestScanBackoffSuppliedTransaction(t *testing.T) {
	t.Run("system-worker-subcommand/AC-21", func(t *testing.T) {
		pool := dbtest.FreshPool(t)
		host := seedHost(t, pool, seedUser(t, pool))
		ctx := context.Background()
		at := time.Date(2026, 10, 29, 12, 0, 0, 0, time.UTC)
		in := BackoffInput{HostID: host, Decision: BackoffHostFailure, Reason: kensa.ReasonTimeout, CompletedAt: at}
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if err = ApplyScanBackoffWith(ctx, tx, in); err != nil {
			t.Fatal(err)
		}
		if err = tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		var n int
		if err = pool.QueryRow(ctx, "SELECT count(*) FROM host_backoff_state WHERE host_id=$1", host).Scan(&n); err != nil || n != 0 {
			t.Fatalf("rollback %d %v", n, err)
		}
		for i := 1; i <= 7; i++ {
			tx, err = pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			if err = ApplyScanBackoffWith(ctx, tx, in); err != nil {
				t.Fatal(err)
			}
			if err = tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			count, until := backoffRow(t, pool, host)
			if count != i || until == nil || !until.Equal(at.Add(transientBackoff(i))) {
				t.Fatalf("ladder %d count %d until %v", i, count, until)
			}
		}
		for _, decision := range []BackoffDecision{BackoffRefused, BackoffSuperseded, BackoffCanceled} {
			in.Decision = decision
			if err = ApplyScanBackoffWith(ctx, pool, in); err != nil {
				t.Fatal(err)
			}
			count, _ := backoffRow(t, pool, host)
			if count != 7 {
				t.Fatal("refusal changed backoff")
			}
		}
		in.Decision = BackoffComplete
		if err = ApplyScanBackoffWith(ctx, pool, in); err != nil {
			t.Fatal(err)
		}
		count, until := backoffRow(t, pool, host)
		if count != 0 || until != nil {
			t.Fatalf("reset %d %v", count, until)
		}
	})
}
