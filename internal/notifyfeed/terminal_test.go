package notifyfeed

import (
	"context"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/google/uuid"
)

// @spec system-notifications
// @ac AC-26
func TestScanFeedAtomicTerminal(t *testing.T) {
	t.Run("system-notifications/AC-26", func(t *testing.T) {
		pool := dbtest.FreshPool(t)
		user := seedUser(t, pool, "terminal-recipient")
		host := seedHost(t, pool, user, "terminal-host", "Terminal Host")
		scan := uuid.New()
		at := time.Date(2026, 10, 29, 12, 0, 0, 0, time.UTC)
		seedTxn(t, pool, host, scan, "critical", "fail", "critical", "state_changed", at)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		// No store pool is available to the supplied-transaction projector.
		p := NewProjector(NewStore(nil))
		for _, commit := range []bool{false, true} {
			tx, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			effects, err := p.ProjectScanWith(ctx, tx, ScanInput{ScanID: scan, HostID: host, CompletedAt: at})
			if err != nil {
				t.Fatal(err)
			}
			if effects.Recipients != 1 || effects.Regressions != 1 {
				t.Fatalf("effects: %+v", effects)
			}
			if commit {
				err = tx.Commit(ctx)
			} else {
				err = tx.Rollback(ctx)
			}
			if err != nil {
				t.Fatal(err)
			}
			var n int
			if err = pool.QueryRow(ctx, "SELECT count(*) FROM notifications WHERE host_id=$1", host).Scan(&n); err != nil {
				t.Fatal(err)
			}
			want := 0
			if commit {
				want = 1
			}
			if n != want {
				t.Fatalf("notification count %d want %d", n, want)
			}
		}
		var when time.Time
		var title string
		if err := pool.QueryRow(ctx, "SELECT occurred_at,title FROM notifications WHERE host_id=$1", host).Scan(&when, &title); err != nil {
			t.Fatal(err)
		}
		if !when.Equal(at) || title != "Terminal Host: 1 rule regressed (1 critical)" {
			t.Fatalf("notification: %v %s", when, title)
		}
	})
}
