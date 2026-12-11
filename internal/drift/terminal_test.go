package drift

import (
	"context"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/google/uuid"
)

// @spec system-drift-detector
// @ac AC-26
func TestScanDriftAtomicTerminal(t *testing.T) {
	t.Run("system-drift-detector/AC-26", func(t *testing.T) {
		pool := dbtest.FreshPool(t)
		host := seedHost(t, pool, seedUser(t, pool))
		scan := uuid.New()
		seedRuleState(t, pool, host, scan, "one", "fail", "critical")
		seedTransaction(t, pool, host, scan, "one", "fail", "critical", "state_changed")
		ctx, cancel := context.WithTimeout(correlation.Set(context.Background(), "terminal-drift"), 5*time.Second)
		defer cancel()
		// A nil service pool and panic emitter prohibit a hidden pooled read or event.
		svc := NewService(nil, func(context.Context, audit.Code, audit.Event) { t.Fatal("async emission") }, DefaultThresholds(), nil)
		at := time.Date(2026, 10, 29, 12, 0, 0, 0, time.UTC)
		for _, commit := range []bool{false, true} {
			tx, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			effects, err := svc.DetectForScanWith(ctx, tx, TerminalInput{HostID: host, ScanID: scan, CompletedAt: at, Thresholds: DefaultThresholds()})
			if err != nil {
				t.Fatal(err)
			}
			if effects.Report.Kind != DriftMajorWorsening || effects.Report.CriticalBecameFailing != 1 || len(effects.Audit) != 1 {
				t.Fatalf("effects: %+v", effects)
			}
			event, err := effects.Audit[0].Value()
			if err != nil {
				t.Fatal(err)
			}
			if !event.OccurredAt.Equal(at) {
				t.Fatal("completion time renewed")
			}
			if err = audit.InsertPreparedWith(ctx, tx, effects.Audit); err != nil {
				t.Fatal(err)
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
			if err = pool.QueryRow(ctx, "SELECT count(*) FROM audit_events WHERE correlation_id='terminal-drift'").Scan(&n); err != nil {
				t.Fatal(err)
			}
			want := 0
			if commit {
				want = 1
			}
			if n != want {
				t.Fatalf("audit count %d want %d", n, want)
			}
		}
	})
}
