package scheduler

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Hanalyx/openwatch/internal/db/dbtest"
)

// @spec system-scheduler
// @ac AC-25
func TestDispatchTerminalLockOrder(t *testing.T) {
	t.Run("system-scheduler/AC-25", func(t *testing.T) {
		t.Run("locked_parent_never_claims_schedule", func(t *testing.T) {
			pool := dbtest.FreshPool(t)
			host := seedHost(t, pool, seedUser(t, pool))
			seedSchedule(t, pool, host)
			ctx, cancel := context.WithTimeout(withCorrelation(context.Background(), "dispatch-lock"), 10*time.Second)
			defer cancel()
			owner, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = owner.Rollback(context.Background()) }()
			if _, err = owner.Exec(ctx, "SELECT id FROM hosts WHERE id=$1 FOR UPDATE", host); err != nil {
				t.Fatal(err)
			}
			var calls []emitCall
			svc := newTestService(t, pool, time.Now(), &calls)
			type result struct {
				n   int
				err error
			}
			done := make(chan result, 1)
			go func() { n, e := svc.Dispatch(ctx); done <- result{n, e} }()
			ticker := time.NewTicker(time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case r := <-done:
					if r.err != nil || r.n != 0 {
						t.Fatalf("locked parent must skip, got %d %v", r.n, r.err)
					}
					return
				case <-ticker.C:
					_, err = pool.Exec(ctx, "SELECT host_id FROM host_compliance_schedule WHERE host_id=$1 FOR UPDATE NOWAIT", host)
					var pe *pgconn.PgError
					if errors.As(err, &pe) && pe.Code == "55P03" {
						// This assertion observes the wrong lock, not a timeout/deadlock victim.
						t.Error("Dispatch holds schedule while another transaction holds parent")
						_ = owner.Rollback(context.Background())
						r := <-done
						if r.err != nil {
							t.Logf("cleanup dispatch: %v", r.err)
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
				case <-ctx.Done():
					t.Fatal("dispatch did not complete; watchdog is not passing evidence")
				}
			}
		})
		t.Run("run_insert_failure_rolls_back_enqueue", func(t *testing.T) {
			pool := dbtest.FreshPool(t)
			host := seedHost(t, pool, seedUser(t, pool))
			seedSchedule(t, pool, host)
			ctx := withCorrelation(context.Background(), "dispatch-insert-failure")
			_, err := pool.Exec(ctx, `CREATE FUNCTION reject_test_run() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected run insert failure'; END $$; CREATE TRIGGER reject_test_run BEFORE INSERT ON scan_runs FOR EACH ROW EXECUTE FUNCTION reject_test_run()`)
			if err != nil {
				t.Fatal(err)
			}
			var before time.Time
			if err = pool.QueryRow(ctx, "SELECT next_scheduled_scan FROM host_compliance_schedule WHERE host_id=$1", host).Scan(&before); err != nil {
				t.Fatal(err)
			}
			var calls []emitCall
			svc := newTestService(t, pool, time.Now(), &calls)
			n, err := svc.Dispatch(ctx)
			if err == nil || n != 0 {
				t.Errorf("failed run insert must refuse dispatch, got %d %v", n, err)
			}
			var jobs int
			if err = pool.QueryRow(ctx, "SELECT count(*) FROM job_queue").Scan(&jobs); err != nil {
				t.Fatal(err)
			}
			if jobs != 0 {
				t.Errorf("orphaned queue jobs: %d", jobs)
			}
			var after time.Time
			if err = pool.QueryRow(ctx, "SELECT next_scheduled_scan FROM host_compliance_schedule WHERE host_id=$1", host).Scan(&after); err != nil {
				t.Fatal(err)
			}
			if !before.Equal(after) {
				t.Error("schedule advanced despite run insert rollback")
			}
		})
		t.Run("single_connection_dispatch", func(t *testing.T) {
			pool := dbtest.FreshPool(t)
			host := seedHost(t, pool, seedUser(t, pool))
			seedSchedule(t, pool, host)
			cfg := pool.Config()
			cfg.MaxConns = 1
			cfg.MinConns = 0
			one, err := pgxpool.NewWithConfig(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer one.Close()
			ctx, cancel := context.WithTimeout(withCorrelation(context.Background(), "one-connection"), 2*time.Second)
			defer cancel()
			var calls []emitCall
			svc := newTestService(t, one, time.Now(), &calls)
			n, err := svc.Dispatch(ctx)
			if err != nil || n != 1 {
				t.Fatalf("single supplied transaction dispatch: %d %v", n, err)
			}
			var run int
			if err = pool.QueryRow(context.Background(), "SELECT count(*) FROM scan_runs WHERE host_id=$1", host).Scan(&run); err != nil || run != 1 {
				t.Fatalf("run count %d: %v", run, err)
			}
		})
		t.Run("schedule_lock_skip_releases_parent", func(t *testing.T) {
			pool := dbtest.FreshPool(t)
			host := seedHost(t, pool, seedUser(t, pool))
			seedSchedule(t, pool, host)
			ctx := withCorrelation(context.Background(), "schedule-locked")
			tx, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			if _, err = tx.Exec(ctx, "SELECT host_id FROM host_compliance_schedule WHERE host_id=$1 FOR UPDATE", host); err != nil {
				t.Fatal(err)
			}
			var calls []emitCall
			svc := newTestService(t, pool, time.Now(), &calls)
			n, err := svc.Dispatch(ctx)
			if err != nil || n != 0 {
				t.Fatalf("locked schedule: %d %v", n, err)
			}
			probe, err := pool.BeginTx(ctx, pgx.TxOptions{})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = probe.Rollback(ctx) }()
			if _, err = probe.Exec(ctx, "SELECT id FROM hosts WHERE id=$1 FOR UPDATE NOWAIT", host); err != nil {
				t.Fatalf("dispatch retained skipped parent: %v", err)
			}
		})
	})
}
