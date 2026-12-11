package scheduler

import (
	"context"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/compliance"
	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/google/uuid"
)

// @spec system-scheduler
// @ac AC-24
func TestScanScheduleAtomicTerminal(t *testing.T) {
	t.Run("system-scheduler/AC-24", func(t *testing.T) {
		pool := dbtest.FreshPool(t)
		host := seedHost(t, pool, seedUser(t, pool))
		seedSchedule(t, pool, host)
		ctx := correlation.Set(context.Background(), "terminal-schedule")
		before := nextScan(t, pool, host)
		ladder := LoadIntervals(validTiers()).Ladder
		input := ScheduleInput{ScanID: uuid.New(), HostID: host, Score: compliance.HostScore(compliance.Counts{Pass: 1}), CompletedAt: time.Now().UTC().Truncate(time.Microsecond), Ladder: ladder}
		svc := NewService(nil, LoadResult{}, nil, nil)
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		effect, err := svc.PersistAfterScanWith(ctx, tx, input)
		if err != nil {
			t.Fatal(err)
		}
		if len(effect.Audit) != 1 {
			t.Fatal("missing prepared schedule audit")
		}
		if err = tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if got := nextScan(t, pool, host); !got.Equal(before) {
			t.Fatal("rollback changed schedule")
		}
		tx, err = pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		effect, err = svc.PersistAfterScanWith(ctx, tx, input)
		if err != nil {
			t.Fatal(err)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if got := nextScan(t, pool, host); !got.Equal(effect.Result.NextScheduled) {
			t.Fatalf("frozen schedule %v != %v", got, effect.Result.NextScheduled)
		}
	})
}

// @spec system-scheduler
// @ac AC-24
func TestScanScheduleFrozenWriteAndAffectedRow(t *testing.T) {
	t.Run("system-scheduler/AC-24", func(t *testing.T) {
		pool := dbtest.FreshPool(t)
		host := seedHost(t, pool, seedUser(t, pool))
		seedSchedule(t, pool, host)
		ctx := correlation.Set(context.Background(), "schedule-affected-row")
		svc := NewService(nil, LoadResult{}, nil, nil)
		in := ScheduleInput{ScanID: uuid.New(), HostID: host, Score: compliance.HostScore(compliance.Counts{Pass: 1}), CompletedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), Ladder: LoadIntervals(validTiers()).Ladder}
		t.Run("fixed-time", func(t *testing.T) {
			tx, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			if _, err = svc.PersistAfterScanWith(ctx, tx, in); err != nil {
				t.Fatal(err)
			}
			var updated time.Time
			if err = tx.QueryRow(ctx, "SELECT updated_at FROM host_compliance_schedule WHERE host_id=$1", host).Scan(&updated); err != nil {
				t.Fatal(err)
			}
			if !updated.Equal(in.CompletedAt) {
				t.Fatal("schedule resampled time during finalization")
			}
		})
		t.Run("suppressed-row", func(t *testing.T) {
			if _, err := pool.Exec(ctx, `CREATE FUNCTION suppress_schedule() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$;
    CREATE TRIGGER suppress_schedule BEFORE UPDATE ON host_compliance_schedule FOR EACH ROW EXECUTE FUNCTION suppress_schedule()`); err != nil {
				t.Fatal(err)
			}
			tx, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			if _, err = svc.PersistAfterScanWith(ctx, tx, in); err == nil {
				t.Fatal("zero affected schedule row accepted")
			}
		})
	})
}
