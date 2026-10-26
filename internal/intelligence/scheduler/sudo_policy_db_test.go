package scheduler

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/systemconfig"
	"github.com/google/uuid"
)

// @spec system-intelligence-scheduler
// @ac AC-16
func TestSuccessPolicyProjection(t *testing.T) {
	t.Run("system-intelligence-scheduler/AC-16", func(t *testing.T) {
		pool := freshDBScheduler(t)
		h := insertSchedHost(t, pool, "policy")
		ctx := context.Background()
		svc := NewService(pool, &stubRunner{run: func(context.Context, uuid.UUID) error { return nil }})
		cfg := systemconfig.DefaultIntelligence()
		for n := 0; n < 2; n++ {
			tx, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err = svc.recordSuccess(ctx, tx, h, cfg); err != nil {
				_ = tx.Rollback(ctx)
				t.Fatal(err)
			}
			if err = tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}
		var epoch int64
		var snapshot string
		if err := pool.QueryRow(ctx, `SELECT p.epoch,s.snapshot::text FROM credprotect_sudo_host_policy p JOIN host_intelligence_state s ON s.host_id=p.host_id WHERE p.host_id=$1`, h).Scan(&epoch, &snapshot); err != nil || epoch != 1 || snapshot != "{}" {
			t.Fatal(epoch, snapshot, err)
		}
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, `SELECT openwatch_sudo_begin_policy_write($1)`, h); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, `UPDATE host_intelligence_state SET snapshot='{"packages":{"sudo":"1"}}',category_freshness='{"packages":{"status":"ok"}}' WHERE host_id=$1`, h); err != nil {
			t.Fatal(err)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		svc.dispatchHost(ctx, h)
		if err = pool.QueryRow(ctx, `SELECT p.epoch,s.snapshot::text FROM credprotect_sudo_host_policy p JOIN host_intelligence_state s ON s.host_id=p.host_id WHERE p.host_id=$1`, h).Scan(&epoch, &snapshot); err != nil || epoch != 2 || snapshot == "{}" {
			t.Fatal("cadence destroyed snapshot", epoch, snapshot, err)
		}
	})
}

// @spec system-intelligence-scheduler
// @ac AC-17
func TestSuccessPolicyGuardWait(t *testing.T) {
	t.Run("system-intelligence-scheduler/AC-17", func(t *testing.T) {
		pool := freshDBScheduler(t)
		h := insertSchedHost(t, pool, "guard")
		ctx := context.Background()
		var calls atomic.Int32
		entered := make(chan struct{}, 1)
		svc := NewService(pool, &stubRunner{run: func(context.Context, uuid.UUID) error {
			calls.Add(1)
			select {
			case entered <- struct{}{}:
			default:
			}
			return nil
		}})
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		var pid int32
		if err = tx.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, `SELECT openwatch_sudo_begin_policy_write($1)`, h); err != nil {
			t.Fatal(err)
		}
		wait, cancel := context.WithCancel(ctx)
		defer cancel()
		done := make(chan struct{})
		go func() { defer close(done); svc.dispatchHost(wait, h) }()
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("runner did not enter")
		}
		deadline := time.Now().Add(5 * time.Second)
		for {
			var blocked bool
			if err = pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND $1=ANY(pg_blocking_pids(pid)))`, pid).Scan(&blocked); err != nil {
				t.Fatal(err)
			}
			if blocked {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("recordSuccess never waited on guard")
			}
			time.Sleep(5 * time.Millisecond)
		}
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("guard cancellation did not return")
		}
		if calls.Load() != 1 {
			t.Fatal("cycle replayed or skipped")
		}
		var n int
		if err = pool.QueryRow(ctx, `SELECT count(*) FROM host_intelligence_state WHERE host_id=$1`, h).Scan(&n); err != nil || n != 0 {
			t.Fatal("cancelled cadence committed", err)
		}
		_ = tx.Rollback(ctx)
		tx, err = pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1)::int8)`, h.String()); err != nil {
			t.Fatal(err)
		}
		svc.dispatchHost(ctx, h)
		if calls.Load() != 1 {
			t.Fatal("scheduler contention ran cycle")
		}
	})
}
