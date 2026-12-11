package worker

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/scanruns"
)

// @spec system-worker-subcommand
// @ac AC-23
func TestProtectedScanRunnerJoinsGuardWait(t *testing.T) {
	t.Run("system-worker-subcommand/AC-23", func(t *testing.T) {
		for _, mode := range []string{"dedicated", "serve"} {
			t.Run(mode, func(t *testing.T) {
				f := protectedScan(t)
				held, err := acquireHostLock(context.Background(), f.pool, f.host)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = held.Rollback(context.Background()) }()
				id := enqueueScanJob(t, f.pool, f.host, f.key)
				if err = scanruns.Insert(context.Background(), f.pool, scanruns.Run{ID: id, HostID: f.host, TriggerSource: scanruns.TriggerScheduled}); err != nil {
					t.Fatal(err)
				}
				parent, cancel := context.WithCancel(context.Background())
				defer cancel()
				done := make(chan struct{})
				var stop func()
				if mode == "dedicated" {
					go func() { _ = f.worker.Run(parent); close(done) }()
					stop = cancel
				} else {
					runner := New(f.pool).WithConcurrency(2).WithScanProcessor(f.worker)
					runner.Start(parent)
					stop = func() { go func() { runner.Stop(); close(done) }() }
				}
				// Observe the real queue claim before stopping the owning runner.
				wait, stopWait := context.WithTimeout(context.Background(), 5*time.Second)
				defer stopWait()
				for {
					var state string
					if err = f.pool.QueryRow(wait, "SELECT status FROM job_queue WHERE id=$1", id).Scan(&state); err != nil {
						t.Fatal(err)
					}
					var waiting int
					if err = f.pool.QueryRow(wait, "SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted AND database=(SELECT oid FROM pg_database WHERE datname=current_database())").Scan(&waiting); err != nil {
						t.Fatal(err)
					}
					if state == "processing" && waiting > 0 {
						break
					}
					select {
					case <-wait.Done():
						t.Fatal("runner did not claim scan")
					case <-time.After(5 * time.Millisecond):
					}
				}
				stop()
				select {
				case <-done:
					t.Fatal("runner returned before the active guard wait drained")
				case <-time.After(50 * time.Millisecond):
				}
				select {
				case <-done:
				case <-time.After(33 * time.Second):
					// Unblock the old implementation before failing; leave no background job.
					_ = held.Rollback(context.Background())
					cancel()
					select {
					case <-done:
					case <-time.After(3 * time.Second):
						t.Fatal("runner did not join after releasing fixture guard")
					}
					t.Fatal("runner did not cancel the detached scan at its drain cutoff")
				}
				var state, run, reason, decision string
				if err = f.pool.QueryRow(context.Background(), `SELECT q.status,r.status,r.failure_reason,t.decision FROM job_queue q JOIN scan_runs r ON r.id=q.id JOIN scan_terminal_receipts t ON t.scan_id=q.id WHERE q.id=$1`, id).Scan(&state, &run, &reason, &decision); err != nil {
					t.Fatal(err)
				}
				if state != "failed" || run != "failed" || reason != "canceled" || decision != "refused" {
					t.Fatalf("shutdown state=%s run=%s reason=%s decision=%s", state, run, reason, decision)
				}
				if f.calls.Load() != 0 {
					t.Fatal("guard-wait cancellation launched Kensa")
				}
				if !f.process.Status().Available {
					t.Fatal("runner closed shared protection before composition")
				}
			})
		}
	})
}

// @spec system-worker-subcommand
// @ac AC-21
func TestProtectedRunnersRetireOrphansWithoutExecution(t *testing.T) {
	t.Run("system-worker-subcommand/AC-21", func(t *testing.T) {
		for _, mode := range []string{"dedicated", "serve"} {
			t.Run(mode, func(t *testing.T) {
				f := protectedScan(t)
				j, ctx := f.claim(t)
				if _, err := f.pool.Exec(ctx, "UPDATE job_queue SET locked_at=clock_timestamp()-interval '20 minutes' WHERE id=$1", j.ID); err != nil {
					t.Fatal(err)
				}
				parent, cancel := context.WithCancel(context.Background())
				defer cancel()
				done := make(chan struct{})
				if mode == "dedicated" {
					go func() { _ = f.worker.Run(parent); close(done) }()
					defer func() { cancel(); <-done }()
				} else {
					runner := New(f.pool).WithConcurrency(2).WithScanProcessor(f.worker)
					runner.Start(parent)
					defer runner.Stop()
				}
				bounded, stop := context.WithTimeout(ctx, 3*time.Second)
				defer stop()
				for {
					var receipts int
					if err := f.pool.QueryRow(bounded, "SELECT count(*) FROM scan_terminal_receipts WHERE scan_id=$1 AND decision='failed'", j.ID).Scan(&receipts); err != nil {
						t.Fatalf("runner did not retire orphan: %v", err)
					}
					if receipts == 1 {
						break
					}
					select {
					case <-bounded.Done():
						t.Fatal("runner left orphan processing")
					case <-time.After(10 * time.Millisecond):
					}
				}
				if f.calls.Load() != 0 {
					t.Fatal("restart replayed Kensa")
				}
			})
		}
	})
}

// @spec system-worker-subcommand
// @ac AC-23
func TestProtectedRunnersJoinTerminalRecording(t *testing.T) {
	t.Run("system-worker-subcommand/AC-23", func(t *testing.T) {
		for _, mode := range []string{"dedicated", "serve"} {
			t.Run(mode, func(t *testing.T) {
				f := protectedScan(t)
				held, e := f.pool.Begin(context.Background())
				if e != nil {
					t.Fatal(e)
				}
				defer func() { _ = held.Rollback(context.Background()) }()
				if _, e = held.Exec(context.Background(), "SELECT pg_advisory_xact_lock(829114)"); e != nil {
					t.Fatal(e)
				}
				if _, e = f.pool.Exec(context.Background(), `CREATE FUNCTION block_terminal_recording() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock(829114); RETURN NEW; END $$; CREATE TRIGGER block_terminal_recording BEFORE INSERT ON scan_terminal_receipts FOR EACH ROW EXECUTE FUNCTION block_terminal_recording()`); e != nil {
					t.Fatal(e)
				}
				id := enqueueScanJob(t, f.pool, f.host, f.key)
				if e = scanruns.Insert(context.Background(), f.pool, scanruns.Run{ID: id, HostID: f.host, TriggerSource: scanruns.TriggerScheduled}); e != nil {
					t.Fatal(e)
				}
				parent, cancel := context.WithCancel(context.Background())
				defer cancel()
				done := make(chan struct{})
				var stop func()
				if mode == "dedicated" {
					go func() { _ = f.worker.Run(parent); close(done) }()
					stop = cancel
				} else {
					w := New(f.pool).WithConcurrency(2).WithScanProcessor(f.worker)
					w.Start(parent)
					stop = sync.OnceFunc(func() { go func() { w.Stop(); close(done) }() })
				}
				t.Cleanup(func() {
					_ = held.Rollback(context.Background())
					cancel()
					select {
					case <-done:
					case <-time.After(12 * time.Second):
						t.Error("recording runner leaked")
					}
				})
				wait, end := context.WithTimeout(context.Background(), 3*time.Second)
				defer end()
				for {
					var blocked int
					if e = f.pool.QueryRow(wait, "SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND objid=829114 AND NOT granted AND database=(SELECT oid FROM pg_database WHERE datname=current_database())").Scan(&blocked); e != nil {
						t.Fatal(e)
					}
					if blocked > 0 {
						break
					}
					select {
					case <-wait.Done():
						t.Fatal("terminal transaction never blocked")
					case <-time.After(5 * time.Millisecond):
					}
				}
				stop()
				select {
				case <-done:
					t.Fatal("runner returned before terminal recording")
				case <-time.After(100 * time.Millisecond):
				}
				if !f.process.Status().Available {
					t.Fatal("protection closed before terminal recording")
				}
				if e = f.pool.Ping(context.Background()); e != nil {
					t.Fatal(e)
				}
				if e = held.Rollback(context.Background()); e != nil {
					t.Fatal(e)
				}
				select {
				case <-done:
				case <-time.After(3 * time.Second):
					t.Fatal("runner did not join committed recording")
				}
				var receipts int
				if e = f.pool.QueryRow(context.Background(), "SELECT count(*) FROM scan_terminal_receipts WHERE scan_id=$1", id).Scan(&receipts); e != nil || receipts != 1 {
					t.Fatalf("missing final receipt: %d %v", receipts, e)
				}
				if f.calls.Load() != 0 {
					t.Fatal("recording repeated execution")
				}
			})
		}
	})
}
