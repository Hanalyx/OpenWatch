// @spec system-credential-protection

package credprotect

import (
	"context"
	"testing"
	"time"
)

// @ac AC-33
// AC-33: a Store without an injected clock decides with database time,
// sampled after its locks. A fence whose transaction starts before the
// deadline, then waits on a lock until after it, is refused. A reservation
// whose transaction waits on the username's lock gets its deadline counted
// from after the wait.
func TestDatabaseTime_SampledAfterTheLocks(t *testing.T) {
	t.Run("system-credential-protection/AC-33", func(t *testing.T) {
		ctx := context.Background()
		t.Run("a fence that waited past its deadline is refused", func(t *testing.T) {
			f := newFixture(t)
			c, h := f.cred("ops"), f.host()
			f.activate(c, h, pw(1))
			db := New(f.pool, WithProcesses(f.procs))
			req := f.req(c, h, pw(1), KindOrdinary)
			req.TTL = time.Second
			sub, err := db.Reserve(ctx, req)
			if err != nil {
				t.Fatal(err)
			}
			// Hold the credential row, which the fence takes FOR SHARE, until
			// the deadline has passed.
			hold, err := f.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := hold.Exec(ctx, `SELECT 1 FROM credentials WHERE id = $1 FOR UPDATE`, c); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- db.Fence(ctx, sub.ID, fresh(Current{Active: true, Secret: pw(1)})) }()
			time.Sleep(1500 * time.Millisecond)
			if err := hold.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				f.wantRefused(err, ErrFenceRefused)
			case <-time.After(10 * time.Second):
				t.Fatal("the fence did not finish")
			}
		})
		t.Run("a reservation's deadline counts from after its lock wait", func(t *testing.T) {
			f := newFixture(t)
			c, h := f.cred("ops"), f.host()
			f.activate(c, h, pw(1))
			db := New(f.pool, WithProcesses(f.procs))
			hold, err := f.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := lockUsername(ctx, hold, "ops"); err != nil {
				t.Fatal(err)
			}
			var start time.Time
			if err := f.pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&start); err != nil {
				t.Fatal(err)
			}
			req := f.req(c, h, pw(1), KindOrdinary)
			req.TTL = 2 * time.Second
			type result struct {
				sub Submission
				err error
			}
			done := make(chan result, 1)
			go func() { s, err := db.Reserve(ctx, req); done <- result{s, err} }()
			const wait = 1500 * time.Millisecond
			time.Sleep(wait)
			if err := hold.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			r := <-done
			if r.err != nil {
				t.Fatal(r.err)
			}
			if min := start.Add(wait + req.TTL - 100*time.Millisecond); r.sub.Deadline.Before(min) {
				t.Fatalf("deadline %s is before %s: it counted from before the lock wait", r.sub.Deadline, min)
			}
		})
	})
}
