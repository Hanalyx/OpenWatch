// @spec system-credential-protection

package credprotect

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// lockHolder is a transaction that holds a lock another operation must wait
// on. It is rolled back at cleanup if the test has not released it.
type lockHolder struct {
	t   *testing.T
	f   *fixture
	tx  pgx.Tx
	pid int32
}

func (f *fixture) holdTx(ctx context.Context, sql string, args ...any) *lockHolder {
	f.t.Helper()
	tx, err := f.pool.Begin(ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	h := &lockHolder{t: f.t, f: f, tx: tx}
	if err := tx.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&h.pid); err != nil {
		f.t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, sql, args...); err != nil {
		f.t.Fatal(err)
	}
	return h
}

// awaitWaiter returns once another backend is observed waiting on this
// holder, by pg_blocking_pids, and on the named relation when one is given.
// It fails if done delivers first, or if the database clock reaches before
// first: a wait observed only after the deadline would prove nothing.
func (h *lockHolder) awaitWaiter(ctx context.Context, relation string, before time.Time, done <-chan error) {
	h.t.Helper()
	for {
		var waiting, late bool
		err := h.f.pool.QueryRow(ctx, `
			SELECT EXISTS (SELECT 1 FROM pg_locks l
			                WHERE NOT l.granted AND $1 = ANY(pg_blocking_pids(l.pid))
			                  AND ($2 = '' OR l.relation = to_regclass($2))),
			       clock_timestamp() >= $3`, h.pid, relation, before).Scan(&waiting, &late)
		if err != nil {
			h.t.Fatal(err)
		}
		if late {
			h.t.Fatalf("no wait on the held lock was observed before %s", before)
		}
		if waiting {
			return
		}
		select {
		case err := <-done:
			h.t.Fatalf("the operation finished without waiting on the held lock: %v", err)
		case <-ctx.Done():
			h.t.Fatal(ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// release rolls the holder back and returns the database time sampled just
// before it, so every lock the waiter takes afterward is later than that.
func (h *lockHolder) release(ctx context.Context) time.Time {
	h.t.Helper()
	var at time.Time
	if err := h.f.pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&at); err != nil {
		h.t.Fatal(err)
	}
	if err := h.tx.Rollback(ctx); err != nil {
		h.t.Fatal(err)
	}
	return at
}

// untilDatabaseTime waits until the database clock is past at.
func (f *fixture) untilDatabaseTime(ctx context.Context, at time.Time) {
	f.t.Helper()
	for {
		var past bool
		if err := f.pool.QueryRow(ctx, `SELECT clock_timestamp() > $1`, at).Scan(&past); err != nil {
			f.t.Fatal(err)
		}
		if past {
			return
		}
		select {
		case <-ctx.Done():
			f.t.Fatal(ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// boundedCtx is a context for one scenario, canceled at cleanup, so a stuck
// operation fails the test instead of hanging it.
func boundedCtx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// receive waits for done within ctx.
func receive[T any](t *testing.T, ctx context.Context, done <-chan T) T {
	t.Helper()
	select {
	case v := <-done:
		return v
	case <-ctx.Done():
		t.Fatalf("the operation did not finish: %v", ctx.Err())
		panic("unreachable")
	}
}

// @ac AC-33
// AC-33: a Store without an injected clock decides with database time,
// sampled after its locks and reads. Each scenario observes the operation
// actually waiting on the held lock, through pg_locks, before releasing it.
func TestDatabaseTime_SampledAfterTheLocks(t *testing.T) {
	t.Run("system-credential-protection/AC-33", func(t *testing.T) {
		t.Run("a fence that waited past its deadline is refused", func(t *testing.T) {
			ctx := boundedCtx(t)
			f := newFixture(t)
			c, h := f.cred("ops"), f.host()
			f.activate(c, h, pw(1))
			db := fixtureView(New(f.pool, WithProcesses(f.procs)), f)
			req := f.req(c, h, pw(1), KindOrdinary)
			req.TTL = 2 * time.Second
			sub, err := db.Reserve(ctx, req)
			if err != nil {
				t.Fatal(err)
			}
			// The credential row, which the fence takes FOR SHARE.
			hold := f.holdTx(ctx, `SELECT 1 FROM credentials WHERE id = $1 FOR UPDATE`, c)
			done := make(chan error, 1)
			go func() { done <- db.Fence(ctx, sub.ID, FenceSSHPassword, fresh(Current{Active: true, Secret: pw(1)})) }()
			hold.awaitWaiter(ctx, "", sub.Deadline, done)
			f.untilDatabaseTime(ctx, sub.Deadline)
			hold.release(ctx)
			f.wantRefused(receive(t, ctx, done), ErrFenceRefused)
		})
		t.Run("a fence whose protection read waited past its deadline is refused", func(t *testing.T) {
			ctx := boundedCtx(t)
			f := newFixture(t)
			c, h := f.cred("ops"), f.host()
			f.activate(c, h, pw(1))
			db := fixtureView(New(f.pool, WithProcesses(f.procs)), f)
			req := f.req(c, h, pw(1), KindOrdinary)
			req.TTL = 2 * time.Second
			sub, err := db.Reserve(ctx, req)
			if err != nil {
				t.Fatal(err)
			}
			// The restrictions table is read after the fence's first deadline
			// check, so this wait is one that check cannot see.
			hold := f.holdTx(ctx, `LOCK TABLE credprotect_restrictions IN ACCESS EXCLUSIVE MODE`)
			done := make(chan error, 1)
			go func() { done <- db.Fence(ctx, sub.ID, FenceSSHPassword, fresh(Current{Active: true, Secret: pw(1)})) }()
			hold.awaitWaiter(ctx, "credprotect_restrictions", sub.Deadline, done)
			f.untilDatabaseTime(ctx, sub.Deadline)
			hold.release(ctx)
			f.wantRefused(receive(t, ctx, done), ErrFenceRefused)
		})
		t.Run("a reservation's deadline counts from after its lock wait", func(t *testing.T) {
			ctx := boundedCtx(t)
			f := newFixture(t)
			c, h := f.cred("ops"), f.host()
			f.activate(c, h, pw(1))
			db := fixtureView(New(f.pool, WithProcesses(f.procs)), f)
			hold := f.holdTx(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "credprotect:ops")
			req := f.req(c, h, pw(1), KindOrdinary)
			req.TTL = 2 * time.Second
			type result struct {
				sub Submission
				err error
			}
			done := make(chan result, 1)
			errs := make(chan error, 1)
			go func() {
				s, err := db.Reserve(ctx, req)
				done <- result{s, err}
				errs <- err
			}()
			var start time.Time
			if err := f.pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&start); err != nil {
				t.Fatal(err)
			}
			hold.awaitWaiter(ctx, "", start.Add(req.TTL), errs)
			// Keep it waiting long enough that a deadline counted from before
			// the wait is distinguishable.
			f.untilDatabaseTime(ctx, start.Add(time.Second))
			released := hold.release(ctx)
			r := receive(t, ctx, done)
			if r.err != nil {
				t.Fatal(r.err)
			}
			if min := released.Add(req.TTL); r.sub.Deadline.Before(min) {
				t.Fatalf("deadline %s is before %s: it counted from before the lock wait", r.sub.Deadline, min)
			}
		})
	})
}
