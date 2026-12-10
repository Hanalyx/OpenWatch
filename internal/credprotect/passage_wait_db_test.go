//go:build openwatch_adapter_fixture

// @spec system-credential-protection

package credprotect

import (
	"testing"
	"time"
)

// @ac AC-33
func TestFenceTracking_PassageWriteWaitPastDeadline(t *testing.T) {
	t.Run("system-credential-protection/AC-33", func(t *testing.T) {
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
		// SHARE permits the fence's reads and SELECT FOR UPDATE, but blocks
		// the ROW EXCLUSIVE relation lock taken by the new passage UPDATE.
		hold := f.holdTx(ctx, `LOCK TABLE credprotect_submissions IN SHARE MODE`)
		done := make(chan error, 1)
		go func() { done <- db.Fence(ctx, sub.ID, FenceSSHPassword, fresh(Current{Active: true, Secret: pw(1)})) }()
		hold.awaitWaiter(ctx, "credprotect_submissions", sub.Deadline, done)
		f.untilDatabaseTime(ctx, sub.Deadline)
		hold.release(ctx)
		err = receive(t, ctx, done)
		if err == nil {
			t.Fatalf("fence admitted after passage UPDATE waited past deadline; tracking=%s", f.passage(sub.ID).tracking)
		}
		f.wantRefused(err, ErrFenceRefused)
		f.wantPassage(sub.ID, "unpassed", "", time.Time{})
	})
}
