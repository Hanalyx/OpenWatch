//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

func lifecycleSubmission(f *fixture, h uuid.UUID, name string, passed, dead bool) Submission {
	f.t.Helper()
	c := f.cred(name)
	r := f.req(c, h, pw(1), KindVerification)
	if dead {
		identity := owner
		identity.PID = 98765
		r.Owner = f.registeredProcess(identity)
	}
	sub, err := f.store.Reserve(context.Background(), r)
	if err != nil {
		f.t.Fatal(err)
	}
	if passed {
		if err := f.store.Fence(context.Background(), sub.ID, FenceSSHPassword,
			fresh(Current{Active: true, Secret: pw(1)})); err != nil {
			f.t.Fatal(err)
		}
	}
	return sub
}

// @spec system-credential-protection
// @ac AC-105
func TestLifecycleSweepFairness(t *testing.T) {
	t.Run("system-credential-protection/AC-105", func(t *testing.T) {
		f := newFixture(t)
		h := f.host()
		for i := range 101 {
			lifecycleSubmission(f, h, fmt.Sprintf("live-%03d", i), true, false)
		}
		dead := lifecycleSubmission(f, h, "terminated-later", true, true)
		f.clock.Advance(6 * time.Minute)
		first, err := f.store.SweepBatch(context.Background(), uuid.Nil)
		if err != nil || first.Examined != 100 || first.Expired != 100 || first.Released != 0 {
			t.Fatalf("first page=%+v err=%v", first, err)
		}
		second, err := f.store.SweepBatch(context.Background(), first.After)
		if err != nil || second.Examined != 2 || second.Expired != 2 || second.Released != 1 || second.After != dead.ID {
			t.Fatalf("later terminated owner starved: %+v err=%v", second, err)
		}
		wrap, err := f.store.SweepBatch(context.Background(), second.After)
		if err != nil || wrap.After != uuid.Nil || wrap.Examined != 0 {
			t.Fatalf("cursor did not wrap: %+v err=%v", wrap, err)
		}
		again, err := f.store.SweepBatch(context.Background(), wrap.After)
		if err != nil || again.Examined != 100 || again.Expired != 0 || again.Released != 0 {
			t.Fatalf("live rows were not revisited safely: %+v err=%v", again, err)
		}
		if f.count(`SELECT count(*) FROM credprotect_termination_proofs WHERE submission_id=$1`, dead.ID) != 1 {
			t.Fatal("terminated owner has no unique native proof")
		}
	})
}

// @spec system-credential-protection
// @ac AC-105
func TestLifecycleSweepLockedRowDoesNotStarve(t *testing.T) {
	t.Run("system-credential-protection/AC-105", func(t *testing.T) {
		f := newFixture(t)
		h := f.host()
		locked := lifecycleSubmission(f, h, "locked-first", true, false)
		dead := lifecycleSubmission(f, h, "dead-second", true, true)
		f.clock.Advance(6 * time.Minute)
		tx, err := f.pool.Begin(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(context.Background()) }()
		if err := lockUsername(context.Background(), tx, "locked-first"); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		progress, err := f.store.SweepBatch(ctx, uuid.Nil)
		if !errors.Is(err, context.DeadlineExceeded) || progress.After != locked.ID || progress.Examined != 1 {
			t.Fatalf("blocked-row progress lost: %+v err=%v", progress, err)
		}
		next, err := f.store.SweepBatch(context.Background(), progress.After)
		if err != nil || next.After != dead.ID || next.Released != 1 {
			t.Fatalf("locked row starved later owner: %+v err=%v", next, err)
		}
		if f.count(`SELECT count(*) FROM credprotect_submissions WHERE id=$1 AND outcome IS NULL AND slot_held`, locked.ID) != 1 {
			t.Fatal("timed-out row changed protection")
		}
	})
}

// @spec system-credential-protection
// @ac AC-106
func TestLifecycleSweepProofsAndOverrides(t *testing.T) {
	t.Run("system-credential-protection/AC-106", func(t *testing.T) {
		f := newFixture(t)
		h := f.host()
		unpassed := lifecycleSubmission(f, h, "unpassed", false, false)
		passed := lifecycleSubmission(f, h, "passed-live", true, false)
		overridden := lifecycleSubmission(f, h, "overridden-unpassed", false, false)
		if err := f.store.Override(context.Background(), overridden.ID, f.user, "fixture risk acknowledgment", true); err != nil {
			t.Fatal(err)
		}
		f.clock.Advance(6 * time.Minute)
		var wg sync.WaitGroup
		errs := make(chan error, 2)
		for range 2 {
			wg.Go(func() {
				_, err := f.store.SweepBatch(context.Background(), uuid.Nil)
				errs <- err
			})
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatal(err)
			}
		}
		for _, id := range []uuid.UUID{unpassed.ID, overridden.ID} {
			if f.count(`SELECT count(*) FROM credprotect_untransmittable_proofs WHERE submission_id=$1`, id) != 1 ||
				f.count(`SELECT count(*) FROM credprotect_submissions WHERE id=$1 AND NOT slot_held AND ended_reason='untransmittable' AND outcome='unknown'`, id) != 1 ||
				f.count(`SELECT count(*) FROM credprotect_restrictions WHERE submission_id=$1`, id) == 0 {
				t.Fatalf("proof or restrictions missing for %s", id)
			}
		}
		if f.count(`SELECT count(*) FROM credprotect_submissions WHERE id=$1 AND slot_held AND ended_at IS NULL AND outcome='unknown'`, passed.ID) != 1 ||
			f.count(`SELECT count(*) FROM credprotect_untransmittable_proofs WHERE submission_id=$1`, passed.ID) != 0 {
			t.Fatal("passed live owner released or proof invented")
		}
		before := f.releaseSnapshot()
		if _, err := f.store.SweepBatch(context.Background(), uuid.Nil); err != nil {
			t.Fatal(err)
		}
		f.wantReleaseSnapshot(before)
	})
}
