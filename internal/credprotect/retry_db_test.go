//go:build openwatch_adapter_fixture

// @spec system-credential-protection

package credprotect

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

func waitRetryDrain(t *testing.T, q *SettlementQueue) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for q.Status().Pending != 0 {
		select {
		case <-tick.C:
		case <-ctx.Done():
			t.Fatalf("queue did not drain: %+v", q.Status())
		}
	}
}

// @ac AC-52
func TestSettlementQueue_StoreReplay(t *testing.T) {
	t.Run("system-credential-protection/AC-52", func(t *testing.T) {
		for _, committed := range []bool{false, true} {
			t.Run(map[bool]string{false: "commit refused then timely recovery", true: "lost acknowledgment then duplicate"}[committed], func(t *testing.T) {
				f := newFixture(t)
				c, h := f.cred("ops"), f.host()
				sub := f.reserve(c, h, pw(1), KindVerification)
				before := f.releaseSnapshot()
				faulty := fixtureView(New(commitFault{pool: f.pool, afterCommit: committed}, WithClock(f.clock), WithProcesses(f.procs)), f)
				if _, err := faulty.Settle(context.Background(), sub.ID, OutcomeVerified); err == nil {
					t.Fatal("fault not exercised")
				}
				if !committed {
					f.wantReleaseSnapshot(before)
				}
				before = f.releaseSnapshot()
				results := make(chan Result, 1)
				q := retryQueue(t, settlementFunc(func(ctx context.Context, id uuid.UUID, o Outcome) (Result, error) {
					r, err := f.store.Settle(ctx, id, o)
					results <- r
					return r, err
				}), RetryQueueConfig{})
				enqueueRetry(t, q, sub.ID, OutcomeVerified)
				enqueueRetry(t, q, sub.ID, OutcomeVerified)
				cancel, done := runRetries(t, q)
				t.Cleanup(func() { stopRetries(t, cancel, done) })
				waitRetryDrain(t, q)
				r := <-results
				if r.Duplicate != committed || r.Late || (!committed && (!r.Released || r.Recovery == uuid.Nil)) {
					t.Fatalf("replay: %+v", r)
				}
				if committed {
					f.wantReleaseSnapshot(before)
				}
				f.wantMode(c, h, pw(1), ModeActive)
				if f.slotHeld(sub.ID) || f.count(`SELECT count(*) FROM credprotect_recoveries`) != 1 {
					t.Fatal("timely recovery was not recorded exactly once")
				}
			})
		}
		t.Run("recorded conflict is dropped", func(t *testing.T) {
			f := newFixture(t)
			c, h := f.cred("ops"), f.host()
			sub := f.reserve(c, h, pw(1), KindVerification)
			f.settle(sub.ID, OutcomeRejected)
			before := f.releaseSnapshot()
			q := retryQueue(t, f.store, RetryQueueConfig{})
			enqueueRetry(t, q, sub.ID, OutcomeVerified)
			cancel, done := runRetries(t, q)
			waitRetryDrain(t, q)
			stopRetries(t, cancel, done)
			if status := q.Status(); status.Conflicts != 1 || status.RecordingFailures != 2 || status.Dropped != 0 {
				t.Fatalf("conflict status: %+v", status)
			}
			f.wantReleaseSnapshot(before)
		})
	})
}

// @ac AC-53
func TestSettlementQueue_ExpiryBeforeReplay(t *testing.T) {
	t.Run("system-credential-protection/AC-53", func(t *testing.T) {
		for _, o := range []Outcome{OutcomeVerified, OutcomeRejected} {
			t.Run(string(o), func(t *testing.T) {
				f := newFixture(t)
				c, h := f.cred("ops"), f.host()
				sub := f.reserve(c, h, pw(1), KindVerification)
				faulty := fixtureView(New(commitFault{pool: f.pool}, WithClock(f.clock), WithProcesses(f.procs)), f)
				if _, err := faulty.Settle(context.Background(), sub.ID, o); err == nil {
					t.Fatal("fault not exercised")
				}
				q := retryQueue(t, f.store, RetryQueueConfig{})
				enqueueRetry(t, q, sub.ID, o)
				f.clock.Advance(6 * time.Minute)
				if n, err := f.store.Expire(context.Background()); err != nil || n != 1 {
					t.Fatalf("expiry: %d %v", n, err)
				}
				f.releaseUntransmittable(sub.ID)
				proof := f.untransmittableProof(sub.ID)
				oldAt := str(f.submissionField(sub.ID, "outcome_at"))
				cancel, done := runRetries(t, q)
				t.Cleanup(func() { stopRetries(t, cancel, done) })
				waitRetryDrain(t, q)
				if f.untransmittableProof(sub.ID) != proof || f.slotHeld(sub.ID) || str(f.submissionField(sub.ID, "outcome_at")) != oldAt || str(f.submissionField(sub.ID, "outcome")) != "unknown" || str(f.submissionField(sub.ID, "outcome_by")) != "expiry" || str(f.submissionField(sub.ID, "late_outcome")) != string(o) {
					t.Fatal("replay replaced expiry or proof, or did not keep the late outcome")
				}
				if f.count(`SELECT count(*) FROM credprotect_recoveries`) != 0 {
					t.Fatal("late replay recovered")
				}
				wantAllowance := 0
				if o == OutcomeRejected {
					wantAllowance = 1
				}
				if f.allowanceRows(sub.ID) != wantAllowance {
					t.Fatal("restrictive replay allowance is wrong")
				}
				f.wantMode(c, h, pw(1), ModeBlocked)
				before := f.releaseSnapshot()
				enqueueRetry(t, q, sub.ID, o)
				waitRetryDrain(t, q)
				f.wantReleaseSnapshot(before)
			})
		}
	})
}

// @ac AC-51
func TestSettlementQueue_RecordingFailureKeepsStoreUnresolved(t *testing.T) {
	t.Run("system-credential-protection/AC-51", func(t *testing.T) {
		f := newFixture(t)
		c, h := f.cred("ops"), f.host()
		sub := f.reserve(c, h, pw(1), KindVerification)
		before := f.releaseSnapshot()
		faulty := fixtureView(New(commitFault{pool: f.pool}, WithClock(f.clock), WithProcesses(f.procs)), f)
		if _, err := faulty.Settle(context.Background(), sub.ID, OutcomeVerified); err == nil {
			t.Fatal("fault not exercised")
		}
		q := retryQueue(t, faulty, RetryQueueConfig{Capacity: 1})
		enqueueRetry(t, q, sub.ID, OutcomeVerified)
		full := retryQueue(t, faulty, RetryQueueConfig{Capacity: 1})
		enqueueRetry(t, full, uuid.New(), OutcomeUnknown)
		if err := full.Enqueue(context.Background(), sub.ID, OutcomeVerified); !errors.Is(err, ErrRetryQueueFull) {
			t.Fatal(err)
		}
		if status := full.Status(); status.Pending != 1 || status.RecordingFailures != 2 || status.EnqueueFailures != 1 {
			t.Fatalf("recording failure missing from status: %+v", status)
		}
		f.wantReleaseSnapshot(before)
		// A canceled run goes directly to its one bounded final attempt.
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := q.Run(ctx); err != nil {
			t.Fatal(err)
		}
		if status := q.Status(); status.Pending != 0 || status.Dropped != 1 || status.RecordingFailures != 2 {
			t.Fatalf("shutdown status: %+v", status)
		}
		if !f.slotHeld(sub.ID) || f.submissionField(sub.ID, "outcome") != nil {
			t.Fatal("queue fabricated completion")
		}
		f.wantReleaseSnapshot(before)
	})
}

// @ac AC-54
func TestSettlementQueue_RestartLosesEntriesRequiresProof(t *testing.T) {
	t.Run("system-credential-protection/AC-54", func(t *testing.T) {
		for _, passed := range []bool{false, true} {
			t.Run(map[bool]string{false: "unpassed needs deadline and release proof", true: "passed needs native termination proof"}[passed], func(t *testing.T) {
				f := newFixture(t)
				c, h := f.cred("ops"), f.host()
				sub := f.reserve(c, h, pw(1), KindVerification)
				if passed {
					if err := f.store.Fence(context.Background(), sub.ID, FenceSSHPassword, fresh(Current{Active: true, Secret: pw(1)})); err != nil {
						t.Fatal(err)
					}
				}
				before := f.releaseSnapshot()
				// Abandon the old process's memory without invoking graceful shutdown.
				old := retryQueue(t, f.store, RetryQueueConfig{})
				enqueueRetry(t, old, sub.ID, OutcomeVerified)
				restarted := retryQueue(t, f.store, RetryQueueConfig{})
				if restarted.Status().Pending != 0 {
					t.Fatal("restart restored memory")
				}
				cancel, done := runRetries(t, restarted)
				stopRetries(t, cancel, done)
				f.wantReleaseSnapshot(before)
				if _, err := f.store.ReleaseIfTerminated(context.Background(), sub.ID); !errors.Is(err, ErrNotTerminated) {
					t.Fatal(err)
				}
				if _, err := f.store.ReleaseIfUntransmittable(context.Background(), sub.ID); err == nil {
					t.Fatal("released before deadline")
				}
				f.clock.Advance(6 * time.Minute)
				if _, err := f.store.Expire(context.Background()); err != nil {
					t.Fatal(err)
				}
				if !f.slotHeld(sub.ID) {
					t.Fatal("restart or expiry released live owner")
				}
				if passed {
					if _, err := f.store.ReleaseIfUntransmittable(context.Background(), sub.ID); err == nil {
						t.Fatal("released passed owner")
					}
					f.procs.kill(owner.PID)
					if r, err := f.store.ReleaseIfTerminated(context.Background(), sub.ID); err != nil || !r.Released {
						t.Fatalf("proof release: %+v %v", r, err)
					}
					if f.count(`SELECT count(*) FROM credprotect_termination_proofs WHERE submission_id=$1`, sub.ID) != 1 {
						t.Fatal("native proof missing")
					}
				} else {
					f.releaseUntransmittable(sub.ID)
					_ = f.untransmittableProof(sub.ID)
				}
				if f.slotHeld(sub.ID) || f.count(`SELECT count(*) FROM credprotect_recoveries`) != 0 {
					t.Fatal("proof recovered secret or failed to release")
				}
				f.wantMode(c, h, pw(1), ModeBlocked)
			})
		}
	})
}
