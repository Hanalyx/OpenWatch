//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect/fingerprint"
	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/Hanalyx/openwatch/internal/secretkey"
	"github.com/jackc/pgx/v5"
)

type lifecycleCountDB struct {
	TxBeginner
	begins atomic.Int64
}

func (d *lifecycleCountDB) Begin(ctx context.Context) (pgx.Tx, error) {
	d.begins.Add(1)
	return d.TxBeginner.Begin(ctx)
}

func lifecycleWrapper(t *testing.T) *secretkey.Key {
	t.Helper()
	raw := make([]byte, secretkey.KeySize)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "credential-key")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	w, err := secretkey.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// @spec system-credential-protection
// @ac AC-107
func TestLifecycleConcurrentStartup(t *testing.T) {
	t.Run("system-credential-protection/AC-107", func(t *testing.T) {
		pool := dbtest.FreshPool(t)
		wrapper := lifecycleWrapper(t)
		db := &lifecycleCountDB{TxBeginner: pool}
		processes := make([]*Process, 2)
		errs := make([]error, 2)
		var wg sync.WaitGroup
		for i := range 2 {
			wg.Go(func() { processes[i], errs[i] = StartProcess(context.Background(), db, wrapper) })
		}
		wg.Wait()
		startupBegins := db.begins.Load()
		var snapshots []fingerprint.Snapshot
		for i, p := range processes {
			if p != nil {
				t.Cleanup(p.Close)
			}
			if errs[i] != nil || p == nil || !p.Status().Available {
				t.Fatalf("startup %d failed: %v", i, errs[i])
			}
			a, err := p.Admission()
			if err != nil || !a.Owner.complete() || a.Store == nil || a.Retry == nil || a.Keyrings != p {
				t.Fatalf("incomplete process composition: %v", err)
			}
			ring, err := p.Current(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			snapshots = append(snapshots, ring.Snapshot())
		}
		if snapshots[0] != snapshots[1] {
			t.Fatal("concurrent startup generated different keyrings")
		}
		if db.begins.Load() != startupBegins {
			t.Fatal("reading startup composition or Current touched the database")
		}
		var keys, registrations int
		if err := pool.QueryRow(context.Background(), `SELECT (SELECT count(*) FROM credprotect_fingerprint_keys), (SELECT count(*) FROM credprotect_owner_registrations)`).Scan(&keys, &registrations); err != nil {
			t.Fatal(err)
		}
		if keys != 1 || registrations != 2 {
			t.Fatalf("startup duplicated keys or missed owners: keys=%d registrations=%d", keys, registrations)
		}
		// The process must refuse its snapshot once final shutdown starts.
		for _, p := range processes {
			p.Close()
			if _, err := p.Current(context.Background()); !errors.Is(err, ErrProcessUnavailable) {
				t.Fatalf("closed process supplied admission material: %v", err)
			}
		}
	})
}

// @spec system-credential-protection
// @ac AC-107
func TestLifecycleDegradedStartup(t *testing.T) {
	t.Run("system-credential-protection/AC-107", func(t *testing.T) {
		for _, cause := range []string{"keyring", "owner", "uncertain-commit"} {
			t.Run(cause, func(t *testing.T) {
				f := newFixture(t)
				store := f.StoreBase()
				if cause == "keyring" {
					if _, err := f.pool.Exec(context.Background(), `UPDATE credprotect_fingerprint_keys SET wrapped='\x01'::bytea WHERE is_current`); err != nil {
						t.Fatal(err)
					}
				} else if cause == "owner" {
					store = New(f.pool, WithProcesses(&fakeProcs{identity: &Owner{}}))
				} else {
					store = New(commitFault{pool: f.pool, afterCommit: true}, WithProcesses(f.procs))
				}
				before := f.count(`SELECT count(*) FROM credprotect_fingerprint_keys`)
				p, err := startProcess(context.Background(), store, fixtureKeyring.wrapper, make(chan time.Time))
				if p != nil {
					t.Cleanup(p.Close)
				}
				if err == nil || p == nil || p.Status().Available || p.Status().StartupFailure == "" {
					t.Fatalf("failed %s initialization was usable: %v", cause, err)
				}
				if _, err := p.Admission(); !errors.Is(err, ErrProcessUnavailable) {
					t.Fatalf("admission after failed startup: %v", err)
				}
				if _, err := p.Current(context.Background()); !errors.Is(err, ErrProcessUnavailable) {
					t.Fatalf("Current initialized after failed startup: %v", err)
				}
				if f.count(`SELECT count(*) FROM credprotect_fingerprint_keys`) != before {
					t.Fatal("failed startup replaced keys")
				}
			})
		}
	})
}

// @spec system-credential-protection
// @ac AC-108
func TestLifecycleCancelThenFinalSettlement(t *testing.T) {
	t.Run("system-credential-protection/AC-108", func(t *testing.T) {
		f := newFixture(t)
		sub := lifecycleSubmission(f, f.host(), "record-after-cancel", true, false)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		p, err := startProcess(ctx, f.StoreBase(), fixtureKeyring.wrapper, make(chan time.Time))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(p.Close)
		a, err := p.Admission()
		if err != nil {
			t.Fatal(err)
		}
		cancel()
		if _, err := p.Admission(); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled process admitted: %v", err)
		}
		// Graceful worker drain keeps the original job budget and key snapshot.
		// No new composition or key initialization is permitted during drain.
		if _, err := p.Current(context.Background()); err != nil {
			t.Fatalf("cancellation cut off an existing job's snapshot: %v", err)
		}
		select {
		case <-p.queueDone:
			t.Fatal("parent cancellation stopped final recording before consumer drain")
		case <-time.After(100 * time.Millisecond):
		}
		// The consumer can hand off its last observed outcome after cancellation.
		if err := a.Retry.Enqueue(context.Background(), sub.ID, OutcomeUnknown); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for range 3 {
			wg.Go(p.Close)
		}
		wg.Wait()
		if st := p.Status(); !st.Stopped || st.Available || !st.Retry.Stopped || st.Retry.Pending != 0 || st.Retry.Dropped != 0 {
			t.Fatalf("not fully drained: %+v", st)
		}
		if f.count(`SELECT count(*) FROM credprotect_submissions WHERE id=$1 AND outcome='unknown' AND NOT slot_held AND ended_at IS NOT NULL`, sub.ID) != 1 {
			t.Fatal("final settlement lost on shutdown")
		}
	})
}

// @spec system-credential-protection
// @ac AC-108
func TestLifecycleDefaultTick(t *testing.T) {
	t.Run("system-credential-protection/AC-108", func(t *testing.T) {
		f := newFixture(t)
		sub := lifecycleSubmission(f, f.host(), "default-tick", false, false)
		f.clock.Advance(6 * time.Minute)
		started := time.Now()
		p, err := startProcess(context.Background(), f.StoreBase(), fixtureKeyring.wrapper, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(p.Close)
		deadline := time.Now().Add(35 * time.Second)
		for p.Status().Batches == 0 && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		if st := p.Status(); st.Batches != 1 || st.LastSweep.Released != 1 || time.Since(started) < 29*time.Second {
			t.Fatalf("default cadence or recovery incorrect: batches=%d released=%d elapsed=%v", st.Batches, st.LastSweep.Released, time.Since(started))
		}
		if f.slotHeld(sub.ID) {
			t.Fatal("default loop did not recover the eligible attempt")
		}
	})
}

// @spec system-credential-protection
// @ac AC-108
func TestLifecycleTicksAndDegradedRecovery(t *testing.T) {
	t.Run("system-credential-protection/AC-108", func(t *testing.T) {
		f := newFixture(t)
		sub := lifecycleSubmission(f, f.host(), "unpassed-degraded", false, false)
		f.clock.Advance(6 * time.Minute)
		if _, err := f.pool.Exec(context.Background(), `UPDATE credprotect_fingerprint_keys SET wrapped='\x01'::bytea WHERE is_current`); err != nil {
			t.Fatal(err)
		}
		ticks := make(chan time.Time)
		p, err := startProcess(context.Background(), f.StoreBase(), fixtureKeyring.wrapper, ticks)
		if p == nil || err == nil {
			t.Fatal("expected usable diagnostic process with failed admission")
		}
		t.Cleanup(p.Close)
		select {
		case ticks <- time.Now():
		case <-time.After(5 * time.Second):
			t.Fatal("maintenance did not start")
		}
		deadline := time.Now().Add(5 * time.Second)
		for p.Status().Batches == 0 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if st := p.Status(); st.Batches != 1 || st.LastSweep.Released != 1 || st.Available {
			t.Fatalf("degraded recovery did not run once: %+v", st)
		}
		if f.count(`SELECT count(*) FROM credprotect_untransmittable_proofs WHERE submission_id=$1`, sub.ID) != 1 {
			t.Fatal("recovery proof missing")
		}
		p.Close()
		select {
		case ticks <- time.Now():
			t.Fatal("closed loop accepted another tick")
		default:
		}
	})
}
