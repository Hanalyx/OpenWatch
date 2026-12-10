//go:build openwatch_adapter_fixture

package credprotect

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// @spec system-credential-protection
// @ac AC-86
func TestSudoDirectoryReservationFinalWriteExpiry(t *testing.T) {
	t.Run("system-credential-protection/AC-86", func(t *testing.T) {
		sf := newSudoFixture(t)
		sf.f.StoreBase().clock = nil
		ctx := boundedCtx(t)
		directory := sf.f.directory("expiry-directory", sf.auth.Account().Username(), AdmissionUsable)
		bindClass(t, sf.f, sf.auth.Account(), Target{Scope: ScopeDirectory, Directory: directory})
		sf.issuer.source.lifetime = 3 * time.Second
		challenge := sf.begin(t)
		ref, err := sf.issuer.Commit(ctx, challenge, fixtureShortReceipt(sf, challenge, 3*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		before := sf.f.releaseSnapshot()
		hold := sf.f.holdTx(ctx, `LOCK TABLE credprotect_directory_bindings IN SHARE MODE`)
		done := make(chan error, 1)
		go func() {
			_, err := sf.f.StoreBase().Reserve(ctx, Request{Authentication: sf.auth, Kind: KindVerification,
				Stage: "sudo", Owner: owner, TTL: time.Minute, Sudo: &SudoAdmission{ref, sf.descriptor}})
			done <- err
		}()
		expires := challenge.context.StartedAt.Add(3 * time.Second)
		// Prove Reserve reached its final INSERT before expiry, then hold it
		// beyond expiry using the database clock rather than a scheduler sleep.
		hold.awaitWaiter(ctx, "credprotect_directory_bindings", expires, done)
		sf.f.untilDatabaseTime(ctx, expires)
		hold.release(ctx)
		if err := receive(t, ctx, done); !errors.Is(err, ErrSudoProfileStale) {
			t.Fatalf("reservation committed after profile expiry: want ErrSudoProfileStale, got %v", err)
		}
		sf.f.wantReleaseSnapshot(before)
		for _, table := range []string{"credprotect_submissions", "credprotect_sudo_submission_bindings", "credprotect_directory_bindings"} {
			if sudoCount(t, sf.f, table) != 0 {
				t.Fatalf("expired reservation retained rows in %s", table)
			}
		}
		if sudoCount(t, sf.f, "credprotect_sudo_profiles") != 1 || sudoCount(t, sf.f, "credprotect_sudo_evidence") != 1 {
			t.Fatal("reservation rollback damaged retained profile evidence")
		}
	})
}

// @spec system-credential-protection
// @ac AC-86
func TestSudoDirectoryReservationBeforeExpiry(t *testing.T) {
	t.Run("system-credential-protection/AC-86", func(t *testing.T) {
		sf := newSudoFixture(t)
		directory := sf.f.directory("usable-directory", sf.auth.Account().Username(), AdmissionUsable)
		bindClass(t, sf.f, sf.auth.Account(), Target{Scope: ScopeDirectory, Directory: directory})
		sub := sf.reserve(t, sf.issue(t))
		for _, table := range []string{"credprotect_submissions", "credprotect_sudo_submission_bindings", "credprotect_directory_bindings"} {
			if sudoCount(t, sf.f, table) != 1 {
				t.Fatalf("directory reservation missing row in %s", table)
			}
		}
		if err := sf.f.StoreBase().Fence(boundedCtx(t), sub.ID, FenceSudoLaunch, sf.auth); err != nil {
			t.Fatal(err)
		}
	})
}

// @spec system-credential-protection
// @ac AC-91
func TestSudoExpiryFirstLateRevocation(t *testing.T) {
	t.Run("system-credential-protection/AC-91", func(t *testing.T) {
		for _, advanceEpoch := range []bool{false, true} {
			name := "expiry_before_late_report"
			if advanceEpoch {
				name = "newer_epoch_profile_before_old_late_report"
			}
			t.Run(name, func(t *testing.T) {
				sf := newSudoFixture(t)
				ctx := boundedCtx(t)
				old := sf.issue(t)
				sub := sf.reserve(t, old)
				sf.f.clock.Advance(3 * time.Hour)
				if n, err := sf.f.StoreBase().Expire(ctx); err != nil || n != 1 {
					t.Fatalf("expiry count=%d error=%v", n, err)
				}
				if advanceEpoch {
					if err := NewSudoProfileAdministrator(sf.f.StoreBase()).Revoke(ctx, old.id,
						SudoEvidenceActor{sf.f.user, newID(), "advance before replacement evidence"}); err != nil {
						t.Fatal(err)
					}
				}
				newer := sf.issue(t)
				checkNewer := func() error {
					return sf.f.StoreBase().inTx(ctx, func(tx pgx.Tx) error {
						_, err := sf.f.StoreBase().checkSudoProfile(ctx, tx, sf.auth.Account(), SudoAdmission{newer, sf.descriptor})
						return err
					})
				}
				if err := checkNewer(); err != nil {
					t.Fatalf("newer profile control: %v", err)
				}
				epoch := func() int64 {
					var n int64
					if err := sf.f.pool.QueryRow(ctx, `SELECT epoch FROM credprotect_sudo_account_gates`).Scan(&n); err != nil {
						t.Fatal(err)
					}
					return n
				}
				beforeEpoch := epoch()
				beforeEvents := sudoCount(t, sf.f, "credprotect_sudo_revocations")
				outcomeAt := str(sf.f.submissionField(sub.ID, "outcome_at"))
				res, err := sf.f.StoreBase().Settle(ctx, sub.ID, OutcomeUnsupportedProfile)
				if err != nil || !res.Late || !res.Released || res.Duplicate || len(res.Blocks) != 1 {
					t.Fatalf("late settlement result=%+v error=%v", res, err)
				}
				if epoch() != beforeEpoch+1 || sudoCount(t, sf.f, "credprotect_sudo_revocations") != beforeEvents+1 {
					t.Fatal("late violation failed to revoke current account epoch exactly once")
				}
				if err := checkNewer(); !errors.Is(err, ErrSudoProfileStale) {
					t.Fatalf("newer profile survives old late violation: %v", err)
				}
				if str(sf.f.submissionField(sub.ID, "outcome")) != string(OutcomeUnknown) ||
					str(sf.f.submissionField(sub.ID, "outcome_by")) != "expiry" ||
					str(sf.f.submissionField(sub.ID, "outcome_at")) != outcomeAt ||
					str(sf.f.submissionField(sub.ID, "late_outcome")) != string(OutcomeUnsupportedProfile) || sf.f.slotHeld(sub.ID) {
					t.Fatal("late report replaced expiry evidence or retained slot")
				}
				before := sf.f.releaseSnapshot()
				duplicates := make(chan error, 8)
				var reports sync.WaitGroup
				for n := 0; n < 8; n++ {
					reports.Add(1)
					go func() {
						defer reports.Done()
						duplicate, err := sf.f.StoreBase().Settle(ctx, sub.ID, OutcomeUnsupportedProfile)
						if err == nil && !duplicate.Duplicate {
							err = errors.New("repeated late report was not a duplicate")
						}
						duplicates <- err
					}()
				}
				reports.Wait()
				close(duplicates)
				for err := range duplicates {
					if err != nil {
						t.Fatal(err)
					}
				}
				if _, err := sf.f.StoreBase().Settle(ctx, sub.ID, OutcomeVerified); !errors.Is(err, ErrOutcomeConflict) {
					t.Fatalf("conflicting late success: %v", err)
				}
				sf.f.wantReleaseSnapshot(before)
				if epoch() != beforeEpoch+1 || sudoCount(t, sf.f, "credprotect_sudo_revocations") != beforeEvents+1 {
					t.Fatal("duplicate or conflicting report changed revocation")
				}
			})
		}
	})
}

// @spec system-credential-protection
// @ac AC-91
func TestSudoExpiryFirstLateSuccessPreservesAuthority(t *testing.T) {
	t.Run("system-credential-protection/AC-91", func(t *testing.T) {
		sf := newSudoFixture(t)
		ctx := boundedCtx(t)
		ref := sf.issue(t)
		sub := sf.reserve(t, ref)
		if err := NewSudoProfileAdministrator(sf.f.StoreBase()).Revoke(ctx, ref.id,
			SudoEvidenceActor{sf.f.user, newID(), "revoke before late success"}); err != nil {
			t.Fatal(err)
		}
		sf.f.clock.Advance(3 * time.Hour)
		if n, err := sf.f.StoreBase().Expire(ctx); err != nil || n != 1 {
			t.Fatalf("expiry count=%d error=%v", n, err)
		}
		before := sf.f.releaseSnapshot()
		res, err := sf.f.StoreBase().Settle(ctx, sub.ID, OutcomeVerified)
		if err != nil || !res.Late || res.Duplicate || res.Recovery != (Result{}).Recovery || res.HostRecovery != (Result{}).HostRecovery {
			t.Fatalf("late success changed recovery: result=%+v error=%v", res, err)
		}
		after := sf.f.releaseSnapshot()
		for _, table := range []string{"credprotect_restrictions", "credprotect_recoveries", "credprotect_verified_secrets",
			"credprotect_untransmittable_proofs", "credprotect_termination_proofs"} {
			if before[table] != after[table] {
				t.Fatalf("late success changed %s", table)
			}
		}
		if str(sf.f.submissionField(sub.ID, "outcome")) != string(OutcomeUnknown) ||
			str(sf.f.submissionField(sub.ID, "late_outcome")) != string(OutcomeVerified) {
			t.Fatal("late success replaced expiry outcome")
		}
		if sudoCount(t, sf.f, "credprotect_sudo_revocations") != 1 {
			t.Fatal("late success changed revocations")
		}
		if err := sf.f.StoreBase().inTx(ctx, func(tx pgx.Tx) error {
			_, err := sf.f.StoreBase().checkSudoProfile(ctx, tx, sf.auth.Account(), SudoAdmission{ref, sf.descriptor})
			return err
		}); !errors.Is(err, ErrSudoProfileStale) {
			t.Fatalf("late success revived old authority: %v", err)
		}
	})
}
