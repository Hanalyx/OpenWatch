//go:build openwatch_adapter_fixture

// @spec system-credential-protection

package credprotect

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// allowanceRows counts allowance_used restrictions written by submission.
func (f *fixture) allowanceRows(sub uuid.UUID) int {
	f.t.Helper()
	return f.count(`SELECT count(*) FROM credprotect_restrictions WHERE submission_id = $1 AND kind = 'allowance_used'`, sub)
}

func (f *fixture) submissionField(sub uuid.UUID, column string) *string {
	f.t.Helper()
	var v *string
	if err := f.pool.QueryRow(context.Background(),
		`SELECT `+column+`::text FROM credprotect_submissions WHERE id = $1`, sub).Scan(&v); err != nil {
		f.t.Fatalf("read %s: %v", column, err)
	}
	return v
}

func str(p *string) string {
	if p == nil {
		return "<null>"
	}
	return *p
}

// uncertainInitial reserves the automatic first verification of s and ends
// it with an outcome that establishes nothing, by the route named.
func (f *fixture) uncertainInitial(c, h uuid.UUID, s Secret, route string) Submission {
	f.t.Helper()
	ctx := context.Background()
	sub := f.reserve(c, h, s, KindVerification)
	switch route {
	case "owner":
		f.settle(sub.ID, OutcomeUnknown)
	case "expiry":
		f.clock.Advance(6 * time.Minute)
		if n, err := f.store.Expire(ctx); err != nil || n != 1 {
			f.t.Fatalf("expire: %d %v", n, err)
		}
	case "termination":
		f.procs.kill(owner.PID)
		if _, err := f.store.ReleaseIfTerminated(ctx, sub.ID); err != nil {
			f.t.Fatalf("release: %v", err)
		}
	default:
		f.t.Fatalf("route %q", route)
	}
	return sub
}

// @ac AC-28
// AC-28: a verification records its origin, derived by the store. A
// rejected or unsuccessful initial verification spends the allowance; an
// initial verification that establishes nothing (ambiguous or unknown, by
// the owner, expiry or termination) keeps its block and cooldown but not
// the allowance; an operator follow-up spends it on any restrictive
// outcome. Legacy rows without an origin keep spending it.
func TestRecovery_OriginDecidesTheAllowance(t *testing.T) {
	t.Run("system-credential-protection/AC-28", func(t *testing.T) {
		for _, o := range []Outcome{OutcomeRejected, OutcomeUnsuccessful, OutcomeUnsupportedProfile} {
			t.Run("initial "+string(o)+" spends", func(t *testing.T) {
				f := newFixture(t)
				c, h := f.cred("ops"), f.host()
				sub := f.reserve(c, h, pw(1), KindVerification)
				if got := str(f.submissionField(sub.ID, "verification_origin")); got != OriginInitial {
					t.Fatalf("origin %s, want initial", got)
				}
				f.settle(sub.ID, o)
				if f.allowanceRows(sub.ID) != 1 {
					t.Fatal("allowance not spent")
				}
			})
		}
		for _, route := range []string{"owner", "expiry", "termination"} {
			t.Run("initial unknown by "+route+" keeps the allowance", func(t *testing.T) {
				f := newFixture(t)
				c, h := f.cred("ops"), f.host()
				sub := f.uncertainInitial(c, h, pw(1), route)
				if f.allowanceRows(sub.ID) != 0 {
					t.Fatal("allowance spent by an uncertain initial verification")
				}
				for _, k := range []string{"block", "cooldown"} {
					if n := f.count(`SELECT count(*) FROM credprotect_restrictions WHERE submission_id = $1 AND kind = $2`,
						sub.ID, k); n != 1 {
						t.Fatalf("%d %s, want 1", n, k)
					}
				}
				f.wantMode(c, h, pw(1), ModeBlocked)
			})
		}
		t.Run("initial ambiguous keeps the allowance and blocks every secret", func(t *testing.T) {
			f := newFixture(t)
			c, h := f.cred("ops"), f.host()
			sub := f.reserve(c, h, pw(1), KindVerification)
			f.settle(sub.ID, OutcomeAmbiguous)
			if f.allowanceRows(sub.ID) != 0 {
				t.Fatal("allowance spent")
			}
			// T36: the account-wide block reaches a new secret too.
			f.wantMode(c, h, pw(2), ModeBlocked)
		})
		t.Run("an operator follow-up spends on an uncertain outcome", func(t *testing.T) {
			f := newFixture(t)
			c, h := f.cred("ops"), f.host()
			f.uncertainInitial(c, h, pw(1), "owner")
			f.clock.Advance(16 * time.Minute)
			if err := f.request(c, h, pw(1)); err != nil {
				t.Fatal(err)
			}
			follow := f.reserve(c, h, pw(1), KindVerification)
			if got := str(f.submissionField(follow.ID, "verification_origin")); got != OriginOperator {
				t.Fatalf("origin %s, want operator", got)
			}
			f.settle(follow.ID, OutcomeUnknown)
			if f.allowanceRows(follow.ID) != 1 {
				t.Fatal("an uncertain follow-up did not spend the allowance")
			}
			f.clock.Advance(16 * time.Minute)
			f.wantRefused(f.request(c, h, pw(1)), ErrAllowanceUsed)
		})
		t.Run("a legacy verification without an origin keeps spending", func(t *testing.T) {
			f := newFixture(t)
			c, h := f.cred("ops"), f.host()
			sub := f.reserve(c, h, pw(1), KindVerification)
			if _, err := f.pool.Exec(context.Background(),
				`UPDATE credprotect_submissions SET verification_origin = NULL WHERE id = $1`, sub.ID); err != nil {
				t.Fatal(err)
			}
			f.settle(sub.ID, OutcomeUnknown)
			if f.allowanceRows(sub.ID) != 1 {
				t.Fatal("a legacy row without origin was refunded")
			}
		})
	})
}

// @ac AC-29
// AC-29: a request that recovers an uncertain initial verification needs a
// recorded prerequisite: the owner's report, verified termination, or an
// audited override with the projected bound acknowledged. A held slot with
// no override refuses; the request records the prerequisite; ended_reason
// tells owner completion from termination, and expiry alone is neither.
func TestRecovery_RequestNeedsARecordedPrerequisite(t *testing.T) {
	t.Run("system-credential-protection/AC-29", func(t *testing.T) {
		ctx := context.Background()
		for route, want := range map[string]string{"owner": PrerequisiteOwner, "termination": PrerequisiteTermination} {
			t.Run(route, func(t *testing.T) {
				f := newFixture(t)
				c, h := f.cred("ops"), f.host()
				sub := f.uncertainInitial(c, h, pw(1), route)
				if got := str(f.submissionField(sub.ID, "ended_reason")); got != want {
					t.Fatalf("ended_reason %s, want %s", got, want)
				}
				f.clock.Advance(16 * time.Minute)
				id, err := f.store.RequestVerification(ctx, c, h, pw(1), f.user)
				if err != nil {
					t.Fatal(err)
				}
				var pre string
				var initial uuid.UUID
				if err := f.pool.QueryRow(ctx, `SELECT prerequisite, initial_submission_id
					FROM credprotect_verification_requests WHERE id = $1`, id).Scan(&pre, &initial); err != nil {
					t.Fatal(err)
				}
				if pre != want || initial != sub.ID {
					t.Fatalf("request records %s for %s, want %s for %s", pre, initial, want, sub.ID)
				}
			})
		}
		t.Run("expiry alone is not proof: the held slot refuses", func(t *testing.T) {
			f := newFixture(t)
			c, h := f.cred("ops"), f.host()
			sub := f.uncertainInitial(c, h, pw(1), "expiry")
			if got := f.submissionField(sub.ID, "ended_reason"); got != nil {
				t.Fatalf("expiry wrote ended_reason %s", *got)
			}
			f.clock.Advance(16 * time.Minute)
			f.wantRefused(f.request(c, h, pw(1)), ErrRecoveryPrerequisite)
		})
		t.Run("an override needs the acknowledged bound", func(t *testing.T) {
			f := newFixture(t)
			c, h := f.cred("ops"), f.host()
			sub := f.uncertainInitial(c, h, pw(1), "expiry")
			if err := f.store.Override(ctx, sub.ID, f.user, "owner host was rebuilt", true); err != nil {
				t.Fatal(err)
			}
			if got := f.submissionField(sub.ID, "ended_at"); got != nil {
				t.Fatal("an override wrote an ended proof")
			}
			f.clock.Advance(16 * time.Minute)
			f.wantRefused(f.request(c, h, pw(1)), ErrRecoveryPrerequisite)
			_, err := f.store.RequestVerification(ctx, c, h, pw(1), f.user, AcknowledgeBound(1))
			f.wantRefused(err, ErrRecoveryPrerequisite)
			id, err := f.store.RequestVerification(ctx, c, h, pw(1), f.user, AcknowledgeBound(2))
			if err != nil {
				t.Fatal(err)
			}
			var pre string
			var bound int
			if err := f.pool.QueryRow(ctx, `SELECT prerequisite, bound_acknowledged
				FROM credprotect_verification_requests WHERE id = $1`, id).Scan(&pre, &bound); err != nil {
				t.Fatal(err)
			}
			if pre != PrerequisiteOverride || bound != 2 {
				t.Fatalf("request records %s with bound %d", pre, bound)
			}
			// Repeating the request returns the pending one.
			again, err := f.store.RequestVerification(ctx, c, h, pw(1), f.user, AcknowledgeBound(2))
			if err != nil || again != id {
				t.Fatalf("repeat: %s %v", again, err)
			}
		})
	})
}

// @ac AC-30
// AC-30: with K = 1, at most one unresolved overridden attempt may reach
// an account, counted over the reservation conflict relation for every
// secret. A second override is refused; while one is unresolved no
// automatic first verification is admitted; a follow-up bound to the
// overridden initial attempt is admitted with K + o = 2, and status reports
// the conflict-wide count. Distinct accounts are independent.
func TestRecovery_OneUnresolvedOverridePerAccount(t *testing.T) {
	t.Run("system-credential-protection/AC-30", func(t *testing.T) {
		ctx := context.Background()
		t.Run("follow-up admitted with the bound", func(t *testing.T) {
			f := newFixture(t)
			c, h := f.cred("ops"), f.host()
			sub := f.uncertainInitial(c, h, pw(1), "expiry")
			if err := f.store.Override(ctx, sub.ID, f.user, "owner host rebuilt", true); err != nil {
				t.Fatal(err)
			}
			st := f.status(c, h, pw(1))
			if st.O != 1 || len(st.Unresolved) != 1 || st.Unresolved[0] != sub.ID {
				t.Fatalf("status O=%d unresolved=%v", st.O, st.Unresolved)
			}
			f.clock.Advance(16 * time.Minute)
			if _, err := f.store.RequestVerification(ctx, c, h, pw(1), f.user, AcknowledgeBound(K+st.O)); err != nil {
				t.Fatal(err)
			}
			follow := f.reserve(c, h, pw(1), KindVerification)
			if res := f.settle(follow.ID, OutcomeVerified); res.Recovery == uuid.Nil {
				t.Fatal("an exact-match follow-up did not recover")
			}
			f.wantMode(c, h, pw(1), ModeActive)
			// The initial attempt stays counted until it ends.
			if f.status(c, h, pw(1)).O != 1 {
				t.Fatal("recovery removed the unresolved attempt from o")
			}
		})
		t.Run("another account's override does not count", func(t *testing.T) {
			f := newFixture(t)
			c1, c2, h := f.cred("ops"), f.cred("svc"), f.host()
			sub := f.uncertainInitial(c1, h, pw(1), "expiry")
			if err := f.store.Override(ctx, sub.ID, f.user, "r", true); err != nil {
				t.Fatal(err)
			}
			if st := f.status(c2, h, pw(2)); st.O != 0 {
				t.Fatalf("an unrelated account sees o = %d", st.O)
			}
			f.reserve(c2, h, pw(2), KindVerification)
		})
		t.Run("no automatic first verification while one is unresolved", func(t *testing.T) {
			f := newFixture(t)
			c, h1, h2 := f.cred("ops"), f.host(), f.host()
			sub := f.uncertainInitial(c, h1, pw(1), "expiry")
			if err := f.store.Override(ctx, sub.ID, f.user, "r", true); err != nil {
				t.Fatal(err)
			}
			// An unconfirmed account on another host conflicts too.
			_, err := f.store.Reserve(ctx, f.req(c, h2, pw(2), KindVerification))
			f.wantRefused(err, ErrOverrideBound)
			if !strings.Contains(err.Error(), LimitUnresolvedOverride) {
				t.Fatalf("refusal does not carry the limit text: %v", err)
			}
		})
		t.Run("a follow-up is refused when another attempt's override is the unresolved one", func(t *testing.T) {
			f := newFixture(t)
			c, h := f.cred("ops"), f.host()
			f.activate(c, h, pw(2))
			f.uncertainInitial(c, h, pw(1), "owner")
			f.clock.Advance(16 * time.Minute)
			if err := f.request(c, h, pw(1)); err != nil { // prerequisite: owner, with o = 0
				t.Fatal(err)
			}
			other := f.stalledOrdinary(c, h, pw(2))
			if err := f.store.Override(ctx, other.ID, f.user, "r", true); err != nil {
				t.Fatal(err)
			}
			_, err := f.store.Reserve(ctx, f.req(c, h, pw(1), KindVerification))
			f.wantRefused(err, ErrOverrideBound)
		})
		t.Run("a second override is refused", func(t *testing.T) {
			f := newFixture(t)
			c, h := f.cred("ops"), f.host()
			f.activate(c, h, pw(1))
			f.activate(c, h, pw(2))
			first := f.stalledOrdinary(c, h, pw(1))
			if err := f.store.Override(ctx, first.ID, f.user, "r", true); err != nil {
				t.Fatal(err)
			}
			// Repeating the same override changes nothing.
			if err := f.store.Override(ctx, first.ID, f.user, "r", true); err != nil {
				t.Fatal(err)
			}
			// Ordinary work on another ACTIVE secret is still admitted at o = 1.
			second := f.stalledOrdinary(c, h, pw(2))
			err := f.store.Override(ctx, second.ID, f.user, "r", true)
			f.wantRefused(err, ErrOverrideBound)
			if !strings.Contains(err.Error(), LimitUnresolvedOverride) {
				t.Fatalf("refusal does not explain the limit: %v", err)
			}
		})
	})
}

// stalledOrdinary reserves an ordinary submission of s and lets it pass its
// deadline: expiry records unknown and keeps the slot.
func (f *fixture) stalledOrdinary(c, h uuid.UUID, s Secret) Submission {
	f.t.Helper()
	sub := f.reserve(c, h, s, KindOrdinary)
	f.clock.Advance(6 * time.Minute)
	if _, err := f.store.Expire(context.Background()); err != nil {
		f.t.Fatal(err)
	}
	return sub
}

// @ac AC-31
// AC-31: L-1. An overridden attempt with no accepted completion proof stays
// counted for good. After one successful recovery, a second unresolved
// incident on that account cannot be overridden; status names the
// unresolved submission and carries the permanent-limit text. Elapsed time
// and a new store (a restart) do not clear it.
func TestRecovery_UnresolvedOverrideCanBePermanent(t *testing.T) {
	t.Run("system-credential-protection/AC-31", func(t *testing.T) {
		ctx := context.Background()
		f := newFixture(t)
		c, h := f.cred("ops"), f.host()
		initial := f.uncertainInitial(c, h, pw(1), "expiry")
		if err := f.store.Override(ctx, initial.ID, f.user, "owner host rebuilt", true); err != nil {
			t.Fatal(err)
		}
		f.clock.Advance(16 * time.Minute)
		if _, err := f.store.RequestVerification(ctx, c, h, pw(1), f.user, AcknowledgeBound(2)); err != nil {
			t.Fatal(err)
		}
		follow := f.reserve(c, h, pw(1), KindVerification)
		f.settle(follow.ID, OutcomeVerified)
		f.wantMode(c, h, pw(1), ModeActive)

		// A second incident on the same account.
		second := f.stalledOrdinary(c, h, pw(1))
		f.wantRefused(f.store.Override(ctx, second.ID, f.user, "r", true), ErrOverrideBound)

		f.clock.Advance(30 * 24 * time.Hour)
		restarted := fixtureView(New(f.pool, WithClock(f.clock), WithProcesses(f.procs)), f)
		st, err := restarted.Status(ctx, c, h, pw(1))
		if err != nil {
			t.Fatal(err)
		}
		if st.O != 1 || len(st.Unresolved) != 1 || st.Unresolved[0] != initial.ID || st.Limit != LimitUnresolvedOverride {
			t.Fatalf("after a month and a restart: O=%d unresolved=%v limit=%q", st.O, st.Unresolved, st.Limit)
		}
		f.wantRefused(restarted.Override(ctx, second.ID, f.user, "r", true), ErrOverrideBound)
	})
}

// @ac AC-32
// AC-32: an overridden initial attempt's late report is evidence only when
// it succeeds, and restrictive when it fails: a late failure blocks again
// and spends the allowance. Its owner report ends it and removes it from o.
// The fence rechecks the bound, so a transmission is refused when the
// unresolved count has grown past one since reserve.
func TestRecovery_LateOutcomesAndTheFenceRecheck(t *testing.T) {
	t.Run("system-credential-protection/AC-32", func(t *testing.T) {
		ctx := context.Background()
		recovered := func(t *testing.T) (*fixture, uuid.UUID, uuid.UUID, Submission) {
			f := newFixture(t)
			c, h := f.cred("ops"), f.host()
			initial := f.uncertainInitial(c, h, pw(1), "expiry")
			if err := f.store.Override(ctx, initial.ID, f.user, "r", true); err != nil {
				t.Fatal(err)
			}
			f.clock.Advance(16 * time.Minute)
			if _, err := f.store.RequestVerification(ctx, c, h, pw(1), f.user, AcknowledgeBound(2)); err != nil {
				t.Fatal(err)
			}
			follow := f.reserve(c, h, pw(1), KindVerification)
			f.settle(follow.ID, OutcomeVerified)
			return f, c, h, initial
		}
		t.Run("a late success grants nothing and ends the attempt", func(t *testing.T) {
			f, c, h, initial := recovered(t)
			res := f.settle(initial.ID, OutcomeVerified)
			if !res.Late || res.Recovery != uuid.Nil {
				t.Fatalf("late=%v recovery=%s", res.Late, res.Recovery)
			}
			if got := str(f.submissionField(initial.ID, "ended_reason")); got != PrerequisiteOwner {
				t.Fatalf("ended_reason %s", got)
			}
			if st := f.status(c, h, pw(1)); st.O != 0 || st.Limit != "" {
				t.Fatalf("O=%d limit=%q after the owner reported", st.O, st.Limit)
			}
		})
		t.Run("a late failure blocks again and spends the allowance", func(t *testing.T) {
			f, c, h, initial := recovered(t)
			f.settle(initial.ID, OutcomeRejected)
			f.wantMode(c, h, pw(1), ModeBlocked)
			if f.allowanceRows(initial.ID) != 1 {
				t.Fatal("a late rejection of the initial verification did not spend the allowance")
			}
		})
		t.Run("the fence refuses when o has grown past one", func(t *testing.T) {
			f := newFixture(t)
			c, h := f.cred("ops"), f.host()
			f.activate(c, h, pw(1))
			sub := f.reserve(c, h, pw(1), KindOrdinary)
			// Legacy state: two unresolved overrides reaching this account.
			for range 2 {
				id := uuid.Must(uuid.NewV7())
				if _, err := f.pool.Exec(ctx, `
					INSERT INTO credprotect_submissions
					       (id, identity_id, class, username, credential_id, host_id, kind, stage, secret_kind,
					        alias_key_ids, alias_ids, owner_machine, owner_pid, owner_start, reserved_at, deadline,
					        snapshot, slot_held, overridden_at, override_by, override_reason)
					SELECT $1, identity_id, class, username, credential_id, host_id, 'ordinary', 'ssh', secret_kind,
					       alias_key_ids, alias_ids, 'm9', 1, '1', now(), now(), '{}', false, now(), $2, 'legacy'
					  FROM credprotect_submissions WHERE id = $3`, id, f.user, sub.ID); err != nil {
					t.Fatal(err)
				}
			}
			err := f.store.Fence(ctx, sub.ID, FenceSSHPassword, fresh(Current{Active: true, Secret: pw(1)}))
			f.wantRefused(err, ErrFenceRefused)
			if !errors.Is(err, ErrOverrideBound) {
				t.Fatalf("refusal is not the override bound: %v", err)
			}
		})
	})
}
