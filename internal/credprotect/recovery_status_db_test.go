//go:build openwatch_adapter_fixture

// @spec system-credential-protection

package credprotect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"
)

func recoveryEvidence(t *testing.T, p RecoverySubmission, source EvidenceSource) EvidenceObservation {
	t.Helper()
	for _, e := range p.Evidence {
		if e.Source == source {
			return e
		}
	}
	t.Fatalf("source %s missing from %+v", source, p)
	return EvidenceObservation{}
}
func recoveryIncident(t *testing.T, st Status, id uuid.UUID) RecoverySubmission {
	t.Helper()
	for _, p := range st.Recovery.Submissions {
		if p.ID == id {
			return p
		}
	}
	t.Fatalf("submission %s missing: %+v", id, st.Recovery)
	return RecoverySubmission{}
}
func wantRecoveryOperation(t *testing.T, got OperationRecovery, want RecoveryState, ids ...uuid.UUID) {
	t.Helper()
	if got.State != want || !sameIDs(sortedIDs(got.Blocking), sortedIDs(ids)) || got.MayBePermanent != (want == RecoveryRequired) {
		t.Fatalf("operation: %+v, want %s blocking %v", got, want, ids)
	}
	if want == RecoveryRequired && (!strings.Contains(got.Notice, "may be permanent") || !strings.Contains(got.Notice, "Evidence can still arrive")) {
		t.Fatal("missing accurate halt notice")
	}
	if want == RecoveryDegraded && !strings.Contains(got.Notice, "second unresolved stall") {
		t.Fatal("missing degraded risk")
	}
}

// @ac AC-56
func TestRecoveryStatus_ContentionAndDeadline(t *testing.T) {
	t.Run("system-credential-protection/AC-56", func(t *testing.T) {
		for _, kind := range []Kind{KindOrdinary, KindVerification} {
			t.Run(string(kind), func(t *testing.T) {
				f := newFixture(t)
				c, h := f.cred("ops"), f.host()
				if kind == KindOrdinary {
					f.activate(c, h, pw(1))
				}
				sub := f.reserve(c, h, pw(1), kind)
				before := f.releaseSnapshot()
				st := f.status(c, h, pw(1))
				op := st.Recovery.Verification
				if kind == KindOrdinary {
					op = st.Recovery.Ordinary
				}
				wantRecoveryOperation(t, op, RecoveryContention, sub.ID)
				if op.Refusal != AdmissionSlotBusy || st.O != 0 || st.Recovery.Account != sub.Identity || st.Recovery.Host != h {
					t.Fatalf("status: %+v", st)
				}
				p := recoveryIncident(t, st, sub.ID)
				if p.Owner != owner || p.Host == nil || *p.Host != h || p.Credential == nil || *p.Credential != c || p.Kind != kind || p.Stage != "ssh" || p.FenceTracking != "unpassed" {
					t.Fatalf("incident: %+v", p)
				}
				if e := recoveryEvidence(t, p, EvidenceUntransmittable); e.Disposition != EvidenceUnavailable || e.Reason != EvidenceDeadlinePending {
					t.Fatal(e)
				}
				_, err := f.store.Reserve(context.Background(), f.req(c, h, pw(1), kind))
				f.wantRefused(err, ErrSlotBusy)
				f.clock.Advance(5 * time.Minute)
				st = f.status(c, h, pw(1))
				op = st.Recovery.Verification
				if kind == KindOrdinary {
					op = st.Recovery.Ordinary
				}
				wantRecoveryOperation(t, op, RecoveryRequired, sub.ID)
				if e := recoveryEvidence(t, recoveryIncident(t, st, sub.ID), EvidenceUntransmittable); e.Disposition != EvidenceCandidate || e.Reason != EvidenceNeverPassed {
					t.Fatal(e)
				}
				// Reading a candidate never writes expiry, ending or proof.
				f.wantReleaseSnapshot(before)
			})
		}
	})
}

// @ac AC-57
func TestRecoveryStatus_DegradedAndBound(t *testing.T) {
	t.Run("system-credential-protection/AC-57", func(t *testing.T) {
		f := newFixture(t)
		c, h := f.cred("ops"), f.host()
		ctx := context.Background()
		f.activate(c, h, pw(1))
		first := f.stalledOrdinary(c, h, pw(1))
		if err := f.store.Override(ctx, first.ID, f.user, "reviewed risk", true); err != nil {
			t.Fatal(err)
		}
		// An authorized follow-up recovers the secret while O stays one.
		f.clock.Advance(Cooldown + time.Second)
		if err := f.request(c, h, pw(1)); err != nil {
			t.Fatal(err)
		}
		follow := f.reserve(c, h, pw(1), KindVerification)
		f.settle(follow.ID, OutcomeVerified)
		st := f.status(c, h, pw(1))
		wantRecoveryOperation(t, st.Recovery.Ordinary, RecoveryDegraded, first.ID)
		if st.Recovery.Ordinary.Refusal != AdmissionAllowed || st.O != 1 || st.Limit != LimitUnresolvedOverride {
			t.Fatalf("degraded: %+v", st)
		}
		newer := f.status(c, h, pw(2))
		wantRecoveryOperation(t, newer.Recovery.Verification, RecoveryRequired, first.ID)
		if newer.Recovery.Verification.Refusal != AdmissionOverrideBound {
			t.Fatal(newer.Recovery.Verification)
		}
		_, err := f.store.Reserve(ctx, f.req(c, h, pw(2), KindVerification))
		f.wantRefused(err, ErrOverrideBound)
		second := f.reserve(c, h, pw(1), KindOrdinary)
		busy := f.status(c, h, pw(1))
		wantRecoveryOperation(t, busy.Recovery.Ordinary, RecoveryContention, second.ID)
		f.clock.Advance(6 * time.Minute)
		if _, err := f.store.Expire(ctx); err != nil {
			t.Fatal(err)
		}
		halted := f.status(c, h, pw(1))
		wantRecoveryOperation(t, halted.Recovery.Ordinary, RecoveryRequired, first.ID, second.ID)
		if len(halted.Recovery.Submissions) != 2 {
			t.Fatal("held and overridden incidents must both be named")
		}
		before := f.releaseSnapshot()
		f.pool.Reset()
		f.clock.Advance(30 * 24 * time.Hour)
		restarted := fixtureView(New(f.pool, WithClock(f.clock), WithProcesses(f.procs)), f)
		after, err := restarted.Status(ctx, c, h, pw(1))
		if err != nil {
			t.Fatal(err)
		}
		wantRecoveryOperation(t, after.Recovery.Verification, RecoveryRequired, first.ID, second.ID)
		f.wantRefused(restarted.Override(ctx, second.ID, f.user, "not proof", true), ErrOverrideBound)
		f.wantReleaseSnapshot(before)
	})
}

// @ac AC-58
func TestRecoveryStatus_AccountAndHostProjection(t *testing.T) {
	t.Run("system-credential-protection/AC-58", func(t *testing.T) {
		f := newFixture(t)
		h1, h2, h3 := f.host(), f.host(), f.host()
		root := f.cred("ops")
		other := f.cred("other")
		d1, d2 := f.directory("corp", "ops", AdmissionUsable), f.directory("lab", "ops", AdmissionCandidate)
		if err := f.store.AssertDistinct(context.Background(), d2, []uuid.UUID{d1}, f.user, "separate directory"); err != nil {
			t.Fatal(err)
		}
		dc1, dc2 := f.dirCred("ops", d1), f.dirCred("ops", d2)
		lc := f.localCred("ops")
		f.confirm(h3, "ops")
		sub := f.reserve(dc1, h1, pw(1), KindVerification)
		f.clock.Advance(6 * time.Minute)
		for _, c := range []uuid.UUID{root, dc1} {
			for _, h := range []uuid.UUID{h1, h2} {
				st := f.status(c, h, pw(2))
				wantRecoveryOperation(t, st.Recovery.Verification, RecoveryRequired, sub.ID)
				p := recoveryIncident(t, st, sub.ID)
				if st.Recovery.Host != h || p.Account != d1 || p.Owner != owner || p.Stage != "ssh" {
					t.Fatalf("projection: %+v", st)
				}
			}
		}
		for _, entry := range []struct{ c, h uuid.UUID }{{dc2, h2}, {lc, h3}, {other, h1}} {
			st := f.status(entry.c, entry.h, pw(2))
			wantRecoveryOperation(t, st.Recovery.Verification, RecoveryNone)
			if len(st.Recovery.Submissions) != 0 {
				t.Fatal("nonconflicting account gained an incident")
			}
		}
		// The relationship is not transitive: another directory does not conflict
		// with d1 merely because both can conflict with an unconfirmed attempt.
		f.wantRefused(f.store.Fence(context.Background(), sub.ID, FenceSSHPassword, fresh(Current{Active: true, Secret: pw(1)})), ErrFenceRefused)
	})
}

// @ac AC-59
func TestRecoveryStatus_EvidenceDiagnostics(t *testing.T) {
	t.Run("system-credential-protection/AC-59", func(t *testing.T) {
		cases := []struct {
			name   string
			reason EvidenceReason
		}{
			{"present", EvidenceOwnerPresent}, {"absent", EvidenceOwnerAbsent}, {"unreadable", EvidenceProcessUnreadable},
			{"foreign domain", EvidenceDomainMismatch}, {"duplicate boot", EvidenceConflictingBoots}, {"domain changes", EvidenceDomainChanged},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				f := newFixture(t)
				c, h := f.cred("ops"), f.host()
				sub := f.reserve(c, h, pw(1), KindVerification)
				if err := f.store.Fence(context.Background(), sub.ID, FenceSSHPassword, fresh(Current{Active: true, Secret: pw(1)})); err != nil {
					t.Fatal(err)
				}
				f.clock.Advance(6 * time.Minute)
				db := f.store
				switch tc.name {
				case "absent":
					f.procs.kill(owner.PID)
				case "unreadable":
					db = fixtureView(New(f.pool, WithClock(f.clock), WithProcesses(&statusUnreadableProcs{self: owner})), f)
				case "foreign domain":
					foreign := owner
					foreign.BootID = "another-boot"
					db = fixtureView(New(f.pool, WithClock(f.clock), WithProcesses(&fakeProcs{identity: &foreign})), f)
				case "duplicate boot":
					duplicate := owner
					duplicate.BootID = "another-boot"
					f.registeredProcess(duplicate)
				case "domain changes":
					db = fixtureView(New(f.pool, WithClock(f.clock), WithProcesses(&changingDomain{owner: owner})), f)
				}
				before := f.releaseSnapshot()
				st, err := db.Status(context.Background(), c, h, pw(1))
				if err != nil {
					t.Fatal(err)
				}
				p := recoveryIncident(t, st, sub.ID)
				native := recoveryEvidence(t, p, EvidenceNativeProcess)
				wantDisposition := EvidenceUnavailable
				if tc.name == "absent" {
					wantDisposition = EvidenceCandidate
				}
				if !native.Tried || native.Reason != tc.reason || native.Disposition != wantDisposition {
					t.Fatalf("native: %+v", native)
				}
				if e := recoveryEvidence(t, p, EvidenceUntransmittable); e.Reason != EvidencePassedFence || e.Disposition != EvidenceUnavailable {
					t.Fatal(e)
				}
				if e := recoveryEvidence(t, p, EvidenceOwnerReport); e.Tried || e.Reason != EvidenceOwnerReportNeeded || e.Disposition != EvidenceNotObserved {
					t.Fatal(e)
				}
				wantRecoveryOperation(t, st.Recovery.Verification, RecoveryRequired, sub.ID)
				f.wantReleaseSnapshot(before)
				if tc.name == "absent" {
					if r, err := db.ReleaseIfTerminated(context.Background(), sub.ID); err != nil || !r.Released {
						t.Fatalf("proof: %+v %v", r, err)
					}
					st = f.status(c, h, pw(1))
					if len(st.Recovery.Submissions) != 0 {
						t.Fatal("proved ended incident remains")
					}
					if st.Mode != ModeBlocked || f.allowanceRows(sub.ID) != 0 {
						t.Fatal("proof granted recovery or refunded state")
					}
				}
			})
		}
		t.Run("legacy stays incomplete", func(t *testing.T) {
			f := newFixture(t)
			c, h := f.cred("ops"), f.host()
			original := f.reserve(c, h, pw(1), KindVerification)
			f.settle(original.ID, OutcomeUnknown)
			legacy := f.legacySubmission(original.ID)
			f.clock.Advance(6 * time.Minute)
			before := f.releaseSnapshot()
			st := f.status(c, h, pw(1))
			p := recoveryIncident(t, st, legacy)
			if p.Owner.Registration != uuid.Nil || p.Owner.BootID != "" || p.Owner.PIDNamespace != "" {
				t.Fatal("legacy domain filled from observer")
			}
			if e := recoveryEvidence(t, p, EvidenceNativeProcess); e.Reason != EvidenceLegacyOwner || e.Disposition != EvidenceUnavailable {
				t.Fatal(e)
			}
			if e := recoveryEvidence(t, p, EvidenceUntransmittable); e.Reason != EvidenceUntrackedFence || e.Disposition != EvidenceUnavailable {
				t.Fatal(e)
			}
			wantRecoveryOperation(t, st.Recovery.Verification, RecoveryRequired, legacy)
			f.wantReleaseSnapshot(before)
		})
	})
}

type statusUnreadableProcs struct{ self Owner }

func (p *statusUnreadableProcs) Self() (Owner, error) { return p.self, nil }
func (*statusUnreadableProcs) Alive(int, string) (bool, error) {
	return false, errors.New("private-process-read-detail")
}

// @ac AC-60
func TestRecoveryStatus_LiveStoppedOwnerAndLostSessions(t *testing.T) {
	t.Run("system-credential-protection/AC-60", func(t *testing.T) {
		f := newFixture(t)
		worker := startNativeWorker(t, f)
		var databaseNow time.Time
		if err := f.pool.QueryRow(context.Background(), `SELECT clock_timestamp()`).Scan(&databaseNow); err != nil {
			t.Fatal(err)
		}
		f.clock.Advance(databaseNow.Sub(f.clock.Now()))
		c, h := f.cred("ops"), f.host()
		req := f.req(c, h, nativeSecret, KindVerification)
		req.Owner = worker.owner
		sub, err := f.store.Reserve(context.Background(), req)
		if err != nil {
			t.Fatal(err)
		}
		worker.command(t, nativeCommand{Submission: sub.ID})
		worker.report(t, "fenced")
		if err := worker.cmd.Process.Signal(syscall.SIGSTOP); err != nil {
			t.Fatal(err)
		}
		awaitStopped(t, worker.owner.PID)
		f.pool.Reset()
		f.clock.Advance(30 * 24 * time.Hour)
		db := fixtureView(New(f.pool, WithClock(f.clock)), f)
		before := f.releaseSnapshot()
		st, err := db.Status(context.Background(), c, h, nativeSecret)
		if err != nil {
			t.Fatal(err)
		}
		native := recoveryEvidence(t, recoveryIncident(t, st, sub.ID), EvidenceNativeProcess)
		if native.Disposition != EvidenceUnavailable || native.Reason != EvidenceOwnerPresent {
			t.Fatal(native)
		}
		wantRecoveryOperation(t, st.Recovery.Verification, RecoveryRequired, sub.ID)
		if _, err := db.ReleaseIfTerminated(context.Background(), sub.ID); !errors.Is(err, ErrNotTerminated) {
			t.Fatal(err)
		}
		f.wantReleaseSnapshot(before)
		if err := worker.cmd.Process.Signal(syscall.SIGCONT); err != nil {
			t.Fatal(err)
		}
	})
}

// @ac AC-61
func TestRecoveryStatus_FailuresAndPayloads(t *testing.T) {
	t.Run("system-credential-protection/AC-61", func(t *testing.T) {
		f := newFixture(t)
		c, h := f.cred("ops"), f.host()
		sub := f.reserve(c, h, pw(1), KindVerification)
		before := f.releaseSnapshot()
		for _, committed := range []bool{false, true} {
			broken := fixtureView(New(commitFault{pool: f.pool, afterCommit: committed}, WithClock(f.clock), WithProcesses(f.procs)), f)
			out, err := broken.Status(context.Background(), c, h, pw(1))
			if err == nil || !reflect.DeepEqual(out, Status{}) {
				t.Fatalf("uncertain status: %+v %v", out, err)
			}
		}
		canceled, cancel := context.WithCancel(context.Background())
		cancel()
		if out, err := f.store.Status(canceled, c, h, pw(1)); err == nil || !reflect.DeepEqual(out, Status{}) {
			t.Fatalf("canceled: %+v %v", out, err)
		}
		db := fixtureView(New(f.pool, WithClock(f.clock), WithProcesses(&statusUnreadableProcs{self: owner})), f)
		st, err := db.Status(context.Background(), c, h, pw(1))
		if err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(st)
		if err != nil {
			t.Fatal(err)
		}
		for _, forbidden := range []string{"private-process-read-detail", fixtureKeyring.current, "alias_ids", "alias_key_ids", "encrypted_password"} {
			if strings.Contains(string(data), forbidden) {
				t.Fatalf("status leaked %s", forbidden)
			}
		}
		if recoveryIncident(t, st, sub.ID).ID != sub.ID {
			t.Fatal("incident ID missing")
		}
		f.wantReleaseSnapshot(before)
	})
}

// @ac AC-62
func TestRecoveryStatus_SamplesAfterReads(t *testing.T) {
	t.Run("system-credential-protection/AC-62", func(t *testing.T) {
		for _, lock := range []string{"username", "source rows"} {
			t.Run(lock, func(t *testing.T) {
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
				sql := `SELECT pg_advisory_xact_lock(hashtextextended('credprotect:ops',0))`
				relation := ""
				if lock == "source rows" {
					sql = `LOCK TABLE credprotect_owner_registrations IN ACCESS EXCLUSIVE MODE`
					relation = "credprotect_owner_registrations"
				}
				hold := f.holdTx(ctx, sql)
				done := make(chan error, 1)
				result := make(chan Status, 1)
				go func() { st, err := db.Status(ctx, c, h, pw(1)); result <- st; done <- err }()
				hold.awaitWaiter(ctx, relation, sub.Deadline, done)
				f.untilDatabaseTime(ctx, sub.Deadline)
				releasedAt := hold.release(ctx)
				if err := receive(t, ctx, done); err != nil {
					t.Fatal(err)
				}
				st := receive(t, ctx, result)
				wantRecoveryOperation(t, st.Recovery.Ordinary, RecoveryRequired, sub.ID)
				if st.Recovery.ObservedAt.Before(releasedAt) {
					t.Fatal("status sampled before lock wait")
				}
			})
		}
	})
}

// @ac AC-62
func TestRecoveryStatus_ObservationIsNotAdmissionOrProof(t *testing.T) {
	t.Run("system-credential-protection/AC-62", func(t *testing.T) {
		f := newFixture(t)
		ctx := boundedCtx(t)
		c, h := f.cred("ops"), f.host()
		f.activate(c, h, pw(1))
		if st := f.status(c, h, pw(1)); st.Recovery.Ordinary.Refusal != AdmissionAllowed {
			t.Fatal(st)
		}
		sub := f.reserve(c, h, pw(1), KindOrdinary)
		_, err := f.store.Reserve(ctx, f.req(c, h, pw(1), KindOrdinary))
		f.wantRefused(err, ErrSlotBusy)
		f.clock.Advance(6 * time.Minute)
		f.procs.kill(owner.PID)
		// Status must not take a machine proof lock. Holding it cannot block status.
		hold := f.holdTx(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "credprotect-owner:"+owner.Machine)
		readCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		st, err := f.store.Status(readCtx, c, h, pw(1))
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		if e := recoveryEvidence(t, recoveryIncident(t, st, sub.ID), EvidenceNativeProcess); e.Disposition != EvidenceCandidate {
			t.Fatal(e)
		}
		hold.release(ctx)
		duplicate := owner
		duplicate.BootID = "new-conflict"
		f.registeredProcess(duplicate)
		before := f.releaseSnapshot()
		if _, err := f.store.ReleaseIfTerminated(ctx, sub.ID); !errors.Is(err, ErrNotTerminated) {
			t.Fatalf("stale observation authorized proof: %v", err)
		}
		f.wantReleaseSnapshot(before)
	})
}

// @ac AC-61
func TestRecoveryStatus_RefusalTypes(t *testing.T) {
	t.Run("system-credential-protection/AC-61", func(t *testing.T) {
		for _, tc := range []struct {
			sentinel error
			reason   AdmissionRefusal
		}{
			{ErrPaused, AdmissionPaused}, {ErrBlocked, AdmissionBlocked}, {ErrLateralBlock, AdmissionLateralBlock}, {ErrVerifying, AdmissionVerifying},
			{ErrNotVerifying, AdmissionNotVerifying}, {ErrCooldown, AdmissionCooldown}, {ErrAllowanceUsed, AdmissionAllowanceUsed},
			{ErrBinding, AdmissionBinding}, {ErrSlotBusy, AdmissionSlotBusy}, {ErrOverrideBound, AdmissionOverrideBound}, {ErrRecoveryPrerequisite, AdmissionPrerequisite},
		} {
			got, err := typedAdmission(fmt.Errorf("wrapped: %w", tc.sentinel))
			if err != nil || got != tc.reason {
				t.Fatalf("typed %v: %s %v", tc.sentinel, got, err)
			}
		}
		failure := errors.New("storage failed")
		if _, err := typedAdmission(failure); !errors.Is(err, failure) {
			t.Fatal("storage failure became policy status")
		}
	})
}

// @ac AC-57
func TestRecoveryStatus_BoundOperatorFollowup(t *testing.T) {
	t.Run("system-credential-protection/AC-57", func(t *testing.T) {
		f := newFixture(t)
		c, h := f.cred("ops"), f.host()
		ctx := context.Background()
		first := f.uncertainInitial(c, h, pw(1), "expiry")
		if err := f.store.Override(ctx, first.ID, f.user, "accepted risk", true); err != nil {
			t.Fatal(err)
		}
		f.clock.Advance(Cooldown + time.Second)
		if _, err := f.store.RequestVerification(ctx, c, h, pw(1), f.user, AcknowledgeBound(2)); err != nil {
			t.Fatal(err)
		}
		st := f.status(c, h, pw(1))
		wantRecoveryOperation(t, st.Recovery.Verification, RecoveryDegraded, first.ID)
		if st.Recovery.Verification.Refusal != AdmissionAllowed {
			t.Fatal(st.Recovery.Verification)
		}
		follow := f.reserve(c, h, pw(1), KindVerification)
		if err := f.store.Fence(ctx, follow.ID, FenceSSHPassword, fresh(Current{Active: true, Secret: pw(1)})); err != nil {
			t.Fatal(err)
		}
		f.settle(follow.ID, OutcomeVerified)
		f.settle(first.ID, OutcomeVerified)
		st = f.status(c, h, pw(1))
		wantRecoveryOperation(t, st.Recovery.Ordinary, RecoveryNone)
		if st.O != 0 || len(st.Recovery.Submissions) != 0 || st.Mode != ModeActive {
			t.Fatalf("owner completion: %+v", st)
		}
	})
}

// @ac AC-59
func TestRecoveryStatus_HiddenOwner(t *testing.T) {
	t.Run("system-credential-protection/AC-59", func(t *testing.T) {
		for _, mode := range []string{"1", "2"} {
			t.Run("hidepid="+mode, func(t *testing.T) {
				f := newFixture(t)
				k := startVisibilityKernel(t, mode)
				registered := f.registeredProcess(k.owner)
				db := fixtureView(New(f.pool, WithClock(f.clock), WithProcesses(k)), f)
				c, h := f.cred("hidden"), f.host()
				req := f.req(c, h, pw(1), KindVerification)
				req.Owner = registered
				sub, err := db.Reserve(context.Background(), req)
				if err != nil {
					t.Fatal(err)
				}
				if err := db.Fence(context.Background(), sub.ID, FenceSSHPassword, fresh(Current{Active: true, Secret: pw(1)})); err != nil {
					t.Fatal(err)
				}
				k.hide(t, mode)
				f.clock.Advance(24 * time.Hour)
				before := f.releaseSnapshot()
				st, err := db.Status(context.Background(), c, h, pw(1))
				if err != nil {
					t.Fatal(err)
				}
				wantRecoveryOperation(t, st.Recovery.Verification, RecoveryRequired, sub.ID)
				e := recoveryEvidence(t, recoveryIncident(t, st, sub.ID), EvidenceNativeProcess)
				if !e.Tried || e.Disposition != EvidenceUnavailable || e.Reason != EvidenceProcessUnreadable {
					t.Fatal(e)
				}
				f.wantReleaseSnapshot(before)
				k.action(t, "kill")
				st, err = db.Status(context.Background(), c, h, pw(1))
				if err != nil {
					t.Fatal(err)
				}
				if e := recoveryEvidence(t, recoveryIncident(t, st, sub.ID), EvidenceNativeProcess); e.Disposition != EvidenceCandidate {
					t.Fatal(e)
				}
				// A candidate is still only an observation; no proof or release occurred.
				f.wantReleaseSnapshot(before)
			})
		}
	})
}

// @ac AC-61
func TestRecoveryStatus_PolicyRefusalsRemainSeparate(t *testing.T) {
	t.Run("system-credential-protection/AC-61", func(t *testing.T) {
		for _, which := range []string{"paused", "blocked", "cooldown", "allowance"} {
			t.Run(which, func(t *testing.T) {
				f := newFixture(t)
				c, h := f.cred("ops"), f.host()
				var kind Kind
				var want AdmissionRefusal
				var sentinel error
				switch which {
				case "paused":
					f.activate(c, h, pw(1))
					if _, err := f.store.Pause(context.Background(), f.identity(c, h), "maintenance"); err != nil {
						t.Fatal(err)
					}
					kind, want, sentinel = KindOrdinary, AdmissionPaused, ErrPaused
				case "blocked":
					f.block(c, h, pw(1))
					kind, want, sentinel = KindOrdinary, AdmissionBlocked, ErrBlocked
				case "cooldown", "allowance":
					sub := f.reserve(c, h, pw(1), KindVerification)
					f.settle(sub.ID, OutcomeRejected)
					if _, err := f.pool.Exec(context.Background(), `INSERT INTO credprotect_verification_requests
     (id,identity_id,secret_kind,alias_key_ids,alias_ids,requested_by,requested_at)
     SELECT $2,identity_id,secret_kind,alias_key_ids,alias_ids,$3,$4 FROM credprotect_submissions WHERE id=$1`, sub.ID, newID(), f.user, f.clock.Now()); err != nil {
						t.Fatal(err)
					}
					kind, want, sentinel = KindVerification, AdmissionCooldown, ErrCooldown
					if which == "allowance" {
						f.clock.Advance(Cooldown + time.Second)
						want, sentinel = AdmissionAllowanceUsed, ErrAllowanceUsed
					}
				}
				st := f.status(c, h, pw(1))
				op := st.Recovery.Ordinary
				if kind == KindVerification {
					op = st.Recovery.Verification
				}
				wantRecoveryOperation(t, op, RecoveryNone)
				if op.Refusal != want {
					t.Fatalf("refusal: %+v want %s", op, want)
				}
				_, err := f.store.Reserve(context.Background(), f.req(c, h, pw(1), kind))
				f.wantRefused(err, sentinel)
			})
		}
	})
}

// @ac AC-62
func TestRecoveryStatus_CooldownAfterReadWait(t *testing.T) {
	t.Run("system-credential-protection/AC-62", func(t *testing.T) {
		f := newFixture(t)
		ctx := boundedCtx(t)
		c, h := f.cred("ops"), f.host()
		f.block(c, h, pw(1))
		if err := f.request(c, h, pw(1)); err != nil {
			t.Fatal(err)
		}
		var now time.Time
		if err := f.pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			t.Fatal(err)
		}
		until := now.Add(2 * time.Second)
		tx, err := f.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		secret := pw(1)
		if _, err := addRestriction(ctx, tx, f.identity(c, h), "cooldown", &secret, "short test cooldown", uuid.Nil, now, &until); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		hold := f.holdTx(ctx, `LOCK TABLE credprotect_owner_registrations IN ACCESS EXCLUSIVE MODE`)
		db := fixtureView(New(f.pool, WithProcesses(f.procs)), f)
		done := make(chan error, 1)
		result := make(chan Status, 1)
		go func() { st, err := db.Status(ctx, c, h, pw(1)); result <- st; done <- err }()
		hold.awaitWaiter(ctx, "credprotect_owner_registrations", until, done)
		f.untilDatabaseTime(ctx, until)
		released := hold.release(ctx)
		if err := receive(t, ctx, done); err != nil {
			t.Fatal(err)
		}
		st := receive(t, ctx, result)
		if st.Recovery.Verification.Refusal != AdmissionAllowed || st.Recovery.ObservedAt.Before(released) {
			t.Fatalf("stale cooldown: %+v", st)
		}
		if _, err := db.Reserve(ctx, f.req(c, h, pw(1), KindVerification)); err != nil {
			t.Fatal(err)
		}
	})
}

// @ac AC-57
func TestRecoveryStatus_LegacyOverrideCap(t *testing.T) {
	t.Run("system-credential-protection/AC-57", func(t *testing.T) {
		f := newFixture(t)
		c, h := f.cred("ops"), f.host()
		f.activate(c, h, pw(1))
		ctx := context.Background()
		source := f.reserve(c, h, pw(1), KindOrdinary)
		var ids []uuid.UUID
		for range 2 {
			id := newID()
			ids = append(ids, id)
			if _, err := f.pool.Exec(ctx, `INSERT INTO credprotect_submissions
    (id,identity_id,class,username,credential_id,host_id,kind,stage,secret_kind,alias_key_ids,alias_ids,
     owner_machine,owner_pid,owner_start,reserved_at,deadline,snapshot,slot_held,overridden_at,override_by,override_reason)
    SELECT $2,identity_id,class,username,credential_id,host_id,kind,stage,secret_kind,alias_key_ids,alias_ids,
     owner_machine,owner_pid,owner_start,reserved_at,deadline,snapshot,false,$3,$4,'legacy'
    FROM credprotect_submissions WHERE id=$1`, source.ID, id, f.clock.Now(), f.user); err != nil {
				t.Fatal(err)
			}
		}
		st := f.status(c, h, pw(1))
		wantRecoveryOperation(t, st.Recovery.Ordinary, RecoveryRequired, ids...)
		if st.O != 2 || len(st.Recovery.Submissions) != 3 {
			t.Fatal("legacy cap or held row omitted")
		}
		f.wantRefused(f.store.Fence(ctx, source.ID, FenceSSHPassword, fresh(Current{Active: true, Secret: pw(1)})), ErrOverrideBound)
	})
}

// @ac AC-61
func TestRecoveryStatus_MissingPrerequisite(t *testing.T) {
	t.Run("system-credential-protection/AC-61", func(t *testing.T) {
		f := newFixture(t)
		c, h := f.cred("ops"), f.host()
		ctx := context.Background()
		initial := f.uncertainInitial(c, h, pw(1), "expiry")
		f.releaseUntransmittable(initial.ID)
		f.clock.Advance(Cooldown + time.Second)
		if err := f.request(c, h, pw(1)); err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Exec(ctx, `DELETE FROM credprotect_untransmittable_proofs WHERE submission_id=$1`, initial.ID); err != nil {
			t.Fatal(err)
		}
		before := f.releaseSnapshot()
		st := f.status(c, h, pw(1))
		wantRecoveryOperation(t, st.Recovery.Verification, RecoveryRequired, initial.ID)
		if st.Recovery.Verification.Refusal != AdmissionPrerequisite {
			t.Fatal(st.Recovery.Verification)
		}
		_, err := f.store.Reserve(ctx, f.req(c, h, pw(1), KindVerification))
		f.wantRefused(err, ErrRecoveryPrerequisite)
		f.wantReleaseSnapshot(before)
	})
}

// @ac AC-61
func TestRecoveryStatus_InconsistentHeldRow(t *testing.T) {
	t.Run("system-credential-protection/AC-61", func(t *testing.T) {
		f := newFixture(t)
		c, h := f.cred("ops"), f.host()
		ctx := context.Background()
		f.activate(c, h, pw(1))
		sub := f.reserve(c, h, pw(1), KindOrdinary)
		// The schema permits this contradictory shape. The slot is still held,
		// so status must not omit it or claim that the operation is available.
		if _, err := f.pool.Exec(ctx, `UPDATE credprotect_submissions SET ended_at=$2 WHERE id=$1`, sub.ID, f.clock.Now()); err != nil {
			t.Fatal(err)
		}
		before := f.releaseSnapshot()
		st, err := f.store.Status(ctx, c, h, pw(1))
		if !errors.Is(err, ErrInvalid) || !reflect.DeepEqual(st, Status{}) {
			t.Fatalf("contradictory slot produced status: %+v %v", st, err)
		}
		_, err = f.store.Reserve(ctx, f.req(c, h, pw(1), KindOrdinary))
		f.wantRefused(err, ErrSlotBusy)
		f.wantReleaseSnapshot(before)
	})
}
