//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

type attemptFakeStore struct {
	status  func() (Status, error)
	reserve func(Request) (Submission, error)
	calls   int
}

func (f *attemptFakeStore) Status(context.Context, PreparedAuthentication) (Status, error) {
	return f.status()
}
func (f *attemptFakeStore) Reserve(_ context.Context, r Request) (Submission, error) {
	f.calls++
	return f.reserve(r)
}
func testAttemptWindow(c *fakeClock, admit, work time.Duration) AdmissionWindow {
	return newAdmissionWindow(context.Background(), c.Now().Add(admit), c.Now().Add(work), c.Now)
}

// @spec system-credential-protection
// @ac AC-97
func TestAttemptPolicyModes(t *testing.T) {
	t.Run("system-credential-protection/AC-97", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			mode Mode
			need Requirement
			kind Kind
			err  error
		}{
			{"active-auto", ModeActive, AutomaticSSH, KindOrdinary, nil}, {"verify-auto", ModeVerifying, AutomaticSSH, KindVerification, nil},
			{"active-only", ModeActive, RequireActive, KindOrdinary, nil}, {"verify-only", ModeVerifying, RequireVerification, KindVerification, nil},
			{"no-fallback-verification", ModeVerifying, RequireActive, "", ErrVerifying}, {"no-unneeded-verification", ModeActive, RequireVerification, "", ErrNotVerifying},
			{"blocked", ModeBlocked, AutomaticSSH, "", ErrBlocked}, {"paused", ModePaused, AutomaticSSH, "", ErrPaused},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f := &attemptFakeStore{status: func() (Status, error) { return Status{Mode: tc.mode}, nil }, reserve: func(r Request) (Submission, error) { return Submission{ID: uuid.New(), Kind: r.Kind}, nil }}
				p, e := NewAttemptPolicy(f)
				if e != nil {
					t.Fatal(e)
				}
				w, e := NewReadWindow(context.Background())
				if e != nil {
					t.Fatal(e)
				}
				s, e := p.Reserve(context.Background(), Request{Stage: "ssh"}, tc.need, w)
				if tc.err != nil {
					if !errors.Is(e, tc.err) || f.calls != 0 {
						t.Fatalf("calls=%d err=%v", f.calls, e)
					}
					return
				}
				if e != nil || f.calls != 1 || s.Kind != tc.kind || s.ID == uuid.Nil {
					t.Fatalf("kind=%s calls=%d err=%v", s.Kind, f.calls, e)
				}
			})
		}
		t.Run("stale-kind-both-directions", func(t *testing.T) {
			for _, first := range []Mode{ModeActive, ModeVerifying} {
				mode := first
				want := KindVerification
				stale := ErrVerifying
				if first == ModeVerifying {
					want = KindOrdinary
					stale = ErrNotVerifying
				}
				f := &attemptFakeStore{status: func() (Status, error) { return Status{Mode: mode}, nil }}
				f.reserve = func(r Request) (Submission, error) {
					if f.calls == 1 {
						if mode == ModeActive {
							mode = ModeVerifying
						} else {
							mode = ModeActive
						}
						return Submission{}, stale
					}
					return Submission{ID: uuid.New(), Kind: r.Kind}, nil
				}
				p, _ := NewAttemptPolicy(f)
				w, _ := NewReadWindow(context.Background())
				s, e := p.Reserve(context.Background(), Request{Stage: "ssh"}, AutomaticSSH, w)
				if e != nil || s.Kind != want || f.calls != 2 {
					t.Fatalf("mode=%s calls=%d kind=%s err=%v", first, f.calls, s.Kind, e)
				}
			}
		})
	})
}

// @spec system-credential-protection
// @ac AC-99
func TestAttemptPolicyWait(t *testing.T) {
	t.Run("system-credential-protection/AC-99", func(t *testing.T) {
		c := &fakeClock{t: time.Now()}
		w := testAttemptWindow(c, 30*time.Second, time.Minute)
		f := &attemptFakeStore{status: func() (Status, error) {
			return Status{Mode: ModeActive, Recovery: RecoveryStatus{Ordinary: OperationRecovery{State: RecoveryContention, Refusal: AdmissionSlotBusy}}}, nil
		}, reserve: func(Request) (Submission, error) { return Submission{}, ErrSlotBusy }}
		p, _ := NewAttemptPolicy(f)
		var delays []time.Duration
		p.pause = func(ctx context.Context, d time.Duration) error {
			delays = append(delays, d)
			c.Advance(d)
			return ctx.Err()
		}
		_, e := p.Reserve(context.Background(), Request{Stage: "ssh"}, AutomaticSSH, w)
		if !errors.Is(e, ErrSlotBusy) || len(delays) < 2 || f.calls > 150 {
			t.Fatalf("calls=%d delays=%d err=%v", f.calls, len(delays), e)
		}
		var total time.Duration
		for _, d := range delays {
			if d <= 0 || d > 5*time.Second {
				t.Fatalf("unbounded delay %v", d)
			}
			total += d
		}
		if total != 30*time.Second {
			t.Fatalf("renewed/short wait budget: %v", total)
		}
		if !errors.Is(w.CheckStart(context.Background()), ErrAdmissionWindowExpired) {
			t.Fatal("deadline equality admitted start")
		}
		if _, e := NewMutationWindow(context.Background(), time.Time{}); e == nil {
			t.Fatal("missing mutation deadline accepted")
		}
		ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(12*time.Second))
		defer cancel()
		mw, e := NewMutationWindow(ctx, time.Now().Add(time.Minute))
		if e != nil {
			t.Fatal(e)
		}
		wc, stop, e := mw.WorkContext(context.Background())
		if e != nil {
			t.Fatal(e)
		}
		defer stop()
		end, ok := wc.Deadline()
		if !ok || time.Until(end) > 2100*time.Millisecond {
			t.Fatal("mutation borrowed cleanup reserve or extended parent")
		}
		fresh, _ := NewReadWindow(context.Background())
		child, cc := context.WithCancel(context.Background())
		combined, done, e := fresh.WorkContext(child)
		if e != nil {
			t.Fatal(e)
		}
		defer done()
		cc()
		select {
		case <-combined.Done():
		case <-time.After(time.Second):
			t.Fatal("shorter caller cancellation lost")
		}
		parent, pc := context.WithCancel(context.Background())
		rooted, _ := NewReadWindow(parent)
		combined2, done2, e := rooted.WorkContext(context.Background())
		if e != nil {
			t.Fatal(e)
		}
		defer done2()
		pc()
		select {
		case <-combined2.Done():
		case <-time.After(time.Second):
			t.Fatal("original parent cancellation lost")
		}
	})
}

// @spec system-credential-protection
// @ac AC-100
func TestAttemptPolicyRefusals(t *testing.T) {
	t.Run("system-credential-protection/AC-100", func(t *testing.T) {
		for _, refusal := range []error{ErrBlocked, ErrPaused, ErrCooldown, ErrAllowanceUsed, ErrAccountSnapshotChanged, ErrKeyringChanged, ErrSudoProfileStale, ErrSudoEvidenceUnavailable, ErrOverrideBound, errors.New("store unavailable")} {
			f := &attemptFakeStore{status: func() (Status, error) { return Status{Mode: ModeActive}, nil }, reserve: func(Request) (Submission, error) { return Submission{}, refusal }}
			p, _ := NewAttemptPolicy(f)
			p.pause = func(context.Context, time.Duration) error { t.Fatal("non-contention refusal waited"); return nil }
			w, _ := NewReadWindow(context.Background())
			if _, e := p.Reserve(context.Background(), Request{Stage: "ssh"}, AutomaticSSH, w); !errors.Is(e, refusal) || f.calls != 1 {
				t.Fatalf("calls=%d err=%v", f.calls, e)
			}
		}
		id := uuid.New()
		f := &attemptFakeStore{status: func() (Status, error) {
			return Status{Mode: ModeActive, Recovery: RecoveryStatus{Ordinary: OperationRecovery{State: RecoveryRequired, Refusal: AdmissionSlotBusy, Blocking: []uuid.UUID{id}, MayBePermanent: true, Notice: recoveryRequiredNotice}}}, nil
		}, reserve: func(Request) (Submission, error) { return Submission{}, ErrSlotBusy }}
		p, _ := NewAttemptPolicy(f)
		p.pause = func(context.Context, time.Duration) error { t.Fatal("evidence-dependent owner was polled"); return nil }
		w, _ := NewReadWindow(context.Background())
		_, e := p.Reserve(context.Background(), Request{Stage: "ssh"}, AutomaticSSH, w)
		var fail *AttemptFailure
		if !errors.Is(e, ErrSlotBusy) || !errors.As(e, &fail) || fail.Reason != FailureRecoveryRequired || fail.Recovery == nil || len(fail.Recovery.Blocking) != 1 || fail.Recovery.Blocking[0] != id {
			t.Fatalf("lost owner evidence: %v", e)
		}
		for _, need := range []Requirement{AutomaticSSH, RequireActive, RequireVerification} {
			if _, e := p.Reserve(context.Background(), Request{Stage: "sudo"}, need, w); !errors.Is(e, ErrInvalid) {
				t.Fatalf("unbound sudo accepted: %v", e)
			}
		}
	})
}

// @spec system-credential-protection
// @ac AC-103
func TestAttemptFailureIdentity(t *testing.T) {
	t.Run("system-credential-protection/AC-103", func(t *testing.T) {
		cause := errors.New("private-test-sentinel")
		detail := &OperationRecovery{State: RecoveryRequired, Blocking: []uuid.UUID{uuid.New()}, MayBePermanent: true, Notice: recoveryRequiredNotice}
		failure := NewAttemptFailure(FailureRecoveryRequired, cause, detail)
		original := failure.Recovery.Blocking[0]
		detail.Blocking[0] = uuid.New()
		if !errors.Is(failure, cause) || failure.Recovery.Blocking[0] != original {
			t.Fatal("error identity or owned diagnostic copy lost")
		}
		for _, v := range []string{fmt.Sprintf("%v", failure), fmt.Sprintf("%+v", failure), fmt.Sprintf("%#v", failure)} {
			if strings.Contains(v, "private-test-sentinel") {
				t.Fatal("error formatting exposed inner message")
			}
		}
		b, e := json.Marshal(failure)
		if e != nil || strings.Contains(string(b), "private-test-sentinel") {
			t.Fatal("failure JSON exposed inner message")
		}
		if NewAttemptFailure(FailureReason("unknown"), cause, nil).Reason != FailurePolicyRefused {
			t.Fatal("unknown reason not refused")
		}
	})
}

// @spec system-credential-protection
// @ac AC-103
func TestAttemptPolicyRefusalDiagnostics(t *testing.T) {
	t.Run("system-credential-protection/AC-103", func(t *testing.T) {
		detail := OperationRecovery{State: RecoveryRequired, Refusal: AdmissionBlocked, MayBePermanent: true, Notice: recoveryRequiredNotice, Blocking: []uuid.UUID{uuid.New()}}
		f := &attemptFakeStore{status: func() (Status, error) {
			return Status{Mode: ModeBlocked, Recovery: RecoveryStatus{Ordinary: detail, Verification: detail}}, nil
		}, reserve: func(Request) (Submission, error) { t.Fatal("blocked mode reserved"); return Submission{}, nil }}
		p, _ := NewAttemptPolicy(f)
		w, _ := NewReadWindow(context.Background())
		_, e := p.Reserve(context.Background(), Request{Stage: "ssh"}, AutomaticSSH, w)
		var failure *AttemptFailure
		if !errors.Is(e, ErrBlocked) || !errors.As(e, &failure) || failure.Recovery == nil || !failure.Recovery.MayBePermanent || failure.Recovery.Notice != recoveryRequiredNotice || len(failure.Recovery.Blocking) != 1 {
			t.Fatalf("blocked owner diagnostics lost: %v", e)
		}
	})
}

// @spec system-credential-protection
// @ac AC-99
func TestAttemptPolicyAdmissionTimeoutReason(t *testing.T) {
	t.Run("system-credential-protection/AC-99", func(t *testing.T) {
		c := &fakeClock{t: time.Now()}
		w := testAttemptWindow(c, time.Second, time.Minute)
		f := &attemptFakeStore{status: func() (Status, error) {
			return Status{Mode: ModeActive, Recovery: RecoveryStatus{Ordinary: OperationRecovery{State: RecoveryContention, Refusal: AdmissionSlotBusy}}}, nil
		}, reserve: func(Request) (Submission, error) { return Submission{}, ErrSlotBusy }}
		p, _ := NewAttemptPolicy(f)
		p.pause = func(_ context.Context, d time.Duration) error {
			c.Advance(d)
			if !c.Now().Before(w.value.admitBefore) {
				return context.DeadlineExceeded
			}
			return nil
		}
		_, e := p.Reserve(context.Background(), Request{Stage: "ssh"}, AutomaticSSH, w)
		var failure *AttemptFailure
		if !errors.Is(e, ErrSlotBusy) || !errors.As(e, &failure) || failure.Reason != FailureSlotBusy {
			t.Fatalf("contention timeout misreported: %v", e)
		}
	})
}

// @spec system-credential-protection
// @ac AC-99
func TestAttemptPolicyCallerCancelReason(t *testing.T) {
	t.Run("system-credential-protection/AC-99", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		f := &attemptFakeStore{status: func() (Status, error) {
			return Status{Mode: ModeActive, Recovery: RecoveryStatus{Ordinary: OperationRecovery{State: RecoveryContention, Refusal: AdmissionSlotBusy}}}, nil
		}, reserve: func(Request) (Submission, error) { return Submission{}, ErrSlotBusy }}
		p, _ := NewAttemptPolicy(f)
		p.pause = func(context.Context, time.Duration) error { cancel(); return nil }
		w, _ := NewReadWindow(context.Background())
		_, e := p.Reserve(ctx, Request{Stage: "ssh"}, AutomaticSSH, w)
		var failure *AttemptFailure
		if !errors.Is(e, context.Canceled) || !errors.As(e, &failure) || failure.Reason != FailureCanceled {
			t.Fatalf("caller cancel misreported: %v", e)
		}
	})
}

// @spec system-credential-protection
// @ac AC-100
func TestAttemptPolicyFreshRefusal(t *testing.T) {
	t.Run("system-credential-protection/AC-100", func(t *testing.T) {
		changed := false
		f := &attemptFakeStore{status: func() (Status, error) {
			if changed {
				return Status{Mode: ModeVerifying, Recovery: RecoveryStatus{Verification: OperationRecovery{Refusal: AdmissionCooldown}}}, nil
			}
			return Status{Mode: ModeActive}, nil
		}, reserve: func(Request) (Submission, error) { changed = true; return Submission{}, ErrSlotBusy }}
		p, _ := NewAttemptPolicy(f)
		p.pause = func(context.Context, time.Duration) error {
			t.Fatal("cooldown polled after stale contention")
			return nil
		}
		w, _ := NewReadWindow(context.Background())
		_, e := p.Reserve(context.Background(), Request{Stage: "ssh"}, AutomaticSSH, w)
		var failure *AttemptFailure
		if !errors.Is(e, ErrSlotBusy) || !errors.Is(e, ErrCooldown) || !errors.As(e, &failure) || failure.Reason != FailureCooldown {
			t.Fatalf("fresh refusal lost: %v", e)
		}
	})
}

// deadlineView makes the admission-boundary race deterministic without sleeping.
// It preserves a separately live original operation parent.
type deadlineView struct {
	context.Context
	clock    *fakeClock
	end      time.Time
	explicit bool
}

func (c deadlineView) Deadline() (time.Time, bool) { return c.end, true }
func (c deadlineView) Err() error {
	if !c.clock.Now().Before(c.end) {
		if c.explicit {
			return context.Canceled
		}
		return context.DeadlineExceeded
	}
	return nil
}

// @spec system-credential-protection
// @ac AC-99
func TestMutationContentionWorkDeadlinePrecedence(t *testing.T) {
	t.Run("system-credential-protection/AC-99", func(t *testing.T) {
		for _, point := range []string{"loop", "pause", "status", "reserve", "fresh-status"} {
			for _, caller := range []string{"work-bound", "earlier-deadline", "explicit-cancel"} {
				t.Run(point+"/"+caller, func(t *testing.T) {
					clock := &fakeClock{t: time.Now().Add(time.Hour)}
					work := clock.Now().Add(time.Second)
					end := work
					if caller == "earlier-deadline" {
						end = work.Add(-time.Millisecond)
					}
					ctx := deadlineView{Context: context.Background(), clock: clock, end: end, explicit: caller == "explicit-cancel"}
					w := newAdmissionWindow(context.Background(), work, work, clock.Now)
					id := uuid.New()
					statuses, reserves, pauses := 0, 0, 0
					state := Status{Mode: ModeActive, Recovery: RecoveryStatus{Ordinary: OperationRecovery{State: RecoveryContention, Refusal: AdmissionSlotBusy, Blocking: []uuid.UUID{id}}}}
					f := &attemptFakeStore{status: func() (Status, error) {
						statuses++
						if (point == "status" && statuses == 3) || (point == "fresh-status" && statuses == 2) {
							clock.Advance(time.Second)
							return Status{}, context.DeadlineExceeded
						}
						return state, nil
					}, reserve: func(Request) (Submission, error) {
						reserves++
						if point == "reserve" && reserves == 2 {
							clock.Advance(time.Second)
							return Submission{}, context.DeadlineExceeded
						}
						return Submission{}, ErrSlotBusy
					}}
					policy, e := NewAttemptPolicy(f)
					if e != nil {
						t.Fatal(e)
					}
					policy.pause = func(context.Context, time.Duration) error {
						pauses++
						if point == "loop" || point == "pause" {
							clock.Advance(time.Second)
							if point == "pause" {
								return context.DeadlineExceeded
							}
						}
						if pauses > 3 {
							t.Fatal("unexpected retry")
						}
						return nil
					}
					_, e = policy.Reserve(ctx, Request{Stage: "ssh"}, AutomaticSSH, w)
					var failure *AttemptFailure
					if !errors.As(e, &failure) {
						t.Fatal(e)
					}
					if caller == "work-bound" {
						if failure.Reason != FailureSlotBusy || !errors.Is(e, ErrSlotBusy) || !errors.Is(e, context.DeadlineExceeded) || failure.Recovery == nil || len(failure.Recovery.Blocking) != 1 || failure.Recovery.Blocking[0] != id {
							t.Fatal("known contention lost at original Work", point, failure)
						}
					} else if failure.Reason != FailureCanceled {
						t.Fatal("earlier caller cancellation lost", failure)
					}
				})
			}
		}
	})
}
