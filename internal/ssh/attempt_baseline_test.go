package ssh

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	gossh "github.com/gliderlabs/ssh"
	"github.com/google/uuid"
)

type attemptProbeProtection struct {
	Protection
	reserveAfter func(credprotect.Submission, error)
	beforeSettle func(uuid.UUID, credprotect.Outcome)
}

func (p attemptProbeProtection) Reserve(ctx context.Context, r credprotect.Request) (credprotect.Submission, error) {
	s, e := p.Protection.Reserve(ctx, r)
	if p.reserveAfter != nil {
		p.reserveAfter(s, e)
	}
	return s, e
}
func (p attemptProbeProtection) Settle(ctx context.Context, id uuid.UUID, o credprotect.Outcome) (credprotect.Result, error) {
	if p.beforeSettle != nil {
		p.beforeSettle(id, o)
	}
	return p.Protection.Settle(ctx, id, o)
}
func attemptProbe(t *testing.T) (*protectedFixture, credprotect.PreparedAuthentication, ProtectedOptions, *received) {
	t.Helper()
	host, port, got := startCountingServer(t, countingServer{password: "right", offerPassword: true})
	f := newProtectedFixture(t, "ops")
	_, p, err := f.stage(t, host, port, activePassword("ops", "right"), SecretKindPassword)
	if err != nil {
		t.Fatal(err)
	}
	return f, p, ProtectedOptions{Protection: f.store, Owner: f.owner, Kind: credprotect.KindOrdinary, Mode: ModeTOFU, Store: NewMemoryStore(), Timeout: time.Second}, got
}
func attemptSeedActive(t *testing.T, f *protectedFixture, p credprotect.PreparedAuthentication) {
	t.Helper()
	ctx := context.Background()
	s, e := f.store.Reserve(ctx, credprotect.Request{Authentication: p, Kind: credprotect.KindVerification, Stage: "ssh", Owner: f.owner, TTL: time.Minute})
	if e != nil {
		t.Fatal(e)
	}
	if e = f.store.Fence(ctx, s.ID, credprotect.FenceSSHPassword, p); e != nil {
		t.Fatal(e)
	}
	if _, e = f.store.Settle(ctx, s.ID, credprotect.OutcomeVerified); e != nil {
		t.Fatal(e)
	}
}

// @spec system-credential-protection
// @ac AC-97
func TestAttemptBaselineModeSelection(t *testing.T) {
	t.Run("system-credential-protection/AC-97", func(t *testing.T) {
		f, p, o, got := attemptProbe(t)
		c, r, e := attemptBridgeDial(t, context.Background(), f, p, o)
		if c != nil {
			defer c.Close()
		}
		if e != nil || c == nil || !r.Reserved || r.Outcome != credprotect.OutcomeVerified || got.secretBearing() != 1 {
			t.Fatalf("fresh VERIFYING needs one selected verification: reserved=%v outcome=%s writes=%d err=%v", r.Reserved, r.Outcome, got.secretBearing(), e)
		}
	})
}

// @spec system-credential-protection
// @ac AC-98
func TestAttemptBaselineContention(t *testing.T) {
	t.Run("system-credential-protection/AC-98", func(t *testing.T) {
		f, p, o, got := attemptProbe(t)
		attemptSeedActive(t, f, p)
		held, e := f.store.Reserve(context.Background(), credprotect.Request{Authentication: p, Kind: credprotect.KindOrdinary, Stage: "ssh", Owner: f.owner, TTL: time.Minute})
		if e != nil {
			t.Fatal(e)
		}
		seen := make(chan struct{})
		var once sync.Once
		o.Protection = attemptProbeProtection{Protection: f.store, reserveAfter: func(_ credprotect.Submission, e error) {
			if errors.Is(e, credprotect.ErrSlotBusy) {
				once.Do(func() { close(seen) })
			}
		}}
		released := make(chan error, 1)
		go func() {
			select {
			case <-seen:
				_, e := f.store.Settle(context.Background(), held.ID, credprotect.OutcomeNotSubmitted)
				released <- e
			case <-time.After(3 * time.Second):
				released <- errors.New("no contention was observed")
			}
		}()
		c, r, e := attemptBridgeDial(t, context.Background(), f, p, o)
		if c != nil {
			defer c.Close()
		}
		releaseErr := <-released
		if e != nil || releaseErr != nil || c == nil || r.Outcome != credprotect.OutcomeVerified || got.secretBearing() != 1 {
			t.Fatalf("live contention must refresh after release: outcome=%s writes=%d release=%v err=%v", r.Outcome, got.secretBearing(), releaseErr, e)
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-58
func TestAttemptBaselineOverriddenHandoff(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-58", func(t *testing.T) {
		f, p, o, _ := attemptProbe(t)
		attemptSeedActive(t, f, p)
		o.Protection = attemptProbeProtection{Protection: f.store, beforeSettle: func(id uuid.UUID, _ credprotect.Outcome) {
			if e := f.store.Override(context.Background(), id, f.userID, "test explicit risk", true); e != nil {
				t.Error(e)
			}
		}}
		c, r, e := attemptBridgeDial(t, context.Background(), f, p, o)
		if c != nil {
			defer c.Close()
		}
		st, se := f.store.Status(context.Background(), p)
		if se != nil || st.Mode != credprotect.ModeActive || r.Outcome != credprotect.OutcomeVerified || !r.Settled.Released || r.Settled.Late {
			t.Fatalf("counterexample setup: mode=%s outcome=%s released=%v late=%v err=%v", st.Mode, r.Outcome, r.Settled.Released, r.Settled.Late, se)
		}
		if c != nil || e == nil {
			t.Fatal("overridden ordinary success exposed a usable client despite timely release and ACTIVE")
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-63
func TestAttemptBaselineSharedCommandOwnership(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-63", func(t *testing.T) {
		var active, peak atomic.Int32
		first := make(chan struct{})
		second := make(chan struct{})
		release := make(chan struct{})
		var releaseOnce sync.Once
		defer releaseOnce.Do(func() { close(release) })
		var calls atomic.Int32
		s, f, p, e := invocationSessionFixture(t, func(remote gossh.Session) {
			n := active.Add(1)
			for {
				old := peak.Load()
				if n <= old || peak.CompareAndSwap(old, n) {
					break
				}
			}
			defer active.Add(-1)
			if calls.Add(1) == 1 {
				close(first)
			} else {
				close(second)
			}
			<-release
			_ = remote.Exit(0)
		})
		run := attemptBridgeCommands(t, s, f, p, e)
		done := make(chan error, 2)
		go func() { done <- run(context.Background(), false) }()
		select {
		case <-first:
		case <-time.After(3 * time.Second):
			t.Fatal("first command did not start")
		}
		go func() { done <- run(context.Background(), true) }()
		select {
		case <-second:
			t.Fatal("second command overlapped the owned connection")
		case <-time.After(100 * time.Millisecond):
		}
		releaseOnce.Do(func() { close(release) })
		for range 2 {
			select {
			case e := <-done:
				if e != nil {
					t.Fatal(e)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("queued command did not finish")
			}
		}
		if peak.Load() != 1 || calls.Load() != 2 {
			t.Fatalf("peak=%d calls=%d", peak.Load(), calls.Load())
		}
	})
}
