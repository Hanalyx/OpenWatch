package sshprivilege

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/liveness"
	"github.com/Hanalyx/openwatch/internal/protectedread/readfixture"
	gossh "github.com/gliderlabs/ssh"
)

// @spec system-credential-protection
// @ac AC-108
func TestLifecycleRealPrivilegeProbeCancellation(t *testing.T) {
	t.Run("system-credential-protection/AC-108", func(t *testing.T) {
		for _, mode := range []string{"cancel", "timeout", "healthy"} {
			t.Run(mode, func(t *testing.T) {
				entered := make(chan struct{}, 1)
				left := make(chan struct{}, 1)
				f := readfixture.New(t, func(s gossh.Session) {
					entered <- struct{}{}
					if mode != "healthy" {
						<-s.Context().Done()
					}
					_ = s.Exit(0)
					left <- struct{}{}
				})
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				origin, err := f.Process.Observations().CaptureObservation(ctx, credprotect.ObservationSelection{HostID: f.Host, Consumer: credprotect.ObservationScheduled})
				if err != nil {
					t.Fatal(err)
				}
				budget, err := credprotect.NewReadBudget(ctx, time.Minute)
				if err != nil {
					t.Fatal(err)
				}
				defer budget.Close()
				timeout := 3 * time.Second
				if mode == "timeout" {
					timeout = time.Second
				}
				done := make(chan liveness.PrivilegeObservation, 1)
				go func() { done <- ProtectedProbe(f.Reads)(ctx, origin, budget, timeout) }()
				select {
				case <-entered:
				case got := <-done:
					t.Fatalf("probe returned before command: %v", got.Err)
				case <-time.After(3 * time.Second):
					t.Fatal("command did not start")
				}
				if mode == "cancel" {
					cancel()
				}
				select {
				case got := <-done:
					if mode == "healthy" {
						if got.Err != nil || !got.OK {
							t.Fatal(got)
						}
					} else {
						want := context.Canceled
						if mode == "timeout" {
							want = context.DeadlineExceeded
						}
						if got.OK || !errors.Is(got.Err, want) {
							t.Fatal("cancellation identity lost", got)
						}
					}
				case <-time.After(3 * time.Second):
					t.Fatal("probe did not join")
				}
				select {
				case <-left:
				case <-time.After(time.Second):
					t.Fatal("remote fixture remains active after close")
				}
				if f.Execs.Load() != 1 || f.StdinBytes.Load() != 0 {
					t.Fatal("cancellation launched fallback")
				}
			})
		}
	})
}
