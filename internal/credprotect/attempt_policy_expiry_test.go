//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
)

// @spec system-credential-protection
// @ac AC-99
func TestAttemptPolicyContentionExitDetails(t *testing.T) {
	t.Run("system-credential-protection/AC-99", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			caller bool
			pause  error
		}{
			{"loop-expiry", false, nil},
			{"pause-expiry", false, context.DeadlineExceeded},
			{"pause-cancel-at-expiry", false, context.Canceled},
			{"loop-caller-cancel", true, nil},
			{"pause-caller-cancel", true, context.Canceled},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				clock := &fakeClock{t: time.Now()}
				window := testAttemptWindow(clock, time.Second, time.Minute)
				detail := OperationRecovery{State: RecoveryContention, Refusal: AdmissionSlotBusy, Blocking: []uuid.UUID{uuid.New()}}
				store := &attemptFakeStore{status: func() (Status, error) {
					return Status{Mode: ModeActive, Recovery: RecoveryStatus{Ordinary: detail}}, nil
				}, reserve: func(Request) (Submission, error) { return Submission{}, ErrSlotBusy }}
				policy, err := NewAttemptPolicy(store)
				if err != nil {
					t.Fatal(err)
				}
				pauses := 0
				policy.pause = func(context.Context, time.Duration) error {
					pauses++
					if tc.caller {
						cancel()
					} else {
						clock.Advance(time.Second)
					}
					return tc.pause
				}
				sub, err := policy.Reserve(ctx, Request{Stage: "ssh"}, AutomaticSSH, window)
				want, cause := FailureSlotBusy, tc.pause
				if tc.caller {
					want, cause = FailureCanceled, context.Canceled
				} else if tc.pause == nil {
					cause = ErrAdmissionWindowExpired
				}
				var failure *AttemptFailure
				if !errors.As(err, &failure) || failure.Reason != want || !reflect.DeepEqual(failure.Recovery, &detail) || !errors.Is(err, cause) || !errors.Is(err, ErrSlotBusy) {
					t.Fatalf("contention exit lost reason, cause or blocking IDs: %v", err)
				}
				if pauses != 1 || store.calls != 1 || sub.ID != uuid.Nil || (ctx.Err() != nil) != tc.caller {
					t.Fatal("control did not reach the intended wait exit")
				}
				if !tc.caller && tc.pause == nil && !errors.Is(err, context.DeadlineExceeded) {
					t.Fatal("loop expiry lost deadline cause")
				}
			})
		}
	})
}
