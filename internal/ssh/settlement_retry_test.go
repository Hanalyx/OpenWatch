// @spec system-credential-protection

package ssh

import (
	"context"
	"errors"
	"io"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	gossh "github.com/gliderlabs/ssh"
	"github.com/google/uuid"
)

// retryRecording has only a recording method. One replay fails before recovery.
type retryRecording struct {
	protection *fakeProtection
	calls      int
}

func (r *retryRecording) Settle(ctx context.Context, id uuid.UUID, o credprotect.Outcome) (credprotect.Result, error) {
	r.calls++
	if r.calls == 2 {
		r.protection.mu.Lock()
		r.protection.settleErr = nil
		r.protection.mu.Unlock()
	}
	return r.protection.Settle(ctx, id, o)
}

// @ac AC-55
func TestSettlementRetry_NeverRepeatsRemoteOperation(t *testing.T) {
	t.Run("system-credential-protection/AC-55", func(t *testing.T) {
		for _, sudo := range []bool{false, true} {
			t.Run(map[bool]string{false: "SSH", true: "sudo"}[sudo], func(t *testing.T) {
				p := &fakeProtection{settleErr: errors.New("recording unavailable")}
				var res ProtectedResult
				var original error
				var receivedCount func() int
				if sudo {
					var sessions, passwords atomic.Int32
					client := sudoTestClient(t, func(s gossh.Session) {
						sessions.Add(1)
						_, _ = io.WriteString(s.Stderr(), sudoTestPrompt(s))
						b, _ := io.ReadAll(s)
						if string(b) == "P1\n" {
							passwords.Add(1)
						}
						_ = s.Exit(0)
					})
					o := sudoTestOptions(p, "", SudoVerifyPassword)
					r, err := fixtureProtectedSudo(t, context.Background(), client, activePassword("ops", "P1"), "", o)
					res, original = r.Attempt, err
					receivedCount = func() int {
						if sessions.Load() != 1 {
							t.Errorf("sudo sessions=%d", sessions.Load())
						}
						return int(passwords.Load())
					}
				} else {
					host, port, got := startCountingServer(t, countingServer{password: "P1", offerPassword: true})
					cred := activePassword("ops", "P1")
					res, original = protectedDial(t, host, port, cred, protectedOpts(p, SecretKindPassword, cred))
					receivedCount = got.secretBearing
				}
				if !errors.Is(original, ErrNotRecorded) || !reflect.DeepEqual(res.Settled, credprotect.Result{}) || res.Outcome != credprotect.OutcomeVerified || receivedCount() != 1 {
					t.Fatalf("result=%+v error=%v", res, original)
				}
				recorder := &retryRecording{protection: p}
				q, err := credprotect.NewSettlementQueue(recorder, credprotect.RetryQueueConfig{Capacity: 1})
				if err != nil {
					t.Fatal(err)
				}
				// This test hands off the result explicitly; consumers remain unwired.
				if err := q.Enqueue(context.Background(), res.Submission, res.Outcome); err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithCancel(context.Background())
				done := make(chan error, 1)
				go func() { done <- q.Run(ctx) }()
				t.Cleanup(func() {
					cancel()
					if err := <-done; err != nil {
						t.Error(err)
					}
				})
				deadline := time.NewTimer(15 * time.Second)
				defer deadline.Stop()
				tick := time.NewTicker(time.Millisecond)
				defer tick.Stop()
				for q.Status().Pending != 0 {
					select {
					case <-tick.C:
					case <-deadline.C:
						t.Fatal("queue did not drain")
					}
				}
				if receivedCount() != 1 {
					t.Fatal("settlement retry repeated the remote operation")
				}
				reserved, fenced, settled := p.calls()
				wantFences := 1
				if sudo {
					wantFences = 2
				}
				if reserved != 1 || fenced != wantFences || settled != 3 {
					t.Fatalf("reserve=%d fence=%d settle=%d", reserved, fenced, settled)
				}
				if !errors.Is(original, ErrNotRecorded) || !reflect.DeepEqual(res.Settled, credprotect.Result{}) || q.Status().RecordingFailures != 2 {
					t.Fatalf("original error/result or recording status changed: %+v", q.Status())
				}
				// A separate full queue reports failure without changing the result.
				full, err := credprotect.NewSettlementQueue(p, credprotect.RetryQueueConfig{Capacity: 1})
				if err != nil {
					t.Fatal(err)
				}
				if err := full.Enqueue(context.Background(), uuid.New(), credprotect.OutcomeUnknown); err != nil {
					t.Fatal(err)
				}
				if err := full.Enqueue(context.Background(), res.Submission, res.Outcome); !errors.Is(err, credprotect.ErrRetryQueueFull) {
					t.Fatal(err)
				}
				if !errors.Is(original, ErrNotRecorded) || full.Status().EnqueueFailures != 1 || receivedCount() != 1 {
					t.Fatal("full queue hid recording failure or repeated operation")
				}
			})
		}
	})
}
