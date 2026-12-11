// @spec system-credential-protection

package credprotect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
)

type settlementFunc func(context.Context, uuid.UUID, Outcome) (Result, error)

func (f settlementFunc) Settle(ctx context.Context, id uuid.UUID, o Outcome) (Result, error) {
	return f(ctx, id, o)
}

func retryQueue(t *testing.T, recorder SettlementRecorder, config RetryQueueConfig) *SettlementQueue {
	t.Helper()
	q, err := NewSettlementQueue(recorder, config)
	if err != nil {
		t.Fatal(err)
	}
	return q
}
func enqueueRetry(t *testing.T, q *SettlementQueue, id uuid.UUID, o Outcome) {
	t.Helper()
	if err := q.Enqueue(context.Background(), id, o); err != nil {
		t.Fatal(err)
	}
}
func runRetries(t *testing.T, q *SettlementQueue) (context.CancelFunc, <-chan error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- q.Run(ctx); close(done) }()
	return cancel, done
}
func stopRetries(t *testing.T, cancel context.CancelFunc, done <-chan error) {
	t.Helper()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("retry queue did not stop")
	}
}

// @ac AC-49
func TestSettlementQueue_CapacityAndFirstOutcome(t *testing.T) {
	t.Run("system-credential-protection/AC-49", func(t *testing.T) {
		q := retryQueue(t, settlementFunc(func(context.Context, uuid.UUID, Outcome) (Result, error) {
			t.Error("enqueue called recorder")
			return Result{}, nil
		}), RetryQueueConfig{})
		first := uuid.New()
		enqueueRetry(t, q, first, OutcomeRejected)
		for i := 1; i < 1024; i++ {
			enqueueRetry(t, q, uuid.New(), OutcomeUnknown)
		}
		enqueueRetry(t, q, first, OutcomeRejected)
		if err := q.Enqueue(context.Background(), first, OutcomeVerified); !errors.Is(err, ErrOutcomeConflict) {
			t.Fatal(err)
		}
		if err := q.Enqueue(context.Background(), uuid.New(), OutcomeVerified); !errors.Is(err, ErrRetryQueueFull) {
			t.Fatal(err)
		}
		if got := q.Status(); got.Capacity != 1024 || got.Pending != 1024 || got.EnqueueFailures != 2 || got.Conflicts != 1 || got.RecordingFailures != 1027 {
			t.Fatalf("status: %+v", got)
		}
		if q.entries[first].outcome != OutcomeRejected {
			t.Fatal("first outcome replaced")
		}
		for _, cfg := range []RetryQueueConfig{{Capacity: -1}, {AttemptTimeout: -1}, {ShutdownTimeout: -1}} {
			if _, err := NewSettlementQueue(q.recorder, cfg); !errors.Is(err, ErrInvalid) {
				t.Fatal(err)
			}
		}
		if _, err := NewSettlementQueue(nil, RetryQueueConfig{}); !errors.Is(err, ErrInvalid) {
			t.Fatal(err)
		}
		for _, in := range []struct {
			id      uuid.UUID
			outcome Outcome
		}{{uuid.Nil, OutcomeUnknown}, {uuid.New(), "arbitrary invalid payload"}} {
			if err := q.Enqueue(context.Background(), in.id, in.outcome); !errors.Is(err, ErrInvalid) {
				t.Fatal(err)
			}
		}
	})
}

// @ac AC-49
func TestSettlementQueue_ConcurrentInflightDeduplication(t *testing.T) {
	t.Run("system-credential-protection/AC-49", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			entered, release := make(chan Outcome, 1), make(chan struct{})
			calls := 0
			q := retryQueue(t, settlementFunc(func(ctx context.Context, _ uuid.UUID, o Outcome) (Result, error) {
				calls++
				entered <- o
				select {
				case <-release:
					return Result{}, nil
				case <-ctx.Done():
					return Result{}, ctx.Err()
				}
			}), RetryQueueConfig{Capacity: 1})
			id := uuid.New()
			enqueueRetry(t, q, id, OutcomeRejected)
			cancel, done := runRetries(t, q)
			defer stopRetries(t, cancel, done)
			if o := <-entered; o != OutcomeRejected {
				t.Fatal(o)
			}
			var workers sync.WaitGroup
			for i := 0; i < 32; i++ {
				workers.Go(func() { enqueueRetry(t, q, id, OutcomeRejected) })
			}
			workers.Wait()
			if err := q.Enqueue(context.Background(), id, OutcomeVerified); !errors.Is(err, ErrOutcomeConflict) {
				t.Fatal(err)
			}
			if err := q.Enqueue(context.Background(), uuid.New(), OutcomeVerified); !errors.Is(err, ErrRetryQueueFull) {
				t.Fatal(err)
			}
			if got := q.Status(); got.Pending != 1 || got.EnqueueFailures != 2 {
				t.Fatalf("in flight status: %+v", got)
			}
			close(release)
			synctest.Wait()
			if q.Status().Pending != 0 || calls != 1 {
				t.Fatalf("calls=%d status=%+v", calls, q.Status())
			}
			if err := q.Run(context.Background()); !errors.Is(err, ErrRetryQueueStarted) {
				t.Fatal(err)
			}
			stopRetries(t, cancel, done)
			if err := q.Enqueue(context.Background(), id, OutcomeUnknown); !errors.Is(err, ErrRetryQueueStopped) {
				t.Fatal(err)
			}
		})
	})
}

// @ac AC-50
func TestSettlementQueue_BackoffAndRetryLifetime(t *testing.T) {
	t.Run("system-credential-protection/AC-50", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			times := make(chan time.Time, 1)
			calls := 0
			q := retryQueue(t, settlementFunc(func(context.Context, uuid.UUID, Outcome) (Result, error) {
				calls++
				times <- time.Now()
				if calls == 40 {
					return Result{}, nil
				}
				return Result{}, errors.New("database unavailable")
			}), RetryQueueConfig{})
			id := uuid.New()
			previous := time.Now()
			enqueueRetry(t, q, id, OutcomeVerified)
			cancel, done := runRetries(t, q)
			defer stopRetries(t, cancel, done)
			base := time.Second
			jittered := false
			for i := 0; i < 40; i++ {
				at := <-times
				delay := at.Sub(previous)
				if delay < base*4/5 || delay > base {
					t.Fatalf("retry %d: %s outside [%s,%s]", i, delay, base*4/5, base)
				}
				jittered = jittered || delay != base
				previous = at
				base = min(base*2, 5*time.Minute)
				// Duplicate deliveries do not postpone or accelerate retries.
				if i < 39 {
					enqueueRetry(t, q, id, OutcomeVerified)
				}
			}
			synctest.Wait()
			if !jittered || q.Status().Pending != 0 || calls != 40 {
				t.Fatalf("calls=%d status=%+v jitter=%v", calls, q.Status(), jittered)
			}
			time.Sleep(time.Hour)
			synctest.Wait()
			if calls != 40 {
				t.Fatal("replayed a completed entry")
			}
			stopRetries(t, cancel, done)
		})
	})
}

// @ac AC-50
func TestSettlementQueue_AttemptDeadlineAndCancellation(t *testing.T) {
	t.Run("system-credential-protection/AC-50", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			entered := make(chan context.Context, 1)
			calls := 0
			q := retryQueue(t, settlementFunc(func(ctx context.Context, _ uuid.UUID, _ Outcome) (Result, error) {
				calls++
				if calls > 1 {
					return Result{}, nil
				}
				entered <- ctx
				<-ctx.Done()
				return Result{}, ctx.Err()
			}), RetryQueueConfig{AttemptTimeout: 2 * time.Second})
			enqueueRetry(t, q, uuid.New(), OutcomeUnknown)
			cancel, done := runRetries(t, q)
			defer stopRetries(t, cancel, done)
			call := <-entered
			deadline, ok := call.Deadline()
			if !ok || deadline.Sub(time.Now()) != 2*time.Second {
				t.Fatal("unbounded call")
			}
			time.Sleep(2 * time.Second)
			synctest.Wait()
			if call.Err() != context.DeadlineExceeded || q.Status().RecordingFailures != 2 || q.Status().Pending != 1 {
				t.Fatalf("status: %+v", q.Status())
			}
			stopRetries(t, cancel, done)
			if calls != 2 || q.Status().Dropped != 0 {
				t.Fatalf("final attempt: calls=%d status=%+v", calls, q.Status())
			}
		})
		synctest.Test(t, func(t *testing.T) {
			entered := make(chan struct{}, 1)
			calls := 0
			q := retryQueue(t, settlementFunc(func(ctx context.Context, _ uuid.UUID, _ Outcome) (Result, error) {
				calls++
				if calls > 1 {
					return Result{}, nil
				}
				entered <- struct{}{}
				<-ctx.Done()
				return Result{}, ctx.Err()
			}), RetryQueueConfig{})
			enqueueRetry(t, q, uuid.New(), OutcomeUnknown)
			cancel, done := runRetries(t, q)
			defer stopRetries(t, cancel, done)
			<-entered
			start := time.Now()
			stopRetries(t, cancel, done)
			if time.Now() != start || calls != 2 || q.Status().Dropped != 0 {
				t.Fatalf("cancellation/final call: %+v", q.Status())
			}
		})
	})
}

// @ac AC-51
func TestSettlementQueue_ShutdownBudgetAndStatus(t *testing.T) {
	t.Run("system-credential-protection/AC-51", func(t *testing.T) {
		for _, bounded := range []bool{false, true} {
			t.Run(map[bool]string{false: "one final call each", true: "budget exhausted"}[bounded], func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					calls := map[uuid.UUID]int{}
					entered := make(chan struct{}, 1)
					q := retryQueue(t, settlementFunc(func(ctx context.Context, id uuid.UUID, _ Outcome) (Result, error) {
						calls[id]++
						if bounded {
							entered <- struct{}{}
							<-ctx.Done()
							return Result{}, ctx.Err()
						}
						return Result{}, errors.New("unavailable")
					}), RetryQueueConfig{Capacity: 3, AttemptTimeout: time.Minute})
					for i := 0; i < 3; i++ {
						enqueueRetry(t, q, uuid.New(), OutcomeUnknown)
					}
					ctx, cancel := context.WithCancel(context.Background())
					cancel()
					done := make(chan error, 1)
					start := time.Now()
					go func() { done <- q.Run(ctx); close(done) }()
					if bounded {
						<-entered
						if err := q.Enqueue(context.Background(), uuid.New(), OutcomeVerified); !errors.Is(err, ErrRetryQueueStopped) {
							t.Fatal(err)
						}
					}
					if err := <-done; err != nil {
						t.Fatal(err)
					}
					wantCalls := 3
					wantDuration := time.Duration(0)
					if bounded {
						wantCalls = 1
						wantDuration = 10 * time.Second
					}
					status := q.Status()
					if len(calls) != wantCalls || time.Since(start) != wantDuration || status.Pending != 0 || status.Dropped != 3 || !status.Stopped || !status.Stopping {
						t.Fatalf("calls=%v elapsed=%s status=%+v", calls, time.Since(start), status)
					}
					for _, n := range calls {
						if n != 1 {
							t.Fatal("more than one final call")
						}
					}
				})
			})
		}
	})
}

// @ac AC-51
func TestSettlementQueue_LogsExcludePayloads(t *testing.T) {
	t.Run("system-credential-protection/AC-51", func(t *testing.T) {
		var logs bytes.Buffer
		previous := slog.Default()
		slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
		defer slog.SetDefault(previous)
		synctest.Test(t, func(t *testing.T) {
			q := retryQueue(t, settlementFunc(func(context.Context, uuid.UUID, Outcome) (Result, error) {
				return Result{}, errors.New("private-error-payload")
			}), RetryQueueConfig{Capacity: 1})
			enqueueRetry(t, q, uuid.New(), OutcomeUnknown)
			_ = q.Enqueue(context.Background(), uuid.New(), Outcome("private-outcome-payload"))
			_ = q.Enqueue(context.Background(), uuid.New(), OutcomeUnknown)
			cancel, done := runRetries(t, q)
			defer stopRetries(t, cancel, done)
			time.Sleep(2 * time.Second)
			synctest.Wait()
			stopRetries(t, cancel, done)
		})
		got := logs.String()
		for _, want := range []string{"enqueue refused", "recording failed", "dropped at shutdown"} {
			if !strings.Contains(got, want) {
				t.Fatalf("missing log %s: %s", want, got)
			}
		}
		for _, forbidden := range []string{"private-error-payload", "private-outcome-payload"} {
			if strings.Contains(got, forbidden) {
				t.Fatal("payload leaked into logs")
			}
		}
	})
}

// @ac AC-52
func TestSettlementQueue_WrappedConflictIsTerminal(t *testing.T) {
	t.Run("system-credential-protection/AC-52", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			calls := 0
			q := retryQueue(t, settlementFunc(func(context.Context, uuid.UUID, Outcome) (Result, error) {
				calls++
				return Result{}, fmt.Errorf("record refused: %w", ErrOutcomeConflict)
			}), RetryQueueConfig{})
			enqueueRetry(t, q, uuid.New(), OutcomeVerified)
			cancel, done := runRetries(t, q)
			defer stopRetries(t, cancel, done)
			time.Sleep(time.Hour)
			synctest.Wait()
			stopRetries(t, cancel, done)
			if calls != 1 || q.Status().Pending != 0 || q.Status().Conflicts != 1 || q.Status().Dropped != 0 {
				t.Fatalf("calls=%d status=%+v", calls, q.Status())
			}
		})
	})
}

// @ac AC-51
func TestSettlementQueue_ConfiguredShutdownBudget(t *testing.T) {
	t.Run("system-credential-protection/AC-51", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			q := retryQueue(t, settlementFunc(func(ctx context.Context, _ uuid.UUID, _ Outcome) (Result, error) {
				<-ctx.Done()
				return Result{}, ctx.Err()
			}), RetryQueueConfig{ShutdownTimeout: 3 * time.Second, AttemptTimeout: time.Minute})
			enqueueRetry(t, q, uuid.New(), OutcomeUnknown)
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			start := time.Now()
			if err := q.Run(ctx); err != nil {
				t.Fatal(err)
			}
			if time.Since(start) != 3*time.Second || q.Status().Dropped != 1 {
				t.Fatalf("elapsed=%s status=%+v", time.Since(start), q.Status())
			}
		})
	})
}
