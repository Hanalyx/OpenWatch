package worker

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/Hanalyx/openwatch/internal/queue"
)

// Supporting R3 ownership tests. Actual dedicated and serve runner tests are
// still required before system-worker-subcommand/AC-23 is satisfied.
func TestReadSupervisorDetachedScope(t *testing.T) {
	pool := dbtest.FreshPool(t)
	enqueue := correlation.Set(context.Background(), "job-correlation")
	if _, err := queue.Enqueue(enqueue, pool, "scan", map[string]string{"fixture": "supervisor"}); err != nil {
		t.Fatal(err)
	}
	parent, cancel := context.WithCancel(correlation.Set(context.Background(), "loop-correlation"))
	defer cancel()
	supervisor, err := NewReadSupervisor(parent, 30*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	job, jobCtx, err := queue.Dequeue(supervisor.DequeueContext(), pool)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := supervisor.Claim(jobCtx, job, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	value, _ := correlation.From(scope.Budget().WorkContext())
	if value != "job-correlation" {
		t.Fatalf("wrong correlation %q", value)
	}
	cancel()
	if jobCtx.Err() != nil {
		t.Fatal("dequeue no longer returns a detached context")
	}
	select {
	case <-scope.Budget().WorkContext().Done():
	case <-time.After(time.Second):
		t.Fatal("supervisor did not cancel work after drain")
	}
	if !errors.Is(scope.Budget().WorkContext().Err(), context.Canceled) {
		t.Fatal("lost cancel identity")
	}
	joined := make(chan struct{})
	go func() { supervisor.Join(); close(joined) }()
	select {
	case <-joined:
		t.Fatal("joined before final recording and Done")
	default:
	}
	if err = scope.Budget().Record(func(ctx context.Context) error { return ctx.Err() }); err != nil {
		t.Fatalf("shutdown discarded recording allowance: %v", err)
	}
	scope.Done()
	scope.Done()
	select {
	case <-joined:
	case <-time.After(time.Second):
		t.Fatal("supervisor did not join")
	}
	if _, err = supervisor.Claim(jobCtx, job, time.Minute); err == nil {
		t.Fatal("scope admitted after producers joined")
	}
}

func TestReadSupervisorLateClaim(t *testing.T) {
	pool := dbtest.FreshPool(t)
	ctx := correlation.Set(context.Background(), "late-job")
	if _, err := queue.Enqueue(ctx, pool, "scan", nil); err != nil {
		t.Fatal(err)
	}
	job, jobCtx, err := queue.Dequeue(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	supervisor, err := NewReadSupervisor(context.Background(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	supervisor.StopClaims()
	supervisor.StopClaims()
	scope, err := supervisor.Claim(jobCtx, job, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if scope.Budget().WorkContext().Err() == nil {
		t.Fatal("late claim gained work authority")
	}
	if err = scope.Budget().Record(func(ctx context.Context) error { return ctx.Err() }); err != nil {
		t.Fatal(err)
	}
	scope.Done()
	supervisor.Join()
}

func TestReadSupervisorCanceledParentLateClaim(t *testing.T) {
	pool := dbtest.FreshPool(t)
	ctx := correlation.Set(context.Background(), "already-stopped")
	if _, err := queue.Enqueue(ctx, pool, "scan", nil); err != nil {
		t.Fatal(err)
	}
	job, jobCtx, err := queue.Dequeue(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		parent, cancel := context.WithCancel(context.Background())
		cancel()
		supervisor, err := NewReadSupervisor(parent, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		scope, err := supervisor.Claim(jobCtx, job, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		live := scope.Budget().WorkContext().Err() == nil
		scope.Done()
		supervisor.Join()
		if live {
			t.Fatal("claim after parent stop retained work authority before watcher ran")
		}
	}
}

func TestReadSupervisorDelayedWatcherDoesNotRenewDrain(t *testing.T) {
	// Model an independently scheduled watcher that first runs after the cutoff.
	// Stop owns the deadline; scheduler delay is not additional work allowance.
	dequeue, cancel := context.WithCancel(context.Background())
	work, stopWork := context.WithCancel(context.Background())
	defer stopWork()
	s := &ReadSupervisor{dequeue: dequeue, cancelDequeue: cancel, stop: make(chan struct{}), joined: make(chan struct{}), scopes: make(map[queue.Lease]*JobReadScope), drain: 100 * time.Millisecond}
	s.scopes[queue.Lease{}] = &JobReadScope{cancel: stopWork}
	before := time.Now()
	s.StopClaims()
	if s.drainUntil.Before(before) || s.drainUntil.After(time.Now().Add(100*time.Millisecond)) {
		t.Fatal("stop did not own a fixed deadline")
	}
	fixed := s.drainUntil
	time.Sleep(150 * time.Millisecond)
	s.StopClaims()
	if s.drainUntil != fixed {
		t.Fatal("repeated stop renewed drain")
	}
	done := make(chan struct{})
	go func() { s.drainScopes(); close(done) }()
	select {
	case <-work.Done():
	case <-time.After(50 * time.Millisecond):
		t.Fatal("delayed watcher started a fresh drain allowance")
	}
	<-done
}
