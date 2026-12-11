package worker

import (
	"context"
	"sync"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/queue"
)

// ReadSupervisor links detached scan and mutation scopes to one shared drain.
// The runner must stop and join its dequeue producers before calling Join.
type ReadSupervisor struct {
	mu                 sync.Mutex
	changed            *sync.Cond
	scopes             map[queue.Lease]*JobReadScope
	dequeue            context.Context
	cancelDequeue      context.CancelFunc
	stop, joined       chan struct{}
	stopOnce, joinOnce sync.Once
	watchers           sync.WaitGroup
	stopping, closed   bool
	drain              time.Duration
	drainUntil         time.Time
}

// JobReadScope owns one original read budget and its cancel function.
type JobReadScope struct {
	ctx            context.Context
	owner          *ReadSupervisor
	lease          queue.Lease
	budget         *credprotect.ReadBudget
	mutationBudget *credprotect.MutationBudget
	cancel         context.CancelFunc
	once           sync.Once
}

// NewReadSupervisor starts a watcher independent of the blocking claim loop.
func NewReadSupervisor(parent context.Context, drain time.Duration) (*ReadSupervisor, error) {
	if parent == nil || drain <= 0 {
		return nil, credprotect.ErrInvalid
	}
	dequeue, cancel := context.WithCancel(parent)
	s := &ReadSupervisor{drain: drain, scopes: make(map[queue.Lease]*JobReadScope), dequeue: dequeue, cancelDequeue: cancel, stop: make(chan struct{}), joined: make(chan struct{})}
	s.changed = sync.NewCond(&s.mu)
	s.watchers.Add(1)
	go func() {
		defer s.watchers.Done()
		select {
		case <-parent.Done():
			s.StopClaims()
		case <-s.stop:
		case <-s.joined:
			return
		}
		s.drainScopes()
	}()
	return s, nil
}

// DequeueContext cancels new claims without inheriting its values into jobs.
func (s *ReadSupervisor) DequeueContext() context.Context { return s.dequeue }

// Claim registers a dequeued job before parsing, host-lock wait or capture.
// A claim racing Stop is record-only. It cannot gain a fresh work window.
func (s *ReadSupervisor) Claim(jobCtx context.Context, job *queue.Job, ceiling time.Duration) (*JobReadScope, error) {
	return s.claim(jobCtx, job, ceiling, false)
}

// ClaimMutation registers before parsing and uses the same absolute drain cutoff.
func (s *ReadSupervisor) ClaimMutation(jobCtx context.Context, job *queue.Job, ceiling time.Duration) (*JobReadScope, error) {
	return s.claim(jobCtx, job, ceiling, true)
}
func (s *ReadSupervisor) claim(jobCtx context.Context, job *queue.Job, ceiling time.Duration, mutation bool) (*JobReadScope, error) {
	if s == nil || jobCtx == nil || job == nil || (!mutation && job.JobType != ScanJobType || mutation && job.JobType != RemediationJobType) || !job.Lease().Valid() {
		return nil, credprotect.ErrInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.scopes[job.Lease()] != nil {
		return nil, credprotect.ErrInvalid
	}
	ctx, cancel := context.WithCancel(jobCtx)
	if s.stopping || s.dequeue.Err() != nil {
		cancel()
	}
	var budget *credprotect.ReadBudget
	var mutationBudget *credprotect.MutationBudget
	var err error
	if mutation {
		mutationBudget, err = credprotect.NewMutationBudget(ctx, ceiling)
	} else {
		budget, err = credprotect.NewReadBudget(ctx, ceiling)
	}
	if err != nil {
		cancel()
		return nil, err
	}
	scope := &JobReadScope{ctx: ctx, owner: s, lease: job.Lease(), budget: budget, mutationBudget: mutationBudget, cancel: cancel}
	s.scopes[scope.lease] = scope
	return scope, nil
}

// StopClaims cancels dequeue and starts the drain clock once.
func (s *ReadSupervisor) StopClaims() {
	if s == nil {
		return
	}
	s.stopOnce.Do(func() {
		s.mu.Lock()
		s.stopping = true
		s.drainUntil = time.Now().Add(s.drain)
		s.cancelDequeue()
		close(s.stop)
		s.mu.Unlock()
	})
}

// Join waits for recording/Done and the watcher. Call only after dequeue
// producers have joined, so an unregistered late claim cannot outlive it.
func (s *ReadSupervisor) Join() {
	if s == nil {
		return
	}
	s.StopClaims()
	s.mu.Lock()
	for len(s.scopes) > 0 {
		s.changed.Wait()
	}
	s.closed = true
	s.joinOnce.Do(func() { close(s.joined) })
	s.mu.Unlock()
	s.watchers.Wait()
}

// Budget returns the original pointer; callers cannot renew it through Begin.
func (s *JobReadScope) Budget() *credprotect.ReadBudget {
	if s == nil {
		return nil
	}
	return s.budget
}

// Done releases timers only after owned transport and final recording joined.
func (s *JobReadScope) Done() {
	if s == nil {
		return
	}
	s.once.Do(func() {
		if s.budget != nil {
			s.budget.Close()
		}
		if s.mutationBudget != nil {
			s.mutationBudget.Close()
		}
		s.cancel()
		s.owner.mu.Lock()
		delete(s.owner.scopes, s.lease)
		s.owner.changed.Broadcast()
		s.owner.mu.Unlock()
	})
}

// drainScopes uses StopClaims' absolute cutoff, including watcher scheduling.
func (s *ReadSupervisor) drainScopes() {
	s.mu.Lock()
	deadline := s.drainUntil
	s.mu.Unlock()
	timer := time.NewTimer(max(time.Duration(0), time.Until(deadline)))
	defer timer.Stop()
	select {
	case <-s.joined:
		return
	case <-timer.C:
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, scope := range s.scopes {
			scope.cancel()
		}
	}
}

// MutationBudget returns only the original mutation pointer, never a read window.
func (s *JobReadScope) MutationBudget() *credprotect.MutationBudget {
	if s == nil {
		return nil
	}
	return s.mutationBudget
}
