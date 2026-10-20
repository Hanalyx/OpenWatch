package credprotect

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"math/big"
	"sync"
	"time"

	"github.com/google/uuid"
)

var (
	ErrRetryQueueFull    = errors.New("credprotect: settlement retry queue is full")
	ErrRetryQueueStopped = errors.New("credprotect: settlement retry queue is stopping or stopped")
	ErrRetryQueueStarted = errors.New("credprotect: settlement retry queue already started")
)

// SettlementRecorder exposes only recording. A queue cannot execute SSH or sudo.
// Implementations must honor context cancellation, as Store.Settle does.
type SettlementRecorder interface {
	Settle(context.Context, uuid.UUID, Outcome) (Result, error)
}

// RetryQueueConfig bounds memory, each recording call and graceful shutdown.
// Zero fields select defaults: 1,024 submissions, 5 s per call and 10 s to stop.
type RetryQueueConfig struct {
	Capacity        int
	AttemptTimeout  time.Duration
	ShutdownTimeout time.Duration
}

// RetryQueueStatus reports process-local recording failures, including rejected
// enqueues. Counters are cumulative; Pending includes any call in progress.
// This is queue health, not account protection state or a completion record.
type RetryQueueStatus struct {
	Capacity          int
	Pending           int
	RecordingFailures uint64
	EnqueueFailures   uint64
	Conflicts         uint64
	Dropped           uint64
	Stopping          bool
	Stopped           bool
}

type settlementRetry struct {
	outcome Outcome
	next    time.Time
	delay   time.Duration
}

// SettlementQueue retains only submission IDs, observed outcomes and scheduling
// metadata in memory. It has no journal. Create one queue per process and run it
// once. A restart starts empty; unresolved attempts still need existing proofs.
// Consumer wiring is separate from this component.
type SettlementQueue struct {
	mu       sync.Mutex
	recorder SettlementRecorder
	config   RetryQueueConfig
	entries  map[uuid.UUID]*settlementRetry
	wake     chan struct{}
	started  bool
	status   RetryQueueStatus
}

// NewSettlementQueue creates an idle queue. Run owns its lifetime.
func NewSettlementQueue(recorder SettlementRecorder, config RetryQueueConfig) (*SettlementQueue, error) {
	if recorder == nil || config.Capacity < 0 || config.AttemptTimeout < 0 || config.ShutdownTimeout < 0 {
		return nil, ErrInvalid
	}
	if config.Capacity == 0 {
		config.Capacity = 1024
	}
	if config.AttemptTimeout == 0 {
		config.AttemptTimeout = 5 * time.Second
	}
	if config.ShutdownTimeout == 0 {
		config.ShutdownTimeout = 10 * time.Second
	}
	return &SettlementQueue{recorder: recorder, config: config,
		entries: make(map[uuid.UUID]*settlementRetry), wake: make(chan struct{}, 1),
		status: RetryQueueStatus{Capacity: config.Capacity}}, nil
}

// Enqueue retains a failed settlement for replay. The caller must still return
// its original recording failure (SSH's ErrNotRecorded), even on enqueue success.
// Enqueue never settles, releases a slot or changes database protection state.
// Duplicate IDs keep their first outcome and schedule, including during a call.
func (q *SettlementQueue) Enqueue(ctx context.Context, id uuid.UUID, outcome Outcome) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.status.RecordingFailures++
	var err error
	switch {
	case id == uuid.Nil || !outcome.valid():
		err = ErrInvalid
	case q.status.Stopping || q.status.Stopped:
		err = ErrRetryQueueStopped
	default:
		if entry, ok := q.entries[id]; ok {
			if entry.outcome == outcome {
				return nil
			}
			q.status.Conflicts++
			err = ErrOutcomeConflict
		} else if len(q.entries) >= q.config.Capacity {
			err = ErrRetryQueueFull
		}
	}
	if err != nil {
		q.status.EnqueueFailures++
		// Do not log an arbitrary outcome string or a database error's contents.
		slog.WarnContext(ctx, "settlement retry enqueue refused", "submission", id, "reason", err.Error())
		return err
	}
	q.entries[id] = &settlementRetry{outcome: outcome, delay: time.Second, next: time.Now().Add(retryJitter(time.Second))}
	select {
	case q.wake <- struct{}{}:
	default:
	}
	return nil
}

// Status returns a consistent snapshot without retaining submission details.
func (q *SettlementQueue) Status() RetryQueueStatus {
	q.mu.Lock()
	defer q.mu.Unlock()
	status := q.status
	status.Pending = len(q.entries)
	return status
}

// Run retries Settle serially until ctx is canceled. It then refuses enqueues
// and gives remaining entries one final call within the shutdown time budget.
// Calls honor the shorter of their own timeout and that budget. Remaining
// failures are dropped and logged. Run returns after shutdown, with status kept
// for inspection. Running the same queue again is refused.
func (q *SettlementQueue) Run(ctx context.Context) error {
	q.mu.Lock()
	if q.started {
		q.mu.Unlock()
		return ErrRetryQueueStarted
	}
	q.started = true
	q.mu.Unlock()
	for ctx.Err() == nil {
		id, entry := q.next()
		var timer *time.Timer
		var ready <-chan time.Time
		if entry != nil {
			timer = time.NewTimer(time.Until(entry.next))
			ready = timer.C
		}
		select {
		case <-ctx.Done():
		case <-q.wake:
		case <-ready:
			if ctx.Err() == nil {
				err := q.attempt(ctx, id, entry.outcome)
				q.finish(ctx, id, err, false)
			}
		}
		if timer != nil {
			timer.Stop()
		}
	}
	q.shutdown(context.WithoutCancel(ctx))
	return nil
}

func (q *SettlementQueue) next() (uuid.UUID, *settlementRetry) {
	q.mu.Lock()
	defer q.mu.Unlock()
	var id uuid.UUID
	var entry *settlementRetry
	for candidate, e := range q.entries {
		if entry == nil || e.next.Before(entry.next) {
			id, entry = candidate, e
		}
	}
	return id, entry
}

func (q *SettlementQueue) attempt(ctx context.Context, id uuid.UUID, outcome Outcome) error {
	call, cancel := context.WithTimeout(ctx, q.config.AttemptTimeout)
	defer cancel()
	_, err := q.recorder.Settle(call, id, outcome)
	return err
}

func (q *SettlementQueue) finish(ctx context.Context, id uuid.UUID, err error, final bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	entry := q.entries[id]
	switch {
	case err == nil:
		delete(q.entries, id)
	case errors.Is(err, ErrOutcomeConflict):
		q.status.RecordingFailures++
		q.status.Conflicts++
		delete(q.entries, id)
		slog.WarnContext(ctx, "settlement retry outcome conflict dropped", "submission", id)
	case final:
		q.status.RecordingFailures++
		q.status.Dropped++
		delete(q.entries, id)
		slog.WarnContext(ctx, "settlement retry dropped at shutdown", "submission", id)
	default:
		q.status.RecordingFailures++
		entry.delay = min(entry.delay*2, 5*time.Minute)
		entry.next = time.Now().Add(retryJitter(entry.delay))
		slog.WarnContext(ctx, "settlement retry recording failed", "submission", id)
	}
}

func (q *SettlementQueue) shutdown(ctx context.Context) {
	q.mu.Lock()
	q.status.Stopping = true
	q.mu.Unlock()
	final, cancel := context.WithTimeout(ctx, q.config.ShutdownTimeout)
	defer cancel()
	for final.Err() == nil {
		id, entry := q.next()
		if entry == nil {
			break
		}
		q.finish(final, id, q.attempt(final, id, entry.outcome), true)
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	for id := range q.entries {
		q.status.Dropped++
		delete(q.entries, id)
		slog.WarnContext(ctx, "settlement retry dropped after shutdown budget", "submission", id)
	}
	q.status.Stopped = true
}

// retryJitter uses 80% to 100% of the 1 s doubling ladder, capped at 5 min.
// Randomness only spreads load. Failure to obtain it keeps the full delay.
func retryJitter(base time.Duration) time.Duration {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(base/5)+1))
	if err != nil {
		return base
	}
	return base - time.Duration(n.Int64())
}
