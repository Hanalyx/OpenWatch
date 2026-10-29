package credprotect

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"reflect"
	"sync"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect/fingerprint"
	"github.com/google/uuid"
)

const maintenanceInterval = 30 * time.Second

// ErrProcessUnavailable refuses new protected work without changing the
// store's ability to record outcomes and proofs.
var ErrProcessUnavailable = errors.New("credprotect: process admission is unavailable")

// ProcessAdmission supplies one process's trusted constructor dependencies.
// Store operations still decide account admission under database locks.
type ProcessAdmission struct {
	Store    *Store
	Owner    Owner
	Keyrings *Process
	Retry    *SettlementQueue
}

// ProcessStatus reports lifecycle health, never account admission or proof.
// StartupFailure is a fixed category, without database errors or key material.
type ProcessStatus struct {
	Available, Stopped bool
	StartupFailure     string
	Batches, Failures  uint64
	LastSweep          SweepProgress
	Retry              RetryQueueStatus
}

// Process owns startup material, maintenance and final recording. Cancel its
// parent to stop new admission; call Close after consumers finish and before
// closing the database pool. A failed startup still needs Close.
type Process struct {
	store                                       *Store
	owner                                       Owner
	ring                                        fingerprint.Keyring
	queue                                       *SettlementQueue
	bootErr                                     error
	ctx                                         context.Context
	cancel                                      context.CancelFunc
	queueCancel                                 context.CancelFunc
	maintenanceDone, queueDone, closing, closed chan struct{}
	closeOnce                                   sync.Once
	mu                                          sync.Mutex
	status                                      ProcessStatus
}

func nilProcessDependency(v any) bool {
	if v == nil {
		return true
	}
	r := reflect.ValueOf(v)
	switch r.Kind() {
	case reflect.Pointer, reflect.Interface:
		return r.IsNil()
	}
	return false
}

// StartProcess loads or safely initializes keys and registers one owner.
// Initialization failure returns a diagnostic/recovery process AND an error;
// the caller keeps health/status available but cannot obtain admission.
// Only invalid dependencies return a nil process (spec C-42).
func StartProcess(ctx context.Context, db TxBeginner, wrapper fingerprint.Wrapper) (*Process, error) {
	if ctx == nil || nilProcessDependency(db) || nilProcessDependency(wrapper) {
		return nil, ErrInvalid
	}
	return startProcess(ctx, New(db), wrapper, nil)
}

func startProcess(ctx context.Context, store *Store, wrapper fingerprint.Wrapper, ticks <-chan time.Time) (*Process, error) {
	runCtx, cancel := context.WithCancel(ctx)
	queueCtx, queueCancel := context.WithCancel(context.WithoutCancel(ctx))
	queue, err := NewSettlementQueue(store, RetryQueueConfig{})
	if err != nil {
		cancel()
		queueCancel()
		return nil, err
	}
	p := &Process{store: store, queue: queue, ctx: runCtx, cancel: cancel, queueCancel: queueCancel,
		maintenanceDone: make(chan struct{}), queueDone: make(chan struct{}), closing: make(chan struct{}), closed: make(chan struct{})}
	setup, stopSetup := context.WithTimeout(runCtx, 10*time.Second)
	ring, ringErr := fingerprint.Load(setup, store.db, wrapper, time.Now())
	owner, ownerErr := store.RegisterOwner(setup)
	stopSetup()
	p.ring, p.owner = ring, owner
	p.bootErr = errors.Join(ringErr, ownerErr)
	if p.bootErr != nil {
		p.status.StartupFailure = "initialization_unavailable"
	}
	go func() {
		defer close(p.queueDone)
		// The process creates and starts this queue exactly once.
		_ = queue.Run(queueCtx)
	}()
	go func() {
		defer close(p.maintenanceDone)
		if ticks == nil {
			ticker := time.NewTicker(maintenanceInterval)
			defer ticker.Stop()
			ticks = ticker.C
		}
		p.maintain(runCtx, ticks)
	}()
	return p, p.bootErr
}

func (p *Process) maintain(ctx context.Context, ticks <-chan time.Time) {
	var cursor uuid.UUID
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-ticks:
			if !ok || ctx.Err() != nil {
				return
			}
		}
		progress, err := p.store.SweepBatch(ctx, cursor)
		cursor = progress.After
		p.mu.Lock()
		p.status.Batches++
		p.status.LastSweep = progress
		if err != nil {
			p.status.Failures++
		}
		p.mu.Unlock()
		if err != nil && ctx.Err() == nil {
			slog.WarnContext(ctx, "credential protection maintenance incomplete", "examined", progress.Examined)
		}
	}
}

func (p *Process) admissionError() error {
	if p == nil {
		return ErrProcessUnavailable
	}
	if err := p.ctx.Err(); err != nil {
		return errors.Join(ErrProcessUnavailable, err)
	}
	if p.bootErr != nil {
		return errors.Join(ErrProcessUnavailable, p.bootErr)
	}
	return nil
}

// Admission returns dependencies only while this process accepts new work.
func (p *Process) Admission() (ProcessAdmission, error) {
	if err := p.admissionError(); err != nil {
		return ProcessAdmission{}, err
	}
	return ProcessAdmission{Store: p.store, Owner: p.owner, Keyrings: p, Retry: p.queue}, nil
}

// Current returns the boot snapshot without database work. Existing jobs may
// use it during graceful drain under their original context and deadline.
// Close ends that drain. Admission and fences still validate retained state.
func (p *Process) Current(ctx context.Context) (fingerprint.Keyring, error) {
	if err := ctx.Err(); err != nil {
		return fingerprint.Keyring{}, err
	}
	if p == nil {
		return fingerprint.Keyring{}, ErrProcessUnavailable
	}
	if p.bootErr != nil {
		return fingerprint.Keyring{}, errors.Join(ErrProcessUnavailable, p.bootErr)
	}
	select {
	case <-p.closing:
		return fingerprint.Keyring{}, ErrProcessUnavailable
	default:
	}
	return p.ring, nil
}

// Status stays available when admission or maintenance is unavailable.
func (p *Process) Status() ProcessStatus {
	p.mu.Lock()
	status := p.status
	p.mu.Unlock()
	status.Available = p.admissionError() == nil
	status.Retry = p.queue.Status()
	select {
	case <-p.closed:
		status.Stopped = true
	default:
	}
	return status
}

// Close joins maintenance, then the queue's bounded final recording pass.
// The caller must stop consumers before Close and keep their pool open.
func (p *Process) Close() {
	p.closeOnce.Do(func() {
		close(p.closing)
		p.cancel()
		<-p.maintenanceDone
		p.queueCancel()
		<-p.queueDone
		close(p.closed)
	})
}

func (*Process) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "credential protection process")
}

// Observations returns the process's stable observation authority. It remains
// available for credential-free capture and final recording when admission is
// unavailable. This accessor does not load keys, register an owner or admit work.
func (p *Process) Observations() *Store {
	if p == nil {
		return nil
	}
	return p.store
}
