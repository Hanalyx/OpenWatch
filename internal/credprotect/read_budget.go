package credprotect

import (
	"context"
	"sync"
	"time"
)

// ReadBudget owns a read's window and its cumulative recording allowance.
// It must be passed by pointer. Recording never grants new network work.
type ReadBudget struct {
	mu                                           sync.Mutex
	gate                                         chan struct{}
	now                                          func() time.Time
	parent                                       context.Context
	work                                         context.Context
	window                                       AdmissionWindow
	start, end, workEnd, final                   time.Time
	used                                         time.Duration
	finished, closed, banner                     bool
	cancelWork, cancelOperation, cancelRecording context.CancelFunc
	recording                                    context.Context
	stopParent, stopWork                         func() bool
	recordTimer                                  *time.Timer
}

// NewReadBudget leaves a single recording reserve within the total ceiling.
func NewReadBudget(ctx context.Context, ceiling time.Duration) (*ReadBudget, error) {
	return newReadBudget(ctx, ceiling, time.Now, false)
}

// NewBannerBudget bounds the existing network action plus one recording tail.
// Its Window always refuses credential-bearing work.
func NewBannerBudget(ctx context.Context, network time.Duration) (*ReadBudget, error) {
	if network <= 0 {
		return nil, ErrInvalid
	}
	return newReadBudget(ctx, network+RecordingReserve, time.Now, true)
}
func newReadBudget(ctx context.Context, ceiling time.Duration, now func() time.Time, banner bool) (*ReadBudget, error) {
	if ctx == nil || ceiling <= 0 || now == nil {
		return nil, ErrInvalid
	}
	start := now()
	end := start.Add(ceiling)
	if d, ok := ctx.Deadline(); ok && d.Before(end) {
		end = d
	}
	op, cancelOp := context.WithDeadline(ctx, end)
	workEnd := end.Add(-RecordingReserve)
	if banner {
		workEnd = start.Add(ceiling - RecordingReserve)
		if end.Before(workEnd) {
			workEnd = end
		}
	}
	work, cancelWork := context.WithDeadline(op, workEnd)
	record, cancelRecord := context.WithDeadline(context.WithoutCancel(ctx), end)
	b := &ReadBudget{gate: make(chan struct{}, 1), now: now, start: start, parent: ctx, work: work, end: end, workEnd: workEnd, banner: banner, cancelWork: cancelWork, cancelOperation: cancelOp, cancelRecording: cancelRecord, recording: record}
	b.gate <- struct{}{}
	admit := start.Add(readAdmissionLimit)
	if workEnd.Before(admit) {
		admit = workEnd
	}
	b.window = newAdmissionWindow(op, admit, workEnd, now)
	b.stopParent = context.AfterFunc(ctx, b.FinishWork)
	// Let the work context publish its deadline before closing admission.
	// An independent timer could win and turn expiry into cancellation.
	b.stopWork = context.AfterFunc(work, b.FinishWork)
	return b, nil
}

// WorkContext is canceled before final recording, including on caller cancel.
func (b *ReadBudget) WorkContext() context.Context {
	if b == nil {
		return nil
	}
	return b.work
}

// Window returns the original window, never a new allowance.
func (b *ReadBudget) Window() (AdmissionWindow, error) {
	if b == nil {
		return AdmissionWindow{}, ErrInvalid
	}
	if err := b.parent.Err(); err != nil {
		b.FinishWork()
		return AdmissionWindow{}, err
	}
	b.mu.Lock()
	done := b.finished || b.closed
	banner := b.banner
	b.mu.Unlock()
	if banner {
		return AdmissionWindow{}, ErrInvalid
	}
	if done || !b.now().Before(b.window.value.admitBefore) {
		return AdmissionWindow{}, admissionExpired()
	}
	if err := b.window.CheckStart(b.parent); err != nil {
		return AdmissionWindow{}, err
	}
	return b.window, nil
}

// FinishWork latches one final deadline. Further calls cannot extend it.
func (b *ReadBudget) FinishWork() {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.finished || b.closed {
		return
	}
	b.finished = true
	b.cancelWork()
	b.cancelOperation()
	left := max(time.Duration(0), RecordingReserve-b.used)
	b.final = b.now().Add(left)
	if b.end.Before(b.final) {
		b.final = b.end
	}
	b.recordTimer = time.AfterFunc(max(time.Duration(0), b.final.Sub(b.now())), b.cancelRecording)
}

// Record charges waiting and callback time to the shared ledger. The callback
// must obey its context; only persistence and settlement may run here.
func (b *ReadBudget) Record(fn func(context.Context) error) error {
	if b == nil || fn == nil {
		return ErrInvalid
	}
	if b.parent.Err() != nil || !b.now().Before(b.workEnd) {
		b.FinishWork()
	}
	start := b.now()
	b.mu.Lock()
	left := RecordingReserve - b.used
	closed := b.closed
	b.mu.Unlock()
	if left <= 0 || closed {
		return context.DeadlineExceeded
	}
	wait, stop := context.WithTimeout(b.recording, left)
	defer stop()
	select {
	case <-wait.Done():
		return wait.Err()
	case <-b.gate:
	}
	defer func() { b.gate <- struct{}{} }()
	b.mu.Lock()
	b.used += max(time.Duration(0), b.now().Sub(start))
	left = RecordingReserve - b.used
	if b.closed || left <= 0 || b.recording.Err() != nil {
		b.mu.Unlock()
		return context.DeadlineExceeded
	}
	b.mu.Unlock()
	record, cancel := context.WithTimeout(b.recording, left)
	defer cancel()
	began := b.now()
	defer func() { b.mu.Lock(); b.used += max(time.Duration(0), b.now().Sub(began)); b.mu.Unlock() }()
	err := fn(record)
	if err == nil && record.Err() != nil {
		return record.Err()
	}
	return err
}

// Close releases timers after the coordinator has joined its work and saves.
func (b *ReadBudget) Close() {
	if b == nil {
		return
	}
	b.FinishWork()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	b.closed = true
	b.cancelWork()
	b.cancelOperation()
	b.cancelRecording()
	if b.stopParent != nil {
		b.stopParent()
	}
	if b.stopWork != nil {
		b.stopWork()
	}
	if b.recordTimer != nil {
		b.recordTimer.Stop()
	}
}

// ReadBounds is original timing metadata, not an admission capability.
type ReadBounds struct{ Start, Admission, Work, End time.Time }

// Bounds returns the same original deadlines after FinishWork or Close.
func (b *ReadBudget) Bounds() ReadBounds {
	if b == nil {
		return ReadBounds{}
	}
	return ReadBounds{Start: b.start, Admission: b.window.value.admitBefore, Work: b.workEnd, End: b.end}
}
