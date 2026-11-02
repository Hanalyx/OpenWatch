package credprotect

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"
)

// RecordingReserve is the existing transport settlement budget.
const RecordingReserve = 10 * time.Second
const readAdmissionLimit = 30 * time.Second

// ErrAdmissionWindowExpired refuses new work after its admission deadline.
var ErrAdmissionWindowExpired = errors.New("credprotect: admission window expired")

type admissionState struct {
	// observe is a private clock/timer seam; normal windows leave it nil.
	observe                 func(time.Time, context.CancelFunc) func()
	parent                  context.Context
	admitBefore, workBefore time.Time
	now                     func() time.Time
}

// AdmissionWindow pins one call's admission bound and original cancellation.
// It grants no reservation and cannot be created through serialization.
type AdmissionWindow struct{ value *admissionState }

func newAdmissionWindow(parent context.Context, admit, work time.Time, now func() time.Time) AdmissionWindow {
	return AdmissionWindow{value: &admissionState{parent: parent, admitBefore: admit, workBefore: work, now: now}}
}

// NewReadWindow caps admission at 30 seconds, leaving the recording reserve
// before a finite parent deadline. Execution has its own reviewed timeout.
func NewReadWindow(ctx context.Context) (AdmissionWindow, error) {
	if ctx == nil {
		return AdmissionWindow{}, ErrInvalid
	}
	now := time.Now()
	admit := now.Add(readAdmissionLimit)
	var work time.Time
	if end, ok := ctx.Deadline(); ok {
		work = end.Add(-RecordingReserve)
		if work.Before(admit) {
			admit = work
		}
	}
	w := newAdmissionWindow(ctx, admit, work, time.Now)
	if e := w.CheckStart(ctx); e != nil {
		return AdmissionWindow{}, e
	}
	return w, nil
}

// NewMutationWindow uses the finite operation deadline, narrowed by its caller.
// It never supplies a new operation lifetime or extends an incoming deadline.
func NewMutationWindow(ctx context.Context, deadline time.Time) (AdmissionWindow, error) {
	if ctx == nil || deadline.IsZero() {
		return AdmissionWindow{}, ErrInvalid
	}
	if end, ok := ctx.Deadline(); ok && end.Before(deadline) {
		deadline = end
	}
	work := deadline.Add(-RecordingReserve)
	w := newAdmissionWindow(ctx, work, work, time.Now)
	if e := w.CheckStart(ctx); e != nil {
		return AdmissionWindow{}, e
	}
	return w, nil
}
func (w AdmissionWindow) valid() bool {
	return w.value != nil && w.value.parent != nil && w.value.now != nil && !w.value.admitBefore.IsZero()
}
func (w AdmissionWindow) checkParent(ctx context.Context) error {
	if !w.valid() || ctx == nil {
		return ErrInvalid
	}
	if e := w.value.parent.Err(); e != nil {
		return e
	}
	return ctx.Err()
}
func admissionExpired() error {
	return errors.Join(ErrAdmissionWindowExpired, context.DeadlineExceeded)
}

// CheckStart is the final local start check, never an admission grant.
// A committed reservation remains owned even when this check refuses.
func (w AdmissionWindow) CheckStart(ctx context.Context) error {
	if e := w.checkParent(ctx); e != nil {
		return e
	}
	now := w.value.now()
	if !now.Before(w.value.admitBefore) || !w.value.workBefore.IsZero() && !now.Before(w.value.workBefore) {
		return admissionExpired()
	}
	return nil
}
func (w AdmissionWindow) context(ctx context.Context, end time.Time) (context.Context, context.CancelFunc, error) {
	if e := w.checkParent(ctx); e != nil {
		return nil, func() {}, e
	}
	remaining := time.Duration(0)
	if !end.IsZero() {
		remaining = end.Sub(w.value.now())
		if remaining <= 0 {
			return nil, func() {}, admissionExpired()
		}
	}
	base, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(w.value.parent, cancel)
	if end.IsZero() {
		return base, func() { stop(); cancel() }, nil
	}
	bounded, timeoutCancel := context.WithTimeout(base, remaining)
	unobserve := func() {}
	if w.value.observe != nil {
		unobserve = w.value.observe(end, timeoutCancel)
	}
	return bounded, func() { unobserve(); stop(); timeoutCancel(); cancel() }, nil
}

// AdmissionContext includes only the admission phase's timer and both callers.
func (w AdmissionWindow) AdmissionContext(ctx context.Context) (context.Context, context.CancelFunc, error) {
	if e := w.CheckStart(ctx); e != nil {
		return nil, func() {}, e
	}
	return w.context(ctx, w.value.admitBefore)
}

// WorkContext excludes the admission-only timer. Started work still obeys
// original and shorter caller cancellation and its remaining operation bound.
func (w AdmissionWindow) WorkContext(ctx context.Context) (context.Context, context.CancelFunc, error) {
	if !w.valid() {
		return nil, func() {}, ErrInvalid
	}
	return w.context(ctx, w.value.workBefore)
}
func (w AdmissionWindow) remaining() time.Duration { return w.value.admitBefore.Sub(w.value.now()) }

// Format hides process-local context state.
func (AdmissionWindow) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, "admission window") }

// MarshalJSON refuses to serialize a process-local admission window.
func (AdmissionWindow) MarshalJSON() ([]byte, error) { return nil, ErrInvalid }

// UnmarshalJSON clears the receiver and refuses a caller-created window.
func (w *AdmissionWindow) UnmarshalJSON([]byte) error { *w = AdmissionWindow{}; return ErrInvalid }

// contentionWindowExpired reports a local wait ending at its original bound.
// It is diagnostic only and cannot authorize reservation or transmission.
func (w AdmissionWindow) contentionWindowExpired(ctx context.Context) bool {
	if !w.valid() || ctx == nil || w.remaining() > 0 || w.value.parent.Err() != nil || errors.Is(ctx.Err(), context.Canceled) {
		return false
	}
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(w.value.admitBefore) {
		return false
	}
	return ctx.Err() == nil || errors.Is(ctx.Err(), context.DeadlineExceeded)
}
