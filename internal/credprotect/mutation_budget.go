package credprotect

import (
	"context"
	"sync"
	"time"
)

// MutationBudget shares the existing cumulative recording ledger and original end.
// It has separate pre-entry and command admission windows, neither renewable.
type MutationBudget struct {
	mu       sync.Mutex
	base     *ReadBudget
	command  AdmissionWindow
	accessed bool
}
type MutationBounds struct{ Start, PreEntry, Work, End time.Time }

func NewMutationBudget(ctx context.Context, ceiling time.Duration) (*MutationBudget, error) {
	return newMutationBudget(ctx, ceiling, time.Now)
}
func newMutationBudget(ctx context.Context, ceiling time.Duration, now func() time.Time) (*MutationBudget, error) {
	if ceiling <= RecordingReserve || ceiling > 5*time.Minute {
		return nil, ErrInvalid
	}
	b, err := newReadBudget(ctx, ceiling, now, false)
	if err != nil {
		return nil, err
	}
	// The stored parent ends at original End. Do not subtract the reserve again.
	command := newAdmissionWindow(b.window.value.parent, b.workEnd, b.workEnd, now)
	return &MutationBudget{base: b, command: command}, nil
}
func (b *MutationBudget) WorkContext() context.Context {
	if b == nil || b.base == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.accessed = true
	return b.base.WorkContext()
}
func (b *MutationBudget) PreEntryWindow() (AdmissionWindow, error) {
	if b == nil || b.base == nil {
		return AdmissionWindow{}, ErrInvalid
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.accessed = true
	return b.base.Window()
}
func (b *MutationBudget) CommandWindow() (AdmissionWindow, error) {
	if b == nil || b.base == nil {
		return AdmissionWindow{}, ErrInvalid
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.accessed = true
	b.base.mu.Lock()
	done := b.base.finished || b.base.closed
	b.base.mu.Unlock()
	if done {
		return AdmissionWindow{}, admissionExpired()
	}
	if err := b.command.CheckStart(b.base.parent); err != nil {
		return AdmissionWindow{}, err
	}
	return b.command, nil
}

// Window exposes only this budget's pinned command authority to owned transports.
func (b *MutationBudget) Window() (AdmissionWindow, error) { return b.CommandWindow() }
func (b *MutationBudget) Bounds() MutationBounds {
	if b == nil || b.base == nil {
		return MutationBounds{}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.bounds()
}
func (b *MutationBudget) bounds() MutationBounds {
	v := b.base.Bounds()
	return MutationBounds{v.Start.UTC(), v.Admission.UTC(), v.Work.UTC(), v.End.UTC()}
}

func (b *MutationBudget) FinishWork() {
	if b != nil && b.base != nil {
		b.base.FinishWork()
	}
}
func (b *MutationBudget) Record(fn func(context.Context) error) error {
	if b == nil || b.base == nil {
		return ErrInvalid
	}
	b.mu.Lock()
	b.accessed = true
	base := b.base
	b.mu.Unlock()
	return base.Record(fn)
}
func (b *MutationBudget) Close() {
	if b != nil && b.base != nil {
		b.base.Close()
	}
}

// Narrow adopts stored bounds only before this budget has exposed work authority.
// It retains the original recording ledger and can only shorten contexts.
func (b *MutationBudget) Narrow(v MutationBounds) error {
	if b == nil || b.base == nil {
		return ErrInvalid
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	old := b.bounds()
	if b.accessed || v.Start.After(old.Start) || v.End.After(old.End) || v.Work.After(old.Work) || v.PreEntry.After(old.PreEntry) || !v.Start.Before(v.PreEntry) || v.PreEntry.After(v.Work) || v.End.Sub(v.Work) != RecordingReserve || v.End.Sub(v.Start) > 5*time.Minute {
		return ErrInvalid
	}
	base := b.base
	base.mu.Lock()
	defer base.mu.Unlock()
	if base.used != 0 {
		return ErrInvalid
	}
	op, cancelOp := context.WithDeadline(base.window.value.parent, v.End)
	work, cancelWork := context.WithDeadline(base.work, v.Work)
	record, cancelRecord := context.WithDeadline(base.recording, v.End)
	oldCancelOp, oldCancelWork, oldCancelRecord := base.cancelOperation, base.cancelWork, base.cancelRecording
	base.cancelOperation = func() { cancelOp(); oldCancelOp() }
	base.cancelWork = func() { cancelWork(); oldCancelWork() }
	base.cancelRecording = func() { cancelRecord(); oldCancelRecord() }
	base.work, base.recording = work, record
	base.start, base.end, base.workEnd = v.Start, v.End, v.Work
	base.window = newAdmissionWindow(op, v.PreEntry, v.Work, base.now)
	b.command = newAdmissionWindow(op, v.Work, v.Work, base.now)
	oldStop := base.stopWork
	stop := context.AfterFunc(work, base.FinishWork)
	base.stopWork = func() bool { a := oldStop(); c := stop(); return a || c }
	if base.finished && v.End.Before(base.final) {
		base.final = v.End
		if base.recordTimer != nil {
			base.recordTimer.Stop()
		}
		base.recordTimer = time.AfterFunc(max(time.Duration(0), base.final.Sub(base.now())), base.cancelRecording)
	}
	return nil
}
