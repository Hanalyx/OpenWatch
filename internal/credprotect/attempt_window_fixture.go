//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"sync"
	"testing"
	"time"
)

// NewAdapterFixtureWindow provides a deterministic admission-only clock. It is
// excluded from normal builds and cannot create a profile or grant admission.
func NewAdapterFixtureWindow(t testing.TB, ctx context.Context) (AdmissionWindow, func()) {
	t.Helper()
	w, e := NewReadWindow(ctx)
	if e != nil {
		t.Fatal(e)
	}
	var mu sync.Mutex
	now := time.Now()
	w.value.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	type pending struct {
		at     time.Time
		cancel context.CancelFunc
	}
	timers := make(map[uint64]pending)
	var next uint64
	w.value.observe = func(end time.Time, cancel context.CancelFunc) func() {
		mu.Lock()
		next++
		id := next
		expired := !now.Before(end)
		if !expired {
			timers[id] = pending{end, cancel}
		}
		mu.Unlock()
		if expired {
			cancel()
		}
		return func() { mu.Lock(); delete(timers, id); mu.Unlock() }
	}
	expire := func() {
		mu.Lock()
		now = w.value.admitBefore
		var due []context.CancelFunc
		for id, timer := range timers {
			if !now.Before(timer.at) {
				due = append(due, timer.cancel)
				delete(timers, id)
			}
		}
		mu.Unlock()
		for _, cancel := range due {
			cancel()
		}
	}
	return w, expire
}
