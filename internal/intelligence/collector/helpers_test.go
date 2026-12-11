package collector

import (
	"context"
	"sync"
	"testing"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/Hanalyx/openwatch/internal/eventbus"
	"github.com/google/uuid"
)

func testCtx(t *testing.T) context.Context {
	t.Helper()
	return correlation.Set(context.Background(), uuid.NewString())
}

// ---- stub event bus -------------------------------------------------------

type stubBus struct {
	mu   sync.Mutex
	seen []eventbus.Event
}

func newStubBus() *stubBus { return &stubBus{} }

func (b *stubBus) Publish(_ context.Context, ev eventbus.Event) {
	if ev == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.seen = append(b.seen, ev)
}

func (b *stubBus) Saw(kind eventbus.EventKind) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, e := range b.seen {
		if e.Kind() == kind {
			return true
		}
	}
	return false
}

func (b *stubBus) Count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.seen)
}

// ---- audit recorder -------------------------------------------------------

type auditRecorder struct {
	mu     sync.Mutex
	counts map[audit.Code]int
}

func newAuditRecorder() *auditRecorder {
	return &auditRecorder{counts: map[audit.Code]int{}}
}

func (r *auditRecorder) Emit(_ context.Context, code audit.Code, _ audit.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.counts[code]++
}

func (r *auditRecorder) CountFor(code audit.Code) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.counts[code]
}

// Avoid unused import lints in skeletal helpers.
var _ = newStubBus
var _ = newAuditRecorder
