package discovery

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

const rhel9OSRelease = `NAME="Red Hat Enterprise Linux"
VERSION="9.4 (Plow)"
ID="rhel"
ID_LIKE="fedora"
VERSION_ID="9.4"
PLATFORM_ID="platform:el9"
PRETTY_NAME="Red Hat Enterprise Linux 9.4 (Plow)"
`

// ---- stub event bus -------------------------------------------------------

type stubBus struct {
	mu   sync.Mutex
	seen []eventbus.EventKind
}

func newStubBus() *stubBus { return &stubBus{} }

func (b *stubBus) Publish(_ context.Context, ev eventbus.Event) {
	if ev == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.seen = append(b.seen, ev.Kind())
}

func (b *stubBus) Saw(kind string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, k := range b.seen {
		if string(k) == kind {
			return true
		}
	}
	return false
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

func (r *auditRecorder) CountFor(code string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.counts[audit.Code(code)]
}
