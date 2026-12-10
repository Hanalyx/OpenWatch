//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"testing"
	"time"
)

// boundedCtx is a context for one scenario, canceled at cleanup, so a stuck
// operation fails the test instead of hanging it.
func boundedCtx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}
