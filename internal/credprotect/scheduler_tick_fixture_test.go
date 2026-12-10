//go:build openwatch_adapter_fixture

package credprotect_test

import (
	"context"

	intelScheduler "github.com/Hanalyx/openwatch/internal/intelligence/scheduler"
)

// startSchedulerTick runs one real scheduler tick at once. The caller still
// cancels, calls Stop to join the dispatched cycle, and then reads done.
func startSchedulerTick(ctx context.Context, svc *intelScheduler.Service) <-chan error {
	done := make(chan error, 1)
	go func() { svc.TickForFixture(ctx); done <- nil }()
	return done
}
