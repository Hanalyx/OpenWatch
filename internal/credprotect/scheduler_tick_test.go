//go:build !openwatch_adapter_fixture

package credprotect_test

import (
	"context"

	intelScheduler "github.com/Hanalyx/openwatch/internal/intelligence/scheduler"
)

// startSchedulerTick runs the real scheduler loop. Without the fixture tag
// the first tick comes after MinTickInterval, so these runs are slower but
// exercise the same cadence transaction.
func startSchedulerTick(ctx context.Context, svc *intelScheduler.Service) <-chan error {
	done := make(chan error, 1)
	go func() { done <- svc.Run(ctx) }()
	return done
}
