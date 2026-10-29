package protectedread_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Hanalyx/openwatch/internal/correlation"

	"github.com/Hanalyx/openwatch/internal/intelligence/collector"
	"github.com/Hanalyx/openwatch/internal/intelligence/discovery"
)

// @spec system-os-intelligence
// @ac AC-23
// @spec system-host-discovery
// @ac AC-34
func TestConsumerReadCancellationIdentity(t *testing.T) {
	for _, consumer := range []string{"collector", "discovery"} {
		t.Run(consumer, func(t *testing.T) {
			ctx, cancel := context.WithCancel(correlation.Set(context.Background(), correlation.Generate(correlation.PrefixRequest)))
			defer cancel()
			f := newReadFixture(t, 127, "1001\n", "ops", func(command string) (string, int) {
				if strings.Contains(command, "/usr/bin/cat") {
					cancel()
				}
				return "", 127
			})
			if _, err := f.pool.Exec(context.Background(), `UPDATE credentials SET is_default=true WHERE id=$1`, f.credential); err != nil {
				t.Fatal(err)
			}
			var runErr error
			if consumer == "collector" {
				t.Run("system-os-intelligence/AC-23", func(t *testing.T) {
					_, runErr = collector.NewService(f.pool, nil, nil).WithProtectedReads(f.process.Observations(), f.service).RunCycle(ctx, f.host)
					if !errors.Is(runErr, context.Canceled) {
						t.Fatal("read cancellation was swallowed", runErr)
					}
				})
			} else {
				t.Run("system-host-discovery/AC-34", func(t *testing.T) {
					service := discovery.NewService(f.pool, nil, nil).WithProtectedReads(f.process.Observations(), f.service)
					lease, ok, err := discovery.ClaimRun(ctx, f.pool, f.host)
					if err != nil || !ok {
						t.Fatal("claim", err)
					}
					_, runErr = service.Discover(ctx, f.host, lease)
					if !errors.Is(runErr, context.Canceled) {
						t.Fatal("read cancellation was swallowed", runErr)
					}
				})
			}
		})
	}
}
