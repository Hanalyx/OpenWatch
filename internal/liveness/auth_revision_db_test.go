package liveness

import (
	"context"
	"testing"
)

// @spec system-credential-protection
// @ac AC-75
func TestLivenessPreservesAuthRevision(t *testing.T) {
	t.Run("system-credential-protection/AC-75", func(t *testing.T) {
		pool := freshPool(t)
		host := seedHost(t, pool, seedUser(t, pool))
		ctx := context.Background()
		var before, after int64
		if err := pool.QueryRow(ctx, `SELECT auth_revision FROM hosts WHERE id=$1`, host).Scan(&before); err != nil {
			t.Fatal(err)
		}
		service := NewService(pool, noopEmit, nil).WithProbeFunc(alwaysReachable(20))
		if _, err := service.ProbeHost(ctx, host, "192.0.2.10:22"); err != nil {
			t.Fatal(err)
		}
		if err := pool.QueryRow(ctx, `SELECT auth_revision FROM hosts WHERE id=$1`, host).Scan(&after); err != nil {
			t.Fatal(err)
		}
		if before != after {
			t.Fatal("monitoring writes changed host auth revision")
		}
	})
}
