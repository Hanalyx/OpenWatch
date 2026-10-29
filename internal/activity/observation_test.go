package activity

import (
	"context"
	"testing"
	"time"
)

// @spec system-activity
// @ac AC-28
func TestDiscardedObservationsAreNotActivity(t *testing.T) {
	t.Run("system-activity/AC-28", func(t *testing.T) {
		pool, user := freshDB(t)
		host := seedHost(t, pool, user)
		ctx := context.Background()
		for _, disposition := range []string{"applied", "superseded", "stale_origin", "unknown"} {
			for _, previous := range []any{nil, "unknown"} {
				if _, err := pool.Exec(ctx, `INSERT INTO host_monitoring_history(host_id,check_time,monitoring_state,previous_state,observation_disposition) VALUES($1,$2,'online',$3,$4)`, host, time.Now(), previous, disposition); err != nil {
					t.Fatal(err)
				}
			}
		}
		svc := NewService(pool)
		filter := Filter{Limit: 50, Source: string(SourceMonitoring)}
		rows, hidden, _, err := svc.List(ctx, filter, Caller{CanReadHosts: true})
		if err != nil || len(rows) != 2 || hidden != 0 {
			t.Error("discarded attempts became activity", len(rows), hidden, err)
		}
		rows, hidden, _, err = svc.List(ctx, filter, Caller{})
		if err != nil || len(rows) != 0 || hidden != 2 {
			t.Error("discarded attempts inflated hidden count", len(rows), hidden, err)
		}
	})
}
