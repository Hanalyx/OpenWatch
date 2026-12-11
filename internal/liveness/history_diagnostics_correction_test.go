package liveness

import (
	"context"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
)

// @spec system-liveness-loop
// @ac AC-35
// @ac AC-39
func TestDiscardedHistoryKeepsDiagnostics(t *testing.T) {
	t.Run("system-liveness-loop/AC-35", func(t *testing.T) {
		t.Run("system-liveness-loop/AC-39", func(t *testing.T) {
			for _, kind := range []string{"superseded", "stale_origin"} {
				t.Run(kind, func(t *testing.T) {
					pool := freshPool(t)
					user := seedUser(t, pool)
					host := seedHost(t, pool, user)
					ctx := context.Background()
					store := credprotect.New(pool)
					capture := func() credprotect.ObservationOrigin {
						t.Helper()
						o, e := store.CaptureObservation(ctx, credprotect.ObservationSelection{HostID: host, Consumer: credprotect.ObservationScheduled})
						if e != nil {
							t.Fatal(e)
						}
						return o
					}
					old, newer := capture(), capture()
					svc := NewService(pool, noopEmit, nil).WithMonitoringHistory(true)
					if _, _, _, e := svc.saveObservation(ctx, store, newer, MultiLayerResult{SSHAttempted: true, SSHOK: true, PrivilegeReason: "no_profile"}); e != nil {
						t.Fatal(e)
					}
					var before string
					if e := pool.QueryRow(ctx, `SELECT observation_state::text FROM host_liveness WHERE host_id=$1`, host).Scan(&before); e != nil {
						t.Fatal(e)
					}
					if kind == "stale_origin" {
						if _, e := pool.Exec(ctx, `UPDATE hosts SET port=port+1 WHERE id=$1`, host); e != nil {
							t.Fatal(e)
						}
					}
					if _, _, changed, e := svc.saveObservation(ctx, store, old, MultiLayerResult{SSHAttempted: true, SSHOK: false, FirstFailedLayer: LayerSSH, TotalRTT: 42 * time.Millisecond, PrivilegeReason: "not_attempted"}); e != nil || changed {
						t.Fatal("discarded result changed state", e)
					}
					var after, disposition, reason string
					var layer *string
					var ms *int
					var privilege *bool
					if e := pool.QueryRow(ctx, `SELECT observation_state::text FROM host_liveness WHERE host_id=$1`, host).Scan(&after); e != nil {
						t.Fatal(e)
					}
					if e := pool.QueryRow(ctx, `SELECT observation_disposition,privilege_reason,failed_layer,response_time_ms,privilege_ok FROM host_monitoring_history WHERE operation_id=$1`, old.Provenance().OperationID).Scan(&disposition, &reason, &layer, &ms, &privilege); e != nil {
						t.Fatal(e)
					}
					if before != after || disposition != kind || reason != "not_attempted" || layer == nil || *layer != "ssh" || ms == nil || *ms != 42 || privilege != nil {
						t.Fatal("discarded diagnostics were lost or applied", disposition, reason, layer, ms, privilege)
					}
				})
			}
		})
	})
}
