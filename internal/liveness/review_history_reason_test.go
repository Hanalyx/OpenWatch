package liveness

import (
	"context"
	"testing"

	"github.com/Hanalyx/openwatch/internal/credprotect"
)

func TestReviewHistoryPreservesRefusalReason(t *testing.T) {
	pool := freshPool(t)
	user := seedUser(t, pool)
	host := seedHost(t, pool, user)
	ctx := context.Background()
	store := credprotect.New(pool)
	origin, err := store.CaptureObservation(ctx, credprotect.ObservationSelection{HostID: host, Consumer: credprotect.ObservationScheduled})
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(pool, noopEmit, nil).WithMonitoringHistory(true)
	_, _, _, err = svc.saveObservation(ctx, store, origin, MultiLayerResult{SSHAttempted: true, SSHOK: true, PrivilegeReason: "slot_busy"})
	if err != nil {
		t.Fatal(err)
	}
	var current, history string
	if err = pool.QueryRow(ctx, `SELECT l.privilege_reason,h.privilege_reason FROM host_liveness l JOIN host_monitoring_history h ON h.host_id=l.host_id WHERE l.host_id=$1`, host).Scan(&current, &history); err != nil {
		t.Fatal(err)
	}
	if current != "slot_busy" {
		t.Fatal("positive current-state control failed", current)
	}
	if history != current {
		t.Fatalf("history lost typed refusal: current=%q history=%q", current, history)
	}
}

func TestReviewHistoryPreservesProbeDetails(t *testing.T) {
	pool := freshPool(t)
	user := seedUser(t, pool)
	host := seedHost(t, pool, user)
	ctx := context.Background()
	store := credprotect.New(pool)
	origin, err := store.CaptureObservation(ctx, credprotect.ObservationSelection{HostID: host, Consumer: credprotect.ObservationScheduled})
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(pool, noopEmit, nil).WithMonitoringHistory(true)
	_, _, _, err = svc.saveObservation(ctx, store, origin, MultiLayerResult{SSHAttempted: true, SSHOK: false, FirstFailedLayer: LayerSSH, TotalRTT: 42 * 1000000})
	if err != nil {
		t.Fatal(err)
	}
	var layer *string
	var ms *int
	if err = pool.QueryRow(ctx, `SELECT failed_layer,response_time_ms FROM host_monitoring_history WHERE host_id=$1`, host).Scan(&layer, &ms); err != nil {
		t.Fatal(err)
	}
	if layer == nil || *layer != string(LayerSSH) || ms == nil || *ms != 42 {
		t.Fatalf("history lost known probe details: layer=%v response_ms=%v", layer, ms)
	}
}
