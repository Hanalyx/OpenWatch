package worker

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/drift"
	"github.com/Hanalyx/openwatch/internal/eventbus"
	"github.com/Hanalyx/openwatch/internal/scanruns"
	"github.com/Hanalyx/openwatch/internal/scanterminal"
	"github.com/google/uuid"
)

// Payload mapping only. Durable claim ordering is covered through ProcessScan.
func TestScanSignalsUseCommittedValues(t *testing.T) {
	bus := eventbus.NewBus()
	defer bus.Shutdown()
	sub := bus.Subscribe(eventbus.SubscribeOptions{Kinds: []eventbus.EventKind{eventbus.EventKindScanCompleted, eventbus.EventKindDriftDetected}})
	defer sub.Unsubscribe()
	w := &ScanWorker{bus: bus}
	host, scan := uuid.New(), uuid.New()
	at := time.Date(2026, 10, 1, 2, 3, 4, 5, time.UTC)
	effects, err := json.Marshal(struct {
		Counts scanruns.Counts
		Drift  drift.Report
	}{Counts: scanruns.Counts{Pass: 7, Fail: 2, Skipped: 1}, Drift: drift.Report{HostID: host, ScanID: scan, Kind: drift.DriftMajorWorsening, PriorScore: 95, CurrentScore: 77, ScoreDelta: -18, ComparisonPresent: true}})
	if err != nil {
		t.Fatal(err)
	}
	w.publishScanSignal(context.Background(), scanterminal.Signal{ScanID: scan, HostID: host, Sequence: 42, Decision: scanterminal.DispositionCompleted, CompletedAt: at, Effects: effects})
	for i := 0; i < 2; i++ {
		select {
		case raw := <-sub.Events():
			switch v := raw.(type) {
			case eventbus.ScanCompleted:
				if v.Sequence != 42 || v.CompletedAt != at || v.HostID != host || v.ScanID != scan || v.Pass != 7 || v.Fail != 2 || v.Skipped != 1 {
					t.Fatalf("wrong committed completion: %+v", v)
				}
			case eventbus.DriftDetected:
				if v.Sequence != 42 || v.OccurredAt != at || v.HostID != host || v.ScanID != scan || v.ScoreDelta != -18 {
					t.Fatalf("wrong committed drift: %+v", v)
				}
			default:
				t.Fatalf("unexpected signal %T", raw)
			}
		case <-time.After(time.Second):
			t.Fatal("committed signal missing")
		}
	}
	w.publishScanSignal(context.Background(), scanterminal.Signal{ScanID: scan, HostID: host, Sequence: 43, Decision: scanterminal.DispositionRefused, CompletedAt: at})
	select {
	case v := <-sub.Events():
		t.Fatalf("refusal advertised completed outcomes: %T", v)
	default:
	}
}

// @spec system-worker-subcommand
// @ac AC-20
func TestProtectedStartSignalDoesNotReplay(t *testing.T) {
	t.Run("system-worker-subcommand/AC-20", func(t *testing.T) {
		f := protectedScan(t)
		bus := eventbus.NewBus()
		defer bus.Shutdown()
		sub := bus.Subscribe(eventbus.SubscribeOptions{Kinds: []eventbus.EventKind{eventbus.EventKindScanStarted, eventbus.EventKindScanCompleted}})
		defer sub.Unsubscribe()
		f.worker.bus = bus
		f.worker.signal = f.worker.publishScanSignal
		j, ctx := f.claim(t)
		supervisor, e := NewReadSupervisor(context.Background(), time.Second)
		if e != nil {
			t.Fatal(e)
		}
		defer supervisor.Join()
		scope, e := supervisor.Claim(ctx, j, time.Minute)
		if e != nil {
			t.Fatal(e)
		}
		f.worker.ProcessScan(scope, j)
		select {
		case event := <-sub.Events():
			started, ok := event.(eventbus.ScanStarted)
			if !ok || started.ScanID != j.ID || started.HostID != f.host || started.StartedAt.IsZero() {
				t.Fatalf("wrong start event: %#v", event)
			}
		case <-time.After(time.Second):
			t.Fatal("protected worker lost start invalidation")
		}
		scope, e = supervisor.Claim(ctx, j, time.Minute)
		if e != nil {
			t.Fatal(e)
		}
		f.worker.ProcessScan(scope, j)
		select {
		case event := <-sub.Events():
			t.Fatalf("refusal/replay published extra lifecycle event: %T", event)
		default:
		}
	})
}
