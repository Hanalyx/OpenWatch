package server

import (
	"context"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/Hanalyx/openwatch/internal/worker"
)

type lifecycleReportProbe struct{ called chan struct{} }

func (p lifecycleReportProbe) ProcessJob(context.Context, *queue.Job) {
	p.called <- struct{}{}
}

// @spec system-credential-protection
// @ac AC-108
func TestProtectionListenerFailureStopsWorker(t *testing.T) {
	t.Run("system-credential-protection/AC-108", func(t *testing.T) {
		_, pool, base := freshAPIServerWithHandles(t)
		base.StopWorker()
		cfg := *base.cfg
		cfg.Server.Listen = "127.0.0.1:-1"
		probe := lifecycleReportProbe{called: make(chan struct{}, 2)}
		s := New(&cfg, pool).WithReportWorker(probe)
		t.Cleanup(s.StopWorker)
		if err := s.Run(context.Background()); err == nil {
			t.Fatal("invalid listener unexpectedly started")
		}
		ctx := correlation.Set(context.Background(), "req-lifecycle-shutdown")
		if _, err := queue.Enqueue(ctx, pool, "report.render", map[string]string{"fixture": "shutdown"}); err != nil {
			t.Fatal(err)
		}
		select {
		case <-probe.called:
			t.Fatal("worker executed a new job after Server.Run returned a listener failure")
		case <-time.After(3 * worker.PollInterval):
		}
		// The queued job must be runnable; a broken queue cannot make this pass.
		control := worker.New(pool).WithReportProcessor(probe)
		control.Start(context.Background())
		defer control.Stop()
		select {
		case <-probe.called:
		case <-time.After(3 * time.Second):
			t.Fatal("positive control could not execute the queued job")
		}
	})
}
