package worker

import (
	"context"
	"encoding/json"
	"log/slog"

	"github.com/Hanalyx/openwatch/internal/drift"
	"github.com/Hanalyx/openwatch/internal/eventbus"
	"github.com/Hanalyx/openwatch/internal/scanruns"
	"github.com/Hanalyx/openwatch/internal/scanterminal"
)

// publishScanSignal runs only inside a consumed, durably claimed permit.
// Failure receipts do not advertise successfully persisted compliance outcomes.
func (w *ScanWorker) publishScanSignal(ctx context.Context, s scanterminal.Signal) {
	if w.bus == nil || s.Decision != scanterminal.DispositionCompleted {
		return
	}
	var effects struct {
		Counts *scanruns.Counts
		Drift  *drift.Report
	}
	if err := json.Unmarshal(s.Effects, &effects); err != nil || effects.Counts == nil || s.Sequence <= 0 || s.CompletedAt.IsZero() {
		slog.ErrorContext(ctx, "committed scan signal payload unavailable", "scan_id", s.ScanID)
		return
	}
	if d := effects.Drift; d != nil && d.Kind != drift.DriftStable {
		w.bus.Publish(ctx, eventbus.DriftDetected{HostID: s.HostID, ScanID: s.ScanID, Sequence: s.Sequence, OccurredAt: s.CompletedAt, DriftType: drift.TypeForAudit(d.Kind), PriorScore: d.PriorScore, CurrentScore: d.CurrentScore, ScoreDelta: d.ScoreDelta, CriticalBecameFailing: d.CriticalBecameFailing, HighBecameFailing: d.HighBecameFailing, MediumBecameFailing: d.MediumBecameFailing, LowBecameFailing: d.LowBecameFailing, CriticalBecamePassing: d.CriticalBecamePassing, HighBecamePassing: d.HighBecamePassing, MediumBecamePassing: d.MediumBecamePassing, LowBecamePassing: d.LowBecamePassing})
	}
	c := effects.Counts
	w.bus.Publish(ctx, eventbus.ScanCompleted{ScanID: s.ScanID, HostID: s.HostID, Sequence: s.Sequence, CompletedAt: s.CompletedAt, Pass: c.Pass, Fail: c.Fail, Skipped: c.Skipped, Errored: c.Error})
}
