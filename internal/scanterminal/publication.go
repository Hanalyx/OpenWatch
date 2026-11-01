package scanterminal

import (
	"context"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/compliance"
	"github.com/Hanalyx/openwatch/internal/drift"
	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/Hanalyx/openwatch/internal/notifyfeed"
	"github.com/Hanalyx/openwatch/internal/scanbackoff"
	"github.com/Hanalyx/openwatch/internal/scanresult"
	"github.com/Hanalyx/openwatch/internal/scanruns"
	"github.com/Hanalyx/openwatch/internal/scheduler"
	"github.com/Hanalyx/openwatch/internal/transactionlog"
	"github.com/jackc/pgx/v5"
)

type publicationEffects struct {
	Version  int                     `json:"version"`
	Reason   string                  `json:"reason,omitempty"`
	Counts   *scanruns.Counts        `json:"counts,omitempty"`
	AuditIDs []string                `json:"audit_ids"`
	Schedule *scheduler.ScanResult   `json:"schedule,omitempty"`
	Drift    *drift.Report           `json:"drift,omitempty"`
	Feed     *notifyfeed.FeedEffects `json:"feed,omitempty"`
}

func (s *Store) publish(ctx context.Context, tx pgx.Tx, f FrozenTerminal) (publicationEffects, []audit.PreparedEvent, error) {
	st := f.state
	host, id, now := st.request.HostID, st.request.ScanID, st.completed
	effects := publicationEffects{Version: 1, Counts: &scanruns.Counts{}}
	history := scanresult.PersistBatch{ScanID: id, HostID: host}
	current := transactionlog.ApplyBatch{ScanID: id, HostID: host, Origin: transactionlog.OriginScan}
	critical := false
	for _, r := range st.result.Outcomes {
		history.Results = append(history.Results, scanresult.Result{RuleID: r.RuleID, Status: scanresult.Status(r.Status), Severity: r.Severity, Evidence: r.Evidence, FrameworkRefs: r.FrameworkRefs, SkipReason: r.SkipReason})
		current.Results = append(current.Results, transactionlog.Result{RuleID: r.RuleID, Status: transactionlog.Status(r.Status), Severity: r.Severity, Evidence: r.Evidence, FrameworkRefs: r.FrameworkRefs, SkipReason: r.SkipReason})
		switch r.Status {
		case kensa.StatusPass:
			effects.Counts.Pass++
		case kensa.StatusFail:
			effects.Counts.Fail++
			critical = critical || r.Severity == "critical"
		case kensa.StatusSkipped:
			effects.Counts.Skipped++
		case kensa.StatusError:
			effects.Counts.Error++
		}
	}
	if e := s.state.deps.History.PersistWith(ctx, tx, history, now); e != nil {
		return publicationEffects{}, nil, e
	}
	written, e := s.state.deps.Current.ApplyWith(ctx, tx, current, now)
	if e != nil {
		return publicationEffects{}, nil, e
	}
	score := compliance.HostScore(compliance.Counts{Pass: effects.Counts.Pass, Fail: effects.Counts.Fail, Skipped: effects.Counts.Skipped, Error: effects.Counts.Error})
	scheduled, e := s.state.deps.Schedule.PersistAfterScanWith(ctx, tx, scheduler.ScheduleInput{ScanID: id, HostID: host, Score: score, HasCritical: critical, CompletedAt: now, Ladder: st.claim.schedule.Ladder})
	if e != nil {
		return publicationEffects{}, nil, e
	}
	effects.Schedule = &scheduled.Result
	if e = scanbackoff.ApplyScanBackoffWith(ctx, tx, scanbackoff.BackoffInput{HostID: host, Decision: scanbackoff.BackoffComplete, CompletedAt: now}); e != nil {
		return publicationEffects{}, nil, e
	}
	drifted, e := s.state.deps.Drift.DetectForScanWith(ctx, tx, drift.TerminalInput{HostID: host, ScanID: id, CompletedAt: now, Thresholds: st.claim.thresholds})
	if e != nil {
		return publicationEffects{}, nil, e
	}
	effects.Drift = &drifted.Report
	feed, e := s.state.deps.Feed.ProjectScanWith(ctx, tx, notifyfeed.ScanInput{HostID: host, ScanID: id, CompletedAt: now})
	if e != nil {
		return publicationEffects{}, nil, e
	}
	effects.Feed = &feed
	events := append(written.Audit, scheduled.Audit...)
	events = append(events, drifted.Audit...)
	return effects, events, nil
}
