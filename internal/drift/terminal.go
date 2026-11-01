package drift

import (
	"context"
	"fmt"
	"time"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Queryer limits drift calculations to reads on the caller's transaction.
type Queryer interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}

// TerminalInput freezes the policy and completion time for a terminal decision.
type TerminalInput struct {
	HostID, ScanID uuid.UUID
	CompletedAt    time.Time
	Thresholds     Thresholds
}

// TerminalEffects contains values to persist before commit, with no emitter.
type TerminalEffects struct {
	Report Report
	Audit  []audit.PreparedEvent
}

// DetectForScanWith reads staged state and returns prepared audit records.
func (s *Service) DetectForScanWith(ctx context.Context, tx Queryer, in TerminalInput) (TerminalEffects, error) {
	if tx == nil || in.HostID == uuid.Nil || in.ScanID == uuid.Nil || in.CompletedAt.IsZero() {
		return TerminalEffects{}, fmt.Errorf("drift: invalid terminal input")
	}
	if err := ValidateThresholds(in.Thresholds); err != nil {
		return TerminalEffects{}, err
	}
	hostID, scanID := in.HostID, in.ScanID
	// Current score from host_rule_state (post-Apply).
	currentPassed, currentFailed, totalRows, err := s.readCurrentCounts(ctx, tx, hostID, scanID)
	if err != nil {
		return TerminalEffects{}, err
	}
	currentScore := Score(currentPassed, currentFailed)

	// Prior score: the state BEFORE this scanID landed. We reconstruct
	// it by inverting this scan's transactions. A transaction with
	// change_kind='first_seen' means the row had no prior; for
	// 'state_changed' / 'severity_changed' the prior is the previous
	// state in the transactions table.
	priorPassed, priorFailed, hadPrior, err := s.reconstructPriorCounts(ctx, tx, hostID, scanID, currentPassed, currentFailed)
	if err != nil {
		return TerminalEffects{}, err
	}

	// Per-severity transitions from the transactions table.
	transitions, err := s.readSeverityTransitions(ctx, tx, hostID, scanID)
	if err != nil {
		return TerminalEffects{}, err
	}

	cur, curPresent := currentScore.Value()
	report := Report{
		HostID:              hostID,
		ScanID:              scanID,
		CurrentScore:        cur,
		CurrentScorePresent: curPresent,
		HasPriorBaseline:    hadPrior,
	}
	report.fillTransitions(transitions)

	priorScore := Score(priorPassed, priorFailed)
	pri, priPresent := priorScore.Value()
	// Set before the early return: a caller reading the report must be able to
	// tell "no comparison was made" from "the comparison found no change", and
	// both leave ScoreDelta at zero.
	report.PriorScorePresent = priPresent
	report.ComparisonPresent = hadPrior && totalRows > 0 && curPresent && priPresent

	// Nothing to compare. Three separate reasons, one outcome.
	//
	// totalRows == 0 is the first-ever scan. The two presence checks are
	// bugs/OW-023: this guard used to test totalRows alone, which counts every
	// row including skipped, while the score's denominator counts only pass and
	// fail. A scan returning 769 skipped rows and no verdict therefore passed
	// the guard, scored a fabricated 0, and classified as a major worsening
	// against a real prior. Guard on the denominator the score actually uses.
	if !hadPrior || totalRows == 0 || !curPresent || !priPresent {
		report.Kind = DriftStable
		return TerminalEffects{Report: report}, nil
	}

	report.PriorScore = pri
	report.ScoreDelta = cur - pri
	report.Kind = Classify(pri, cur, in.Thresholds)

	effects := TerminalEffects{Report: report}
	if report.Kind != DriftStable {
		ev, err := audit.Prepare(ctx, audit.ComplianceDriftDetected, audit.Event{
			ID: uuid.NewSHA1(scanID, []byte("drift")), OccurredAt: in.CompletedAt, ActorType: "system", Detail: mustJSON(driftDetail(report)),
		})
		if err != nil {
			return TerminalEffects{}, err
		}
		effects.Audit = []audit.PreparedEvent{ev}
	}
	return effects, nil
}
