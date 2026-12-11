package scheduler

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/compliance"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// ScheduleInput contains the frozen scan and policy inputs, never live config.
type ScheduleInput struct {
	ScanID, HostID uuid.UUID
	Score          compliance.Score
	HasCritical    bool
	CompletedAt    time.Time
	Ladder         TierLadder
}

// ScheduleEffect contains staged schedule data and its prepared audit event.
type ScheduleEffect struct {
	Result ScanResult
	Audit  []audit.PreparedEvent
}

// ScheduleDBTX exposes only the caller-owned transaction's query/write surface.
type ScheduleDBTX interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}

// PersistAfterScanWith stages the frozen schedule in the terminal transaction.
func (s *Service) PersistAfterScanWith(ctx context.Context, tx ScheduleDBTX, in ScheduleInput) (ScheduleEffect, error) {
	if in.ScanID == uuid.Nil || in.HostID == uuid.Nil || in.CompletedAt.IsZero() || len(in.Ladder) == 0 {
		return ScheduleEffect{}, errors.New("scheduler: invalid frozen schedule")
	}
	res := UpdateAfterScan(in.Score, in.HasCritical, in.CompletedAt, in.Ladder)
	var storedScore any
	if pct, ok := in.Score.Value(); ok {
		storedScore = pct
	}
	// Read the prior row (if any) for the audit prior/new pair.
	priorNext := time.Time{}
	err := tx.QueryRow(ctx, `
		SELECT next_scheduled_scan FROM host_compliance_schedule
		 WHERE host_id = $1 FOR UPDATE`, in.HostID).Scan(&priorNext)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return ScheduleEffect{}, err
	}

	tag, err := tx.Exec(ctx, `
		INSERT INTO host_compliance_schedule
			(host_id, compliance_state, compliance_score, has_critical_findings,
			 current_interval_minutes, next_scheduled_scan, last_scan_completed_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $7)
		ON CONFLICT (host_id) DO UPDATE
		   SET compliance_state         = EXCLUDED.compliance_state,
		       compliance_score         = EXCLUDED.compliance_score,
		       has_critical_findings    = EXCLUDED.has_critical_findings,
		       current_interval_minutes = EXCLUDED.current_interval_minutes,
		       next_scheduled_scan      = EXCLUDED.next_scheduled_scan,
		       last_scan_completed_at   = EXCLUDED.last_scan_completed_at,
		       updated_at               = EXCLUDED.updated_at`,
		in.HostID, string(res.State), storedScore, in.HasCritical,
		int(ladderInterval(in.Ladder, res.State)/time.Minute), res.NextScheduled, in.CompletedAt,
	)
	if err != nil {
		return ScheduleEffect{}, fmt.Errorf("scheduler: persist after scan %s: %w", in.HostID, err)
	}
	if tag.RowsAffected() != 1 {
		return ScheduleEffect{}, errors.New("scheduler: terminal schedule row missing")
	}
	event, err := audit.Prepare(ctx, audit.SchedulerScheduleUpdated, audit.Event{ID: uuid.NewSHA1(in.ScanID, []byte("schedule")), OccurredAt: in.CompletedAt, ActorType: "system", Detail: mustJSON(map[string]any{"host_id": in.HostID.String(), "change_kind": "scan_completed", "prior": map[string]any{"next_scheduled_scan": priorNext.UTC().Format(time.RFC3339Nano)}, "new": map[string]any{"next_scheduled_scan": res.NextScheduled.UTC().Format(time.RFC3339Nano)}})})
	if err != nil {
		return ScheduleEffect{}, err
	}
	return ScheduleEffect{Result: res, Audit: []audit.PreparedEvent{event}}, nil
}

// TerminalPolicy returns a private copy for a newly bound scan claim.
// Reloads after this point cannot change a terminal retry's schedule inputs.
func (s *Service) TerminalPolicy() LoadResult {
	ladderMu.Lock()
	defer ladderMu.Unlock()
	copied := make(TierLadder, len(s.ladder))
	for state, interval := range s.ladder {
		copied[state] = interval
	}
	return LoadResult{Ladder: copied, PolicyVersion: s.policyVersion}
}
