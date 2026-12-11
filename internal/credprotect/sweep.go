package credprotect

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const (
	sweepBatchLimit  = 100
	sweepBatchBudget = 5 * time.Second
)

// SweepProgress belongs to one process's traversal, not durable protection
// state. Keep After even on error: a locked row must not starve later owners.
// An empty page resets After so the next batch revisits unresolved owners.
type SweepProgress struct {
	After                       uuid.UUID
	Examined, Expired, Released int
}

// SweepBatch expires and checks at most 100 unresolved submissions within
// five seconds or the shorter caller context (spec C-41). It checks proof
// after expiry, including overridden rows whose slot was already freed.
// Existing row operations decide every effect under their normal locks.
func (s *Store) SweepBatch(ctx context.Context, after uuid.UUID) (SweepProgress, error) {
	progress := SweepProgress{After: after}
	ctx, cancel := context.WithTimeout(ctx, sweepBatchBudget)
	defer cancel()
	ids, err := s.sweepPage(ctx, after)
	if err != nil {
		return progress, err
	}
	if len(ids) == 0 {
		progress.After = uuid.Nil
		return progress, nil
	}
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return progress, err
		}
		progress.After = id
		progress.Examined++
		expired, err := s.expireOne(ctx, id)
		if err != nil {
			return progress, err
		}
		if expired {
			progress.Expired++
		}
		result, err := s.ReleaseIfUntransmittable(ctx, id)
		if errors.Is(err, ErrNotUntransmittable) {
			result, err = s.ReleaseIfTerminated(ctx, id)
		}
		if errors.Is(err, ErrNotTerminated) {
			continue
		}
		if err != nil {
			return progress, err
		}
		if result.Released {
			progress.Released++
		}
	}
	return progress, nil
}

func (s *Store) sweepPage(ctx context.Context, after uuid.UUID) ([]uuid.UUID, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("credprotect: begin sweep: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	now, err := s.now(ctx, tx)
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT id FROM credprotect_submissions
		WHERE id > $1 AND deadline <= $2 AND (outcome IS NULL OR ended_at IS NULL)
		ORDER BY id LIMIT $3`, after, now, sweepBatchLimit)
	if err != nil {
		return nil, fmt.Errorf("credprotect: find sweep candidates: %w", err)
	}
	return pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
}
