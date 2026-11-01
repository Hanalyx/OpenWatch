package scanterminal

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// MarkRunning requires the current queue claim. A legacy missing run is left
// absent until Finalize owns the parent locks and dependent history transaction.
// The returned bool says whether a retained run is running, not whether work
// has permission to start. Admission remains the protected transport's job.
func (s *Store) MarkRunning(ctx context.Context, c ScanClaim) (bool, error) {
	if !s.validClaim(c) {
		return false, ErrInvalid
	}
	tx, e := s.state.deps.Pool.Begin(ctx)
	if e != nil {
		return false, e
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, ok, e := s.readReceipt(ctx, tx, c); e != nil {
		return false, e
	} else if ok {
		return false, ErrTerminalConflict
	}
	if e = s.checkClaim(ctx, tx, c, true); e != nil {
		return false, e
	}
	var host uuid.UUID
	var status string
	e = tx.QueryRow(ctx, `SELECT host_id,status FROM scan_runs WHERE id=$1 FOR UPDATE`, c.state.lease.JobID).Scan(&host, &status)
	if errors.Is(e, pgx.ErrNoRows) {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	if host != c.state.host || status != "queued" && status != "running" {
		return false, ErrTerminalConflict
	}
	if status == "queued" {
		tag, e := tx.Exec(ctx, `UPDATE scan_runs SET status='running',started_at=clock_timestamp(),policy_version=NULLIF($3,''),correlation_id=$4 WHERE id=$1 AND host_id=$2 AND status='queued'`, c.state.lease.JobID, c.state.host, c.state.policy, c.state.correlation)
		if e != nil {
			return false, e
		}
		if tag.RowsAffected() != 1 {
			return false, ErrTerminalConflict
		}
	}
	if e = tx.Commit(ctx); e != nil {
		return false, fmt.Errorf("%w: %w", ErrRecordingUnknown, e)
	}
	return true, nil
}
