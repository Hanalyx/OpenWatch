// Package scanbackoff stages scan retry scheduling in a supplied transaction.
package scanbackoff

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// BackoffDecision separates a host failure from a local refusal or cancellation.
type BackoffDecision string

const (
	BackoffComplete    BackoffDecision = "completed"
	BackoffHostFailure BackoffDecision = "host_failure"
	BackoffRefused     BackoffDecision = "refused"
	BackoffSuperseded  BackoffDecision = "superseded"
	BackoffCanceled    BackoffDecision = "canceled"
)

// BackoffInput fixes the completion time for a terminal transaction.
type BackoffInput struct {
	HostID      uuid.UUID
	Decision    BackoffDecision
	Reason      kensa.FailureReason
	CompletedAt time.Time
}

// BackoffDBTX has no pool or transaction lifecycle methods.
type BackoffDBTX interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}

// ApplyScanBackoffWith stages the fixed scan ladder in the caller's transaction.
// The receipt gate must run first: this writer does not provide replay handling.
func ApplyScanBackoffWith(ctx context.Context, db BackoffDBTX, in BackoffInput) error {
	if db == nil || in.HostID == uuid.Nil || in.CompletedAt.IsZero() {
		return fmt.Errorf("worker: invalid terminal backoff")
	}
	switch in.Decision {
	case BackoffRefused, BackoffSuperseded, BackoffCanceled:
		return nil
	case BackoffComplete:

		// Absence means no streak to reset. An existing row must actually change;
		// a trigger returning NULL must not turn a failed reset into success.
		var prior int
		err := db.QueryRow(ctx, `SELECT consecutive_failures FROM host_backoff_state WHERE host_id=$1 AND probe_type='scan' FOR UPDATE`, in.HostID).Scan(&prior)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		tag, err := db.Exec(ctx, `UPDATE host_backoff_state SET consecutive_failures=0,suppress_until=NULL,last_error_code=NULL,updated_at=$2 WHERE host_id=$1 AND probe_type='scan'`, in.HostID, in.CompletedAt)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return fmt.Errorf("scanbackoff: reset affected no row")
		}
		return nil

	case BackoffHostFailure:
		if in.Reason == "" {
			return fmt.Errorf("worker: missing host failure reason")
		}
	default:
		return fmt.Errorf("worker: unknown backoff decision")
	}
	var n int
	if err := db.QueryRow(ctx, `INSERT INTO host_backoff_state(host_id,probe_type,consecutive_failures,last_error_code,last_failure_at,updated_at)
  VALUES($1,'scan',1,$2,$3,$3)
  ON CONFLICT(host_id,probe_type) DO UPDATE SET consecutive_failures=host_backoff_state.consecutive_failures+1,
   last_error_code=EXCLUDED.last_error_code,last_failure_at=EXCLUDED.last_failure_at,updated_at=EXCLUDED.updated_at
  RETURNING consecutive_failures`, in.HostID, string(in.Reason), in.CompletedAt).Scan(&n); err != nil {
		return err
	}
	tag, err := db.Exec(ctx, `UPDATE host_backoff_state SET suppress_until=$2 WHERE host_id=$1 AND probe_type='scan'`, in.HostID, in.CompletedAt.Add(transientBackoff(n)))
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("worker: backoff row disappeared")
	}
	return nil
}
