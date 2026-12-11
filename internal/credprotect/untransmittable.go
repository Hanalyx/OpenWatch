package credprotect

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrNotUntransmittable means the submission might still transmit: it has
// passed a fence, its tracking is unknown, or its deadline has not arrived.
var ErrNotUntransmittable = errors.New("credprotect: submission is not proven untransmittable")

// ReleaseIfUntransmittable ends a tracked submission that never passed a
// fence and is at or past its deadline (spec C-23). Expiry, its restrictive
// effects, the slot release and the proof commit together. The row lock
// serializes this proof with every fence and settlement. An already ended
// submission changes nothing, including its outcome and any existing proof.
func (s *Store) ReleaseIfUntransmittable(ctx context.Context, id uuid.UUID) (Result, error) {
	var res Result
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		r, err := lockSubmission(ctx, tx, id)
		if err != nil {
			return err
		}
		if r.ended {
			return nil
		}
		if err := lockKeyringShared(ctx, tx); err != nil {
			return err
		}
		now, err := s.now(ctx, tx)
		if err != nil {
			return err
		}
		if r.tracking != "unpassed" || now.Before(r.deadline) {
			return ErrNotUntransmittable
		}
		if _, err := s.expireLocked(ctx, tx, r, now, &res); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE credprotect_submissions
			   SET slot_held = false, ended_at = $2, ended_reason = 'untransmittable'
			 WHERE id = $1`, id, now); err != nil {
			return fmt.Errorf("credprotect: release untransmittable slot: %w", err)
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO credprotect_untransmittable_proofs (submission_id, fence_tracking, deadline, proved_at)
			VALUES ($1, $2, $3, $4)`, id, r.tracking, r.deadline, now); err != nil {
			return fmt.Errorf("credprotect: record untransmittable proof: %w", err)
		}
		res.Released = true
		return nil
	})
	if err != nil {
		return Result{}, err
	}
	return res, nil
}
