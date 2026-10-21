package credprotect

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The operator actions. Each caller checks its permission and audits the
// action; that, the API and notifications are slice 7.

// Pause stops every submission that consults this identity, through
// lineage or laterally, until the pause is ended on the same identity
// (spec C-04). A candidate or retired directory identity takes no pause.
func (s *Store) Pause(ctx context.Context, identity uuid.UUID, reason string) (uuid.UUID, error) {
	if reason == "" {
		return uuid.Nil, fmt.Errorf("%w: a pause needs a reason", ErrInvalid)
	}
	var id uuid.UUID
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		r, err := lockIdentity(ctx, tx, identity)
		if err != nil {
			return err
		}
		if err := refuseUnusable(r); err != nil {
			return err
		}
		now, err := s.now(ctx, tx)
		if err != nil {
			return err
		}
		id, err = addRestriction(ctx, tx, identity, "pause", nil, reason, uuid.Nil, now, nil)
		return err
	})
	return id, err
}

// EndPause ends the pauses set on this identity. A pause set on another
// identity, the root included, is not ended here (spec C-11). It returns
// how many pauses it ended.
func (s *Store) EndPause(ctx context.Context, identity uuid.UUID) (int, error) {
	var n int
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		if _, err := lockIdentity(ctx, tx, identity); err != nil {
			return err
		}
		now, err := s.now(ctx, tx)
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `
			UPDATE credprotect_restrictions SET ended_at = $2
			 WHERE identity_id = $1 AND kind = 'pause' AND ended_at IS NULL`, identity, now)
		if err != nil {
			return fmt.Errorf("credprotect: end pause: %w", err)
		}
		n = int(tag.RowsAffected())
		return nil
	})
	return n, err
}
