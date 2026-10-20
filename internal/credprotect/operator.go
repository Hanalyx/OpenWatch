package credprotect

import (
	"context"
	"errors"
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

// RequestVerification asks to verify one blocked secret for the attempts
// credentialID makes on host (spec C-11). The request is recorded on their
// scope; while it is pending, the secret's mode there is VERIFYING and only
// a verification reservation is allowed. A repeat while one is pending
// changes nothing and returns the pending request. It is refused while a
// cooldown or a used allowance applies to the secret, while a block applies
// that this target's verification cannot lift, and when no block applies.
//
// When the block came from an uncertain initial verification, the request
// is the bounded follow-up of spec C-19. That initial attempt must be known
// ended, by its owner's report, verified termination or an untransmittable
// proof. Otherwise an audited override of it must exist, with the projected
// bound K + o acknowledged through AcknowledgeBound. The request records which
// prerequisite admitted it.
func (s *Store) RequestVerification(ctx context.Context, credentialID, hostID uuid.UUID, secret Secret,
	actor uuid.UUID, opts ...RequestOption) (uuid.UUID, error) {
	var o requestOptions
	for _, opt := range opts {
		opt(&o)
	}
	if err := secret.valid(); err != nil {
		return uuid.Nil, err
	}
	if actor == uuid.Nil {
		return uuid.Nil, fmt.Errorf("%w: a request needs the requesting operator", ErrInvalid)
	}
	var id uuid.UUID
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		username, err := lockCredential(ctx, tx, credentialID)
		if err != nil {
			return err
		}
		if err := checkKeyring(ctx, tx, secret); err != nil {
			return err
		}
		t, err := s.resolveTarget(ctx, tx, credentialID, hostID, username)
		if err != nil {
			return err
		}
		now, err := s.now(ctx, tx)
		if err != nil {
			return err
		}
		st, err := readState(ctx, tx, t, secret, now)
		if err != nil {
			return err
		}
		keys, ids := aliasArrays(secret)
		err = tx.QueryRow(ctx, `
			SELECT v.id FROM credprotect_verification_requests v
			 WHERE v.identity_id = $1 AND v.ended_at IS NULL AND `+matchSecret("v."),
			t.scope, string(secret.Kind), keys, ids).Scan(&id)
		if err == nil {
			return nil // already pending
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("credprotect: read verification request: %w", err)
		}
		switch {
		case st.cooldown:
			return ErrCooldown
		case st.allowance:
			return ErrAllowanceUsed
		case st.stuck:
			return ErrLateralBlock
		case !st.blocked:
			return ErrNotVerifying
		}
		var initial *uuid.UUID
		var prerequisite *string
		var bound *int
		u, err := readUncertainInitial(ctx, tx, st.blocksOn(func(uuid.UUID) bool { return true }))
		if err != nil {
			return err
		}
		if u != nil {
			unresolved, err := unresolvedConflicting(ctx, tx, username, t.scope, t.class, &t.host)
			if err != nil {
				return err
			}
			if len(unresolved) > 1 || (len(unresolved) == 1 && unresolved[0] != u.id) {
				return fmt.Errorf("%w: %d unresolved overridden attempts may reach this account. %s",
					ErrOverrideBound, len(unresolved), LimitUnresolvedOverride)
			}
			var p string
			switch {
			case u.endedReason != nil && *u.endedReason == PrerequisiteOwner:
				p = PrerequisiteOwner
			case u.endedReason != nil && *u.endedReason == PrerequisiteTermination:
				p = PrerequisiteTermination
				if err := prerequisiteHolds(ctx, tx, u.id, p); err != nil {
					return err
				}
			case u.endedReason != nil && *u.endedReason == PrerequisiteUntransmittable:
				p = PrerequisiteUntransmittable
				if err := prerequisiteHolds(ctx, tx, u.id, p); err != nil {
					return err
				}
			case u.overridden:
				p = PrerequisiteOverride
				projected := K + len(unresolved)
				if o.bound != projected {
					return fmt.Errorf("%w: initial attempt %s was overridden, not shown ended; acknowledge the "+
						"projected bound K + o = %d (acknowledged %d)", ErrRecoveryPrerequisite, u.id, projected, o.bound)
				}
				bound = &projected
			default:
				return fmt.Errorf("%w: initial attempt %s has no accepted completion proof, and is not "+
					"overridden", ErrRecoveryPrerequisite, u.id)
			}
			initial, prerequisite = &u.id, &p
		}
		id = newID()
		if _, err := tx.Exec(ctx, `
			INSERT INTO credprotect_verification_requests
			       (id, identity_id, secret_kind, alias_key_ids, alias_ids, requested_by, requested_at,
			        initial_submission_id, prerequisite, bound_acknowledged)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
			id, t.scope, string(secret.Kind), keys, ids, actor, now, initial, prerequisite, bound); err != nil {
			return fmt.Errorf("credprotect: record verification request: %w", err)
		}
		return nil
	})
	if err != nil {
		return uuid.Nil, err
	}
	return id, nil
}
