package credprotect

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Verification origins. Reserve derives them; callers never choose one
// (spec C-18).
const (
	// OriginInitial is the automatic first verification of a secret.
	OriginInitial = "initial"
	// OriginOperator follows a specific operator verification request.
	OriginOperator = "operator"
)

// Recovery prerequisites: how the uncertain initial attempt a request
// recovers is known to have ended, or that an operator accepted the risk
// that it has not (spec C-19).
const (
	PrerequisiteOwner           = "owner"
	PrerequisiteTermination     = "termination"
	PrerequisiteOverride        = "override"
	PrerequisiteUntransmittable = "untransmittable"
)

// LimitUnresolvedOverride is the status text for an account carrying an
// overridden attempt with no accepted completion proof (spec C-20).
const LimitUnresolvedOverride = "Earlier overridden attempt has no accepted completion proof. " +
	"Further override recovery is unavailable. This can be permanent."

// Recovery errors. A refused call changes nothing.
var (
	// ErrOverrideBound: an unresolved overridden attempt that may reach the
	// same account bounds admission: at most one may be outstanding, and
	// while one is, no automatic first verification is admitted.
	ErrOverrideBound = errors.New("credprotect: an unresolved overridden attempt bounds admission")
	// ErrRecoveryPrerequisite: the uncertain initial attempt a request would
	// recover is not known to have ended, and no acknowledged override
	// covers it.
	ErrRecoveryPrerequisite = errors.New("credprotect: the earlier attempt is not known to have ended")
)

// RequestOption adjusts a verification request.
type RequestOption func(*requestOptions)

type requestOptions struct {
	bound int // the outstanding-attempt bound the operator acknowledged
}

// AcknowledgeBound records that the operator saw and accepted the
// projected outstanding-attempt bound K + o. A request that recovers an
// overridden initial attempt needs it, equal to the projected bound.
func AcknowledgeBound(n int) RequestOption {
	return func(o *requestOptions) { o.bound = n }
}

// unresolvedConflicting lists the overridden submissions not known to have
// ended that may reach the same account as an attempt for username on
// (scope, class, host), over the reservation conflict relation (spec C-19).
// Every secret and method counts.
func unresolvedConflicting(ctx context.Context, tx pgx.Tx, username string, scope uuid.UUID, class Class,
	host *uuid.UUID) ([]uuid.UUID, error) {
	rows, err := tx.Query(ctx, `
		SELECT s.id FROM credprotect_submissions s
		 WHERE s.username = $1 AND s.overridden_at IS NOT NULL AND s.ended_at IS NULL AND `+conflict+`
		 ORDER BY s.id`, username, scope, string(class), host)
	if err != nil {
		return nil, fmt.Errorf("credprotect: count unresolved overrides: %w", err)
	}
	defer rows.Close()
	var out []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("credprotect: count unresolved overrides: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// pendingRequest is an open verification request for a secret on a scope.
type pendingRequest struct {
	id           uuid.UUID
	initial      *uuid.UUID
	prerequisite *string
}

func readPendingRequest(ctx context.Context, tx pgx.Tx, scope uuid.UUID, secret Secret) (*pendingRequest, error) {
	keys, ids := aliasArrays(secret)
	var p pendingRequest
	err := tx.QueryRow(ctx, `
		SELECT v.id, v.initial_submission_id, v.prerequisite
		  FROM credprotect_verification_requests v
		 WHERE v.identity_id = $1 AND v.ended_at IS NULL AND `+matchSecret("v.")+`
		 ORDER BY v.requested_at LIMIT 1`,
		scope, string(secret.Kind), keys, ids).Scan(&p.id, &p.initial, &p.prerequisite)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("credprotect: read verification request: %w", err)
	}
	return &p, nil
}

func readRequest(ctx context.Context, tx pgx.Tx, id uuid.UUID) (*pendingRequest, error) {
	var p pendingRequest
	err := tx.QueryRow(ctx, `
		SELECT id, initial_submission_id, prerequisite FROM credprotect_verification_requests WHERE id = $1`,
		id).Scan(&p.id, &p.initial, &p.prerequisite)
	if err != nil {
		return nil, fmt.Errorf("credprotect: read verification request: %w", err)
	}
	return &p, nil
}

// prerequisiteHolds rechecks, inside the caller's transaction, that the
// initial submission still satisfies the recorded prerequisite. Every
// prerequisite is monotonic once recorded, so this guards against a
// request row and a submission row that disagree.
func prerequisiteHolds(ctx context.Context, tx pgx.Tx, initial uuid.UUID, prerequisite string) error {
	var endedReason *string
	var overridden bool
	err := tx.QueryRow(ctx, `
		SELECT ended_reason, overridden_at IS NOT NULL FROM credprotect_submissions WHERE id = $1`,
		initial).Scan(&endedReason, &overridden)
	if err != nil {
		return fmt.Errorf("credprotect: read initial attempt: %w", err)
	}
	switch prerequisite {
	case PrerequisiteOwner:
		if endedReason != nil && *endedReason == prerequisite {
			return nil
		}
	case PrerequisiteTermination:
		var proved bool
		err := tx.QueryRow(ctx, `SELECT EXISTS (
            SELECT 1 FROM credprotect_termination_proofs p
            JOIN credprotect_submissions s ON s.id = p.submission_id
            JOIN credprotect_owner_registrations o ON o.id = p.owner_registration_id
            WHERE s.id = $1 AND s.ended_reason = 'termination'
                AND s.ended_at IS NOT NULL AND NOT s.slot_held
                AND s.owner_registration_id = p.owner_registration_id AND p.source = 'native_proc'
                AND p.proved_at = s.ended_at
                AND p.machine_id = o.machine_id AND p.boot_id = o.boot_id AND p.pid_namespace = o.pid_namespace
                AND s.owner_machine = o.machine_id AND s.owner_pid = o.pid AND s.owner_start = o.start_time)`, initial).Scan(&proved)
		if err != nil {
			return fmt.Errorf("credprotect: read termination proof: %w", err)
		}
		if proved {
			return nil
		}
	case PrerequisiteOverride:
		if overridden {
			return nil
		}
	case PrerequisiteUntransmittable:
		var proved bool
		err := tx.QueryRow(ctx, `
			SELECT EXISTS (
			    SELECT 1 FROM credprotect_untransmittable_proofs p
			    JOIN credprotect_submissions s ON s.id = p.submission_id
			    WHERE s.id = $1 AND s.ended_reason = 'untransmittable'
			      AND s.ended_at IS NOT NULL AND NOT s.slot_held
			      AND s.fence_tracking = 'unpassed' AND p.fence_tracking = s.fence_tracking
			      AND p.deadline = s.deadline AND p.proved_at >= p.deadline)`, initial).Scan(&proved)
		if err != nil {
			return fmt.Errorf("credprotect: read untransmittable proof: %w", err)
		}
		if proved {
			return nil
		}
	}
	return fmt.Errorf("%w: the recorded %s prerequisite no longer holds", ErrRecoveryPrerequisite, prerequisite)
}

// checkOverrideBound applies the bounded policy to an attempt (spec C-19):
//
//   - more than one unresolved conflicting override refuses everything;
//   - one refuses an automatic first verification;
//   - one admits a follow-up that recovers an uncertain initial
//     verification only when it is that bound initial attempt;
//   - one admits ordinary work, and an operator follow-up that recovers an
//     ordinary block, with K + o = 2 (contract example D).
//
// request is the follow-up's request, nil for any other attempt.
func checkOverrideBound(unresolved []uuid.UUID, kind Kind, origin string, request *pendingRequest) error {
	switch {
	case len(unresolved) > 1:
		return fmt.Errorf("%w: %d unresolved overridden attempts may reach this account. %s",
			ErrOverrideBound, len(unresolved), LimitUnresolvedOverride)
	case len(unresolved) == 0:
		return nil
	case kind != KindVerification:
		return nil
	case origin == OriginOperator && (request == nil || request.initial == nil):
		return nil
	case origin == OriginOperator && *request.initial == unresolved[0]:
		return nil
	case origin == OriginOperator:
		return fmt.Errorf("%w: unresolved overridden attempt %s is not the one this request recovers. %s",
			ErrOverrideBound, unresolved[0], LimitUnresolvedOverride)
	}
	return fmt.Errorf("%w: no automatic first verification while overridden attempt %s is unresolved. %s",
		ErrOverrideBound, unresolved[0], LimitUnresolvedOverride)
}

// uncertainInitial finds the uncertain initial verification behind an
// applicable block, if one is: the attempt a request on this target would
// recover under the bounded route (spec C-19).
type uncertainInitial struct {
	id          uuid.UUID
	slotHeld    bool
	endedReason *string
	overridden  bool
}

func readUncertainInitial(ctx context.Context, tx pgx.Tx, blocks []uuid.UUID) (*uncertainInitial, error) {
	if len(blocks) == 0 {
		return nil, nil
	}
	var u uncertainInitial
	err := tx.QueryRow(ctx, `
		SELECT s.id, s.slot_held, s.ended_reason, s.overridden_at IS NOT NULL
		  FROM credprotect_restrictions r
		  JOIN credprotect_submissions s ON s.id = r.submission_id
		 WHERE r.id = ANY($1) AND r.kind = 'block'
		   AND s.kind = 'verification' AND s.verification_origin = 'initial'
		   AND s.outcome IN ('ambiguous', 'unknown')
		 ORDER BY s.reserved_at DESC, s.id LIMIT 1`, blocks).Scan(&u.id, &u.slotHeld, &u.endedReason, &u.overridden)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("credprotect: read uncertain initial verification: %w", err)
	}
	return &u, nil
}
