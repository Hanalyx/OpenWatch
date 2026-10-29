package credprotect

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Result is what settling did.
type Result struct {
	// Overridden is authoritative only on a nil-error Settle return.
	Overridden bool
	// Duplicate: this outcome was already recorded; nothing changed.
	Duplicate bool
	// Late: recorded after the deadline, or after expiry recorded unknown.
	// A late outcome never has permissive effects.
	Late bool
	// Released: the submission's slot, or its count in o, was released.
	Released bool
	// Blocks are the blocks this outcome created.
	Blocks []uuid.UUID
	// Recovery is the recovery record written on the scope on an exact
	// match. HostRecovery is the one written on the host record by a
	// host-plus-scope recovery, in the same transaction.
	Recovery     uuid.UUID
	HostRecovery uuid.UUID
}

// Settle records the owner's outcome for a submission and applies its
// effects (spec C-08 to C-10): record, release the slot, change protection,
// each conditional.
func (s *Store) Settle(ctx context.Context, id uuid.UUID, outcome Outcome) (Result, error) {
	if !outcome.valid() {
		return Result{}, fmt.Errorf("%w: outcome %q", ErrInvalid, outcome)
	}
	var res Result
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		r, err := lockSubmission(ctx, tx, id)
		if err != nil {
			return err
		}
		res.Overridden = r.overridden
		if err := lockSudoSubmissionGate(ctx, tx, id); err != nil {
			return err
		}
		// After the username lock, as every operation takes them (spec C-16).
		if err := lockKeyringShared(ctx, tx); err != nil {
			return err
		}
		now, err := s.now(ctx, tx)
		if err != nil {
			return err
		}
		switch {
		case r.outcome == nil:
			res.Late = !now.Before(r.deadline)
			if _, err := tx.Exec(ctx, `
				UPDATE credprotect_submissions
				   SET outcome = $2, outcome_by = 'owner', outcome_at = $3, late = $4
				 WHERE id = $1 AND outcome IS NULL`, id, string(outcome), now, res.Late); err != nil {
				return fmt.Errorf("credprotect: record outcome: %w", err)
			}
		case *r.outcome == string(outcome) && *r.outcomeBy == "owner":
			res.Duplicate = true
			return nil
		case *r.outcome == string(OutcomeUnknown) && *r.outcomeBy == "expiry" && r.lateOutcome == nil:
			// The owner's real outcome after expiry recorded unknown: kept
			// once, as late (spec C-08).
			res.Late = true
			if _, err := tx.Exec(ctx, `
				UPDATE credprotect_submissions SET late_outcome = $2, late_outcome_at = $3
				 WHERE id = $1 AND late_outcome IS NULL`, id, string(outcome), now); err != nil {
				return fmt.Errorf("credprotect: record late outcome: %w", err)
			}
		case r.lateOutcome != nil && *r.lateOutcome == string(outcome):
			res.Duplicate = true
			return nil
		default:
			slog.WarnContext(ctx, "credprotect: conflicting outcome refused",
				"submission", id, "recorded", *r.outcome, "refused", string(outcome))
			return ErrOutcomeConflict
		}
		// The owner reported, so the attempt has ended: release the slot,
		// and stop counting it in o (spec C-08).
		if !r.ended {
			if _, err := tx.Exec(ctx, `
				UPDATE credprotect_submissions SET slot_held = false, ended_at = $2, ended_reason = 'owner'
				 WHERE id = $1`,
				id, now); err != nil {
				return fmt.Errorf("credprotect: release slot: %w", err)
			}
			res.Released = true
		}
		if outcome == OutcomeUnsupportedProfile {
			if err := revokeSudoSubmission(ctx, tx, id, now); err != nil {
				return err
			}
		}
		return s.applyEffects(ctx, tx, r, outcome, res.Late, now, &res)
	})
	if err != nil {
		return Result{}, err
	}
	return res, nil
}

// recoveryBetweenWrites runs between a host-plus-scope recovery's two
// writes. Tests set it to inject a failure there and show that neither
// write survives.
var recoveryBetweenWrites = func() error { return nil }

// applyEffects changes protection for an outcome on the submission's
// recorded target (spec C-09, C-10). Restrictive effects always apply.
// Permissive effects apply only on an exact match against the restrictions
// that apply now.
func (s *Store) applyEffects(ctx context.Context, tx pgx.Tx, r submissionRow, outcome Outcome, late bool,
	now time.Time, res *Result) error {
	t, err := s.targetOf(ctx, tx, r)
	if err != nil {
		return err
	}
	// The host record a verification of this target can recover, besides its
	// scope: its host's record, unless that is its scope already.
	hostRec := uuid.Nil
	if t.hostRecord != uuid.Nil && t.hostRecord != t.scope {
		hostRec = t.hostRecord
	}
	if outcome.restrictive() {
		var secret *Secret
		if outcome != OutcomeAmbiguous {
			secret = &r.secret
		}
		b, err := addRestriction(ctx, tx, t.scope, "block", secret, string(outcome), r.id, now, nil)
		if err != nil {
			return err
		}
		res.Blocks = append(res.Blocks, b)
		if r.kind == KindVerification {
			// A failed verification starts the cooldown and uses the
			// allowance on every identity it would have lifted: its scope,
			// and its host's record when its snapshot held a block there.
			// An initial verification whose outcome is not established
			// (ambiguous or unknown, from the owner, expiry or termination)
			// keeps the block and cooldown but not the allowance, leaving
			// one operator follow-up (spec C-18). Legacy rows have no origin
			// and keep spending it.
			affected := []uuid.UUID{t.scope}
			if hostRec != uuid.Nil {
				var held bool
				if err := tx.QueryRow(ctx, `
					SELECT EXISTS (SELECT 1 FROM credprotect_restrictions
					                WHERE identity_id = $1 AND kind = 'block' AND id = ANY($2))`,
					hostRec, r.snapshot).Scan(&held); err != nil {
					return fmt.Errorf("credprotect: read snapshot: %w", err)
				}
				if held {
					affected = append(affected, hostRec)
				}
			}
			until := now.Add(Cooldown)
			for _, id := range affected {
				if _, err := addRestriction(ctx, tx, id, "cooldown", &r.secret, string(outcome), r.id, now,
					&until); err != nil {
					return err
				}
				if r.origin != nil && *r.origin == OriginInitial &&
					(outcome == OutcomeAmbiguous || outcome == OutcomeUnknown) {
					continue
				}
				if _, err := addRestriction(ctx, tx, id, "allowance_used", &r.secret, string(outcome), r.id,
					now, nil); err != nil {
					return err
				}
			}
			if err := endRequest(ctx, tx, t.scope, r.secret, r.id, now); err != nil {
				return err
			}
		}
		return nil
	}
	// An overridden submission's success is evidence only, even before its
	// deadline: its slot was freed without knowing how the attempt ended,
	// so another attempt may have run beside it (spec C-10).
	if outcome != OutcomeVerified || r.kind != KindVerification || late || r.overridden {
		return nil // evidence only
	}
	st, err := readState(ctx, tx, t, r.secret, now)
	if err != nil {
		return err
	}
	// A pause needs no separate check: Reserve refuses while paused, so no
	// snapshot holds one, and a pause that began since makes the sets differ.
	// The same holds for every lateral restriction, a new one included.
	if !sameIDs(st.ids(), r.snapshot) {
		return nil // not an exact match: evidence only, the request stays
	}
	// One recovery on the scope for the blocks in its lineage, and, for a
	// host-plus-scope recovery, one on the host record for the blocks living
	// there. Both are written in this transaction or neither is.
	rec := newID()
	scopeBlocks := st.blocksOn(func(id uuid.UUID) bool { return id != hostRec })
	if err := insertRecovery(ctx, tx, rec, t.scope, r.id, scopeBlocks, now); err != nil {
		return err
	}
	if err := recoveryBetweenWrites(); err != nil {
		return err
	}
	if hostRec != uuid.Nil {
		if hostBlocks := st.blocksOn(func(id uuid.UUID) bool { return id == hostRec }); len(hostBlocks) > 0 {
			res.HostRecovery = newID()
			if err := insertRecovery(ctx, tx, res.HostRecovery, hostRec, r.id, hostBlocks, now); err != nil {
				return err
			}
		}
	}
	keys, ids := aliasArrays(r.secret)
	if _, err := tx.Exec(ctx, `
		INSERT INTO credprotect_verified_secrets (recovery_id, identity_id, secret_kind, alias_key_ids, alias_ids, verified_at)
		VALUES ($1, $2, $3, $4, $5, $6)`, rec, t.scope, string(r.secret.Kind), keys, ids, now); err != nil {
		return fmt.Errorf("credprotect: record verified secret: %w", err)
	}
	if err := endRequest(ctx, tx, t.scope, r.secret, r.id, now); err != nil {
		return err
	}
	res.Recovery = rec
	return nil
}

func insertRecovery(ctx context.Context, tx pgx.Tx, id, identity, submission uuid.UUID, lifted []uuid.UUID,
	now time.Time) error {
	if _, err := tx.Exec(ctx, `
		INSERT INTO credprotect_recoveries (id, identity_id, submission_id, lifted, created_at)
		VALUES ($1, $2, $3, $4, $5)`, id, identity, submission, lifted, now); err != nil {
		return fmt.Errorf("credprotect: record recovery: %w", err)
	}
	return nil
}

// sameIDs compares two sorted id sets.
func sameIDs(a, b []uuid.UUID) bool {
	if len(a) != len(b) {
		return false
	}
	seen := make(map[uuid.UUID]bool, len(a))
	for _, x := range a {
		seen[x] = true
	}
	for _, y := range b {
		if !seen[y] {
			return false
		}
	}
	return true
}

// addRestriction records a restriction on an identity. A nil secret means
// every secret.
func addRestriction(ctx context.Context, tx pgx.Tx, identity uuid.UUID, kind string, secret *Secret,
	reason string, submission uuid.UUID, now time.Time, expires *time.Time) (uuid.UUID, error) {
	id := newID()
	var sk *string
	var keys []string
	var ids [][]byte
	if secret != nil { // pragma: allowlist secret
		k := string(secret.Kind)
		sk = &k
		keys, ids = aliasArrays(*secret)
	}
	var sub *uuid.UUID
	if submission != uuid.Nil {
		sub = &submission
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO credprotect_restrictions
		       (id, identity_id, kind, secret_kind, alias_key_ids, alias_ids, reason, submission_id, created_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		id, identity, kind, sk, keys, ids, reason, sub, now, expires); err != nil {
		return uuid.Nil, fmt.Errorf("credprotect: record %s: %w", kind, err)
	}
	return id, nil
}

// endRequest ends a pending verification request for a secret.
func endRequest(ctx context.Context, tx pgx.Tx, identity uuid.UUID, secret Secret, submission uuid.UUID,
	now time.Time) error {
	keys, ids := aliasArrays(secret)
	if _, err := tx.Exec(ctx, `
		UPDATE credprotect_verification_requests v SET ended_at = $5, ended_by_submission = $6
		 WHERE v.identity_id = $1 AND v.ended_at IS NULL AND `+matchSecret("v."),
		identity, string(secret.Kind), keys, ids, now, submission); err != nil {
		return fmt.Errorf("credprotect: end verification request: %w", err)
	}
	return nil
}

// Expire records unknown for at most 100 submissions past their deadline with no
// outcome, and applies unknown's restrictive effects. It keeps their slots:
// the attempt may still be running (spec C-08). It returns how many it
// expired within the shorter of five seconds and the caller's context.
func (s *Store) Expire(ctx context.Context) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, sweepBatchBudget)
	defer cancel()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("credprotect: begin: %w", err)
	}
	now, err := s.now(ctx, tx)
	if err != nil {
		_ = tx.Rollback(ctx)
		return 0, err
	}
	rows, err := tx.Query(ctx, `
		SELECT id FROM credprotect_submissions WHERE outcome IS NULL AND deadline <= $1
		ORDER BY id LIMIT $2`, now, sweepBatchLimit)
	if err != nil {
		_ = tx.Rollback(ctx)
		return 0, fmt.Errorf("credprotect: find expired: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	_ = tx.Rollback(ctx)
	if err != nil {
		return 0, fmt.Errorf("credprotect: find expired: %w", err)
	}
	n := 0
	for _, id := range ids {
		expired, err := s.expireOne(ctx, id)
		if err != nil {
			return n, err
		}
		if expired {
			n++
		}
	}
	return n, nil
}

// expireOne records unknown for one submission if it still has no outcome
// and its deadline has passed. The conditional update decides, under the
// username's lock: a submission settled since Expire's scan is left alone,
// and gets no second set of effects.
func (s *Store) expireOne(ctx context.Context, id uuid.UUID) (bool, error) {
	expired := false
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		r, err := lockSubmission(ctx, tx, id)
		if err != nil {
			return err
		}
		// After the username lock, as every operation takes them (spec C-16).
		if err := lockKeyringShared(ctx, tx); err != nil {
			return err
		}
		now, err := s.now(ctx, tx)
		if err != nil {
			return err
		}
		var res Result
		expired, err = s.expireLocked(ctx, tx, r, now, &res)
		return err
	})
	return expired, err
}

// expireLocked applies expiry in the caller's transaction, under the
// submission, username and keyring locks. now was sampled after those locks.
func (s *Store) expireLocked(ctx context.Context, tx pgx.Tx, r submissionRow, now time.Time, res *Result) (bool, error) {
	tag, err := tx.Exec(ctx, `
		UPDATE credprotect_submissions SET outcome = 'unknown', outcome_by = 'expiry', outcome_at = $2
		 WHERE id = $1 AND outcome IS NULL AND deadline <= $2`, r.id, now)
	if err != nil {
		return false, fmt.Errorf("credprotect: record unknown: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return false, nil
	}
	return true, s.applyEffects(ctx, tx, r, OutcomeUnknown, true, now, res)
}

// ReleaseIfTerminated releases a submission's slot, and its count in o,
// when a same-domain kernel check proves its registered owner absent
// (spec C-08, C-24). Checkpoint and restore are unsupported. If no outcome
// was recorded, it records unknown first, with its restrictive effects,
// so the slot is never freed while a possible
// rejection is unrecorded. It returns ErrNotTerminated when it cannot
// verify that the owner has ended.
func (s *Store) ReleaseIfTerminated(ctx context.Context, id uuid.UUID) (Result, error) {
	var res Result
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		r, err := lockSubmission(ctx, tx, id)
		if err != nil {
			return err
		}
		// After the username lock, as every operation takes them (spec C-16).
		if err := lockKeyringShared(ctx, tx); err != nil {
			return err
		}
		if r.ended {
			return nil
		}
		owner, err := s.nativeAbsence(ctx, tx, r)
		if err != nil {
			return err
		}
		now, err := s.now(ctx, tx)
		if err != nil {
			return err
		}
		if r.outcome == nil {
			if _, err := tx.Exec(ctx, `
				UPDATE credprotect_submissions SET outcome = 'unknown', outcome_by = 'termination', outcome_at = $2
				 WHERE id = $1 AND outcome IS NULL`, id, now); err != nil {
				return fmt.Errorf("credprotect: record unknown: %w", err)
			}
			if err := s.applyEffects(ctx, tx, r, OutcomeUnknown, true, now, &res); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `
			UPDATE credprotect_submissions SET slot_held = false, ended_at = $2, ended_reason = 'termination'
			 WHERE id = $1`, id, now); err != nil {
			return fmt.Errorf("credprotect: release slot: %w", err)
		}
		if _, err := tx.Exec(ctx, `
            INSERT INTO credprotect_termination_proofs
                (submission_id, owner_registration_id, source, machine_id, boot_id, pid_namespace, proved_at)
            VALUES ($1, $2, 'native_proc', $3, $4, $5, $6)`,
			id, owner.Registration, owner.Machine, owner.BootID, owner.PIDNamespace, now); err != nil {
			return fmt.Errorf("credprotect: record native proof: %w", err)
		}
		res.Released = true
		return nil
	})
	if err != nil {
		return Result{}, err
	}
	return res, nil
}

// Override frees a submission's slot without knowing that its attempt has
// ended. It needs a reason and the operator's confirmation. The submission
// stays counted in o until its owner reports or is verified ended, so an
// identity never has more than K + o transmissions (spec C-08). The
// caller checks the credential:verify permission and audits the action.
func (s *Store) Override(ctx context.Context, id, actor uuid.UUID, reason string, confirmed bool) error {
	if reason == "" || !confirmed || actor == uuid.Nil {
		return ErrOverride
	}
	return s.inTx(ctx, func(tx pgx.Tx) error {
		r, err := lockSubmission(ctx, tx, id)
		if err != nil {
			return err
		}
		// After the username lock, as every operation takes them (spec C-16).
		if err := lockKeyringShared(ctx, tx); err != nil {
			return err
		}
		if !r.slotHeld {
			return nil // already free: ended, or overridden
		}
		// At most one unresolved override may reach an account: a second
		// would open a third possibly counted attempt (spec C-19).
		binding, err := readBinding(ctx, tx, r.id)
		if err != nil {
			return err
		}
		host := r.hostID
		if binding.version == 1 {
			host = &binding.account.host
		}
		unresolved, err := unresolvedConflicting(ctx, tx, r.username, r.identity, r.class, host)
		if err != nil {
			return err
		}
		if len(unresolved) > 0 {
			return fmt.Errorf("%w: overridden attempt %s is unresolved. %s",
				ErrOverrideBound, unresolved[0], LimitUnresolvedOverride)
		}
		now, err := s.now(ctx, tx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE credprotect_submissions
			   SET slot_held = false, overridden_at = $2, override_by = $3, override_reason = $4
			 WHERE id = $1`, id, now, actor, reason); err != nil {
			return fmt.Errorf("credprotect: override: %w", err)
		}
		return nil
	})
}
