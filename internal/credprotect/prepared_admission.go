package credprotect

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Request reserves one attempt using store-prepared authentication.
type Request struct {
	Authentication PreparedAuthentication
	Kind           Kind
	Stage          string
	Owner          Owner
	TTL            time.Duration
	Sudo           *SudoAdmission
}

// Reserve revalidates preparation and records its binding before any transmission.
func (s *Store) Reserve(ctx context.Context, b Request) (Submission, error) {
	if !b.Authentication.valid() {
		return Submission{}, ErrInvalid
	}
	a := b.Authentication.Account()
	if b.Sudo == nil && b.Stage == "sudo" {
		return Submission{}, ErrSudoProfileUnavailable
	}
	var admission *SudoAdmission
	if b.Sudo != nil {
		if b.Authentication.Kind() != SecretPassword || b.Stage != "sudo" {
			return Submission{}, ErrSudoProfileUnavailable
		}
		v := *b.Sudo
		admission = &v
		if !sudoKind(b.Kind, v.Descriptor.Purpose) {
			return Submission{}, ErrSudoProfileUnavailable
		}
	}
	r := reservationInput{CredentialID: a.credential, HostID: a.host, Secret: b.Authentication.value.secret, Kind: b.Kind, Stage: b.Stage, Owner: b.Owner, TTL: b.TTL}
	if err := r.Secret.valid(); err != nil {
		return Submission{}, err
	}
	if r.Kind != KindOrdinary && r.Kind != KindVerification {
		return Submission{}, fmt.Errorf("%w: kind %q", ErrInvalid, r.Kind)
	}
	if r.TTL <= 0 || r.Stage == "" || !r.Owner.complete() || r.HostID == uuid.Nil {
		return Submission{}, fmt.Errorf("%w: a reservation needs a host, a TTL, a stage and a complete owner",
			ErrInvalid)
	}
	var sub Submission
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		username := normalizeUsername(a.username)
		var profile sudoProfileRow
		if admission != nil {
			if err := s.sudoAccountLock(ctx, tx, a, false); err != nil {
				return err
			}
			var err error
			profile, err = s.checkSudoProfile(ctx, tx, a, *admission)
			if err != nil {
				return err
			}
		} else if err := lockAccount(ctx, tx, a, "FOR SHARE"); err != nil {
			return err
		}
		if err := registeredOwner(ctx, tx, r.Owner); err != nil {
			return err
		}
		if err := checkKeyring(ctx, tx, r.Secret); err != nil {
			return err
		}
		t, err := s.resolveTarget(ctx, tx, r.CredentialID, r.HostID, username)
		if err != nil {
			return err
		}
		now, err := s.now(ctx, tx)
		if err != nil {
			return err
		}
		if t.class == ClassDirectory {
			if err := checkBinding(ctx, tx, t); err != nil {
				return err
			}
		}
		st, err := readState(ctx, tx, t, r.Secret, now)
		if err != nil {
			return err
		}
		if err := refusal(st, r.Kind); err != nil {
			return err
		}
		var busy bool
		if err := tx.QueryRow(ctx, `
			SELECT EXISTS (SELECT 1 FROM credprotect_submissions s
			                WHERE s.username = $1 AND s.slot_held AND `+conflict+`)`,
			username, t.scope, string(t.class), t.host).Scan(&busy); err != nil {
			return fmt.Errorf("credprotect: check slots: %w", err)
		}
		if busy {
			return ErrSlotBusy
		}
		// A verification's origin is derived here, never chosen by the
		// caller: an operator follow-up when a request is pending for this
		// secret, otherwise the automatic first verification (spec C-18).
		var origin *string
		var request *pendingRequest
		if r.Kind == KindVerification {
			request, err = readPendingRequest(ctx, tx, t.scope, r.Secret)
			if err != nil {
				return err
			}
			o := OriginInitial
			if request != nil {
				o = OriginOperator
				if request.initial != nil {
					if err := prerequisiteHolds(ctx, tx, *request.initial, *request.prerequisite); err != nil {
						return err
					}
				}
			}
			origin = &o
		}
		host := r.HostID
		unresolved, err := unresolvedConflicting(ctx, tx, username, t.scope, t.class, &host)
		if err != nil {
			return err
		}
		if err := checkOverrideBound(unresolved, r.Kind, deref(origin), request); err != nil {
			return err
		}
		var requestID *uuid.UUID
		if request != nil {
			requestID = &request.id
		}
		// The deadline counts from database time sampled after every lock
		// and read above (spec C-21).
		if now, err = s.now(ctx, tx); err != nil {
			return err
		}
		sub = Submission{ID: newID(), Identity: t.scope, Class: t.class, Kind: r.Kind, Deadline: now.Add(r.TTL),
			Snapshot: st.ids()}
		keys, ids := aliasArrays(r.Secret)
		var hostRecord, generation, digest any
		if t.hostRecord != uuid.Nil {
			hostRecord = t.hostRecord
		}
		if r.Secret.Kind == SecretPassword {
			generation = r.Secret.Keyring.Generation
			digest = r.Secret.Keyring.Digest[:]
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO credprotect_submissions
			       (id, identity_id, class, username, credential_id, host_id, kind, stage, secret_kind,
			        alias_key_ids, alias_ids, owner_machine, owner_pid, owner_start, reserved_at, deadline, snapshot,
			        slot_held, verification_origin, verification_request_id, fence_tracking, owner_registration_id, binding_version, bound_host_id, bound_credential_id, bound_hostname, bound_ip, bound_port, bound_login, bound_host_revision, bound_credential_revision, bound_root_id, bound_host_record_id, bound_keyring_generation, bound_keyring_digest)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, true, $18, $19,
			        'unpassed', $20, 1, $21, $22, $23, $24::inet, $25, $26, $27, $28, $29, $30, $31, $32)`,
			sub.ID, t.scope, string(t.class), username, r.CredentialID, r.HostID, string(r.Kind), r.Stage,
			string(r.Secret.Kind), keys, ids, r.Owner.Machine, r.Owner.PID, r.Owner.Start, now, sub.Deadline,
			sub.Snapshot, origin, requestID, r.Owner.Registration, a.host, a.credential, a.hostname, a.ip.String(), int(a.port), a.username, a.hostRevision, a.credentialRevision, t.root, hostRecord, generation, digest)
		// The conflict check above already covers the scope's own slot under
		// the username's lock; uq_credprotect_submissions_slot backs it as a
		// database invariant, and if it ever fires the error refuses too.
		if err != nil {
			return fmt.Errorf("credprotect: reserve: %w", err)
		}
		if admission != nil {
			if err := bindSudoSubmission(ctx, tx, sub.ID, profile); err != nil {
				return err
			}
		}
		if t.class == ClassDirectory {
			if _, err := tx.Exec(ctx, `
				INSERT INTO credprotect_directory_bindings (host_id, username, directory_id, created_at)
				VALUES ($1, $2, $3, $4)
				ON CONFLICT DO NOTHING`, t.host, username, t.scope, now); err != nil {
				return fmt.Errorf("credprotect: record binding intent: %w", err)
			}
		}
		// Every reservation write can wait, including the directory binding.
		// Sample profile expiry after the final write so a late admission
		// rolls back the submission and both bindings together (spec C-34).
		if admission != nil {
			if _, err := s.checkSudoProfile(ctx, tx, a, *admission); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return Submission{}, err
	}
	return sub, nil
}

// Status evaluates admission using the same checked binding as Reserve.
func (s *Store) Status(ctx context.Context, auth PreparedAuthentication) (Status, error) {
	if !auth.valid() {
		return Status{}, ErrInvalid
	}
	a := auth.Account()
	credentialID, hostID, secret := a.credential, a.host, auth.value.secret
	if err := secret.valid(); err != nil {
		return Status{}, err
	}
	var out Status
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		username := normalizeUsername(a.username)
		if err := lockAccount(ctx, tx, a, "FOR SHARE"); err != nil {
			return err
		}
		if err := checkKeyring(ctx, tx, secret); err != nil {
			return err
		}
		t, err := s.resolveTarget(ctx, tx, credentialID, hostID, username)
		if err != nil {
			return err
		}
		st, err := readStateRaw(ctx, tx, t, secret)
		if err != nil {
			return err
		}
		unresolved, err := unresolvedConflicting(ctx, tx, username, t.scope, t.class, &t.host)
		if err != nil {
			return err
		}
		recovery, st, err := s.readRecoveryStatus(ctx, tx, t, secret, st, unresolved)
		if err != nil {
			return err
		}
		out = Status{Mode: st.mode(), Class: t.class, Scope: t.scope, K: K,
			O: len(unresolved), Unresolved: unresolved, Recovery: recovery}
		if len(unresolved) > 0 {
			out.Limit = LimitUnresolvedOverride
		}
		return nil
	})
	if err != nil {
		return Status{}, err
	}
	return out, nil
}

// Resolve returns the account scope after checking the metadata snapshot.
func (s *Store) Resolve(ctx context.Context, a AccountSnapshot) (uuid.UUID, error) {
	credentialID, hostID := a.credential, a.host
	var id uuid.UUID
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		username := normalizeUsername(a.username)
		if err := lockAccount(ctx, tx, a, "FOR SHARE"); err != nil {
			return err
		}
		t, err := s.resolveTarget(ctx, tx, credentialID, hostID, username)
		id = t.scope
		return err
	})
	if err != nil {
		return uuid.Nil, err
	}
	return id, nil
}

// RequestVerification records an operator request for the checked preparation.
func (s *Store) RequestVerification(ctx context.Context, auth PreparedAuthentication,
	actor uuid.UUID, opts ...RequestOption) (uuid.UUID, error) {
	if !auth.valid() {
		return uuid.Nil, ErrInvalid
	}
	a := auth.Account()
	credentialID, hostID, secret := a.credential, a.host, auth.value.secret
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
		username := normalizeUsername(a.username)
		if err := lockAccount(ctx, tx, a, "FOR SHARE"); err != nil {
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

// Fence revalidates recorded and live bindings before admitting transmission.
func (s *Store) Fence(ctx context.Context, id uuid.UUID, stage FenceStage, auth PreparedAuthentication) error {
	return s.fenceObserved(ctx, id, stage, auth, nil)
}
func (s *Store) fenceObserved(ctx context.Context, id uuid.UUID, stage FenceStage,
	auth PreparedAuthentication, observe func(context.Context, Reader) error) error {
	if !stage.known() {
		return fmt.Errorf("%w: unknown fence stage %q", ErrFenceRefused, stage)
	}
	return s.inTx(ctx, func(tx pgx.Tx) error {
		// Pre-read only to choose the lock prefix. Immutable metadata is checked again below.
		prefix, err := readBinding(ctx, tx, id)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrFenceRefused, err)
		}
		if prefix.version != 1 {
			return fmt.Errorf("%w: %w", ErrFenceRefused, ErrAccountBindingMissing)
		}
		if !auth.valid() || prefix.account != auth.Account() {
			return fmt.Errorf("%w: %w", ErrFenceRefused, ErrAccountSnapshotChanged)
		}
		if err := lockUsername(ctx, tx, normalizeUsername(prefix.account.username)); err != nil {
			return err
		}
		var sudoBound bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM credprotect_sudo_submission_bindings WHERE submission_id=$1)`, id).Scan(&sudoBound); err != nil {
			return err
		}
		if sudoBound {
			if err := sudoGuard(ctx, tx, prefix.account.host, false); err != nil {
				return err
			}
		}
		if err := recheckAccount(ctx, tx, prefix.account, "FOR SHARE"); err != nil {
			return fmt.Errorf("%w: %w", ErrFenceRefused, err)
		}
		r, err := lockSubmission(ctx, tx, id)
		if err != nil {
			return err
		}
		expires, err := s.checkSudoSubmission(ctx, tx, id, auth.Account(), stage, r.kind, r.stage)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrFenceRefused, err)
		}
		b, err := readBinding(ctx, tx, id)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrFenceRefused, err)
		}
		if err := compareBinding(b, r, auth); err != nil {
			return err
		}
		if err := recheckAccount(ctx, tx, auth.Account(), "FOR SHARE"); err != nil {
			return fmt.Errorf("%w: %w", ErrFenceRefused, err)
		}
		if observe != nil {
			if err := observe(ctx, tx); err != nil {
				return fmt.Errorf("%w: %w", ErrFenceRefused, err)
			}
		}
		current, err := readBoundCurrent(ctx, tx, auth)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrFenceRefused, err)
		}
		if err := checkKeyring(ctx, tx, current.secret); err != nil {
			return err
		}

		now, err := s.now(ctx, tx)
		if err != nil {
			return err
		}
		switch {
		case !r.slotHeld:
			return fmt.Errorf("%w: the submission no longer holds its slot", ErrFenceRefused)
		case !now.Before(r.deadline):
			return fmt.Errorf("%w: the reservation's deadline has passed", ErrFenceRefused)
		case current.secret.valid() != nil || !current.secret.Same(r.secret):
			return fmt.Errorf("%w: the credential's secret changed", ErrFenceRefused)
		case normalizeUsername(b.account.username) != r.username:
			// Binding changes cannot happen meanwhile: they wait while this
			// submission holds its slot.
			return fmt.Errorf("%w: the credential's username changed", ErrFenceRefused)
		}
		t, err := s.targetOf(ctx, tx, r)
		if err != nil {
			return err
		}
		st, err := readState(ctx, tx, t, r.secret, now)
		if err != nil {
			return err
		}
		if err := refusal(st, r.kind); err != nil {
			return fmt.Errorf("%w: %w", ErrFenceRefused, err)
		}
		// A restriction that applies now and was not in the snapshot refuses
		// the transmission, whatever the mode: a verification pending on an
		// earlier request stays VERIFYING after a new block, but its secret
		// must not be sent past that block (spec C-07).
		snap := make(map[uuid.UUID]bool, len(r.snapshot))
		for _, id := range r.snapshot {
			snap[id] = true
		}
		for _, x := range st.applies {
			if !snap[x.id] {
				return fmt.Errorf("%w: a %s applies that was not in force at reserve", ErrFenceRefused, x.kind)
			}
		}
		// The override bound and a follow-up's prerequisite, rechecked: an
		// override recorded since reserve can refuse this transmission
		// (spec C-19).
		var request *pendingRequest
		if r.request != nil {
			request, err = readRequest(ctx, tx, *r.request)
			if err != nil {
				return err
			}
			if request.initial != nil {
				if err := prerequisiteHolds(ctx, tx, *request.initial, *request.prerequisite); err != nil {
					return fmt.Errorf("%w: %w", ErrFenceRefused, err)
				}
			}
		}
		unresolved, err := unresolvedConflicting(ctx, tx, r.username, r.identity, r.class, r.hostID)
		if err != nil {
			return err
		}
		if err := checkOverrideBound(unresolved, r.kind, deref(r.origin), request); err != nil {
			return fmt.Errorf("%w: %w", ErrFenceRefused, err)
		}
		// Any read above can wait on a lock, so the deadline is checked again
		// with time sampled after the last of them, before admitting. The
		// earlier check uses an earlier time, which only errs toward the
		// restrictive side (spec C-21).
		if now, err = s.now(ctx, tx); err != nil {
			return err
		}
		if !now.Before(r.deadline) {
			return fmt.Errorf("%w: the reservation's deadline has passed", ErrFenceRefused)
		}
		if !expires.IsZero() && !now.Before(expires) {
			return fmt.Errorf("%w: %w", ErrFenceRefused, ErrSudoProfileStale)
		}
		if _, err := tx.Exec(ctx, `
			UPDATE credprotect_submissions
			   SET fence_tracking = 'passed', fence_passed_at = $2, fence_stage = $3
			 WHERE id = $1 AND fence_tracking = 'unpassed'`, id, now, string(stage)); err != nil {
			return fmt.Errorf("credprotect: record fence passage: %w", err)
		}
		// The passage write can also wait on a lock. Refuse and roll it back
		// if that wait carried the fence past its deadline (spec C-21).
		if now, err = s.now(ctx, tx); err != nil {
			return err
		}
		if !now.Before(r.deadline) {
			return fmt.Errorf("%w: the reservation's deadline has passed", ErrFenceRefused)
		}
		if !expires.IsZero() && !now.Before(expires) {
			return fmt.Errorf("%w: %w", ErrFenceRefused, ErrSudoProfileStale)
		}
		return nil
	})
}
