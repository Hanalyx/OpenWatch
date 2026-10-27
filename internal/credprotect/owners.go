package credprotect

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// RegisterOwner records a fresh execution-instance ID and the local kernel's
// full process identity. Call once at process startup and use its result for
// reservations. A failed or uncertain commit returns no usable registration.
// Registration alone makes no claim that any other process has ended.
func (s *Store) RegisterOwner(ctx context.Context) (Owner, error) {
	owner, err := s.procs.Self()
	if err != nil {
		return Owner{}, fmt.Errorf("credprotect: read own identity: %w", err)
	}
	if !owner.identityComplete() {
		return Owner{}, fmt.Errorf("%w: incomplete execution identity", ErrInvalid)
	}
	owner.Registration = newID()
	err = s.inTx(ctx, func(tx pgx.Tx) error {
		if err := lockOwnerMachine(ctx, tx, owner.Machine); err != nil {
			return err
		}
		now, err := s.now(ctx, tx)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO credprotect_owner_registrations
            (id, machine_id, boot_id, pid_namespace, pid, start_time, registered_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7)`, owner.Registration, owner.Machine,
			owner.BootID, owner.PIDNamespace, owner.PID, owner.Start, now)
		return err
	})
	if err != nil {
		return Owner{}, fmt.Errorf("credprotect: register owner: %w", err)
	}
	return owner, nil
}

// Registration and proof take the same machine lock. A concurrent duplicate
// registration cannot slip between the duplicate check and the proof commit.
// Proof takes this after the username, submission and keyring locks;
// registration takes only this lock, so it cannot reverse that order.
func lockOwnerMachine(ctx context.Context, tx pgx.Tx, machine string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "credprotect-owner:"+machine)
	return err
}

func readOwner(ctx context.Context, tx pgx.Tx, id uuid.UUID) (Owner, error) {
	o := Owner{Registration: id}
	err := tx.QueryRow(ctx, `SELECT machine_id, boot_id, pid_namespace, pid, start_time
        FROM credprotect_owner_registrations WHERE id = $1`, id).Scan(
		&o.Machine, &o.BootID, &o.PIDNamespace, &o.PID, &o.Start)
	return o, err
}

func registeredOwner(ctx context.Context, tx pgx.Tx, want Owner) error {
	got, err := readOwner(ctx, tx, want.Registration)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && got != want) {
		return fmt.Errorf("%w: owner registration does not match", ErrInvalid)
	}
	return err
}

func (s *Store) nativeAbsence(ctx context.Context, tx pgx.Tx, r submissionRow) (Owner, error) {
	if r.ownerRegistration != nil {
		if err := lockOwnerMachine(ctx, tx, r.ownerMachine); err != nil {
			return Owner{}, err
		}
	}
	return s.observeNativeAbsence(ctx, tx, r)
}

// observeNativeAbsence is a diagnostic read, never a persisted proof. The
// proof writer takes the machine lock before calling it; status does not
// take machine locks or assert that this observation authorizes release.
func (s *Store) observeNativeAbsence(ctx context.Context, tx pgx.Tx, r submissionRow) (Owner, error) {
	refuse := func(reason EvidenceReason) (Owner, error) { return Owner{}, &nativeProofRefusal{reason: reason} }
	if r.ownerRegistration == nil {
		return refuse(EvidenceLegacyOwner)
	}
	owner, err := readOwner(ctx, tx, *r.ownerRegistration)
	if errors.Is(err, pgx.ErrNoRows) {
		return refuse(EvidenceRegistrationMissing)
	}
	if err != nil {
		return Owner{}, err
	}
	if !owner.complete() || owner.Machine != r.ownerMachine || owner.PID != r.ownerPID || owner.Start != r.ownerStart {
		return refuse(EvidenceRegistrationMismatch)
	}
	var duplicate bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM credprotect_owner_registrations
        WHERE machine_id = $1 AND boot_id <> $2)`, owner.Machine, owner.BootID).Scan(&duplicate); err != nil {
		return Owner{}, err
	}
	if duplicate {
		return refuse(EvidenceConflictingBoots)
	}
	local, err := s.procs.Self()
	if err != nil || !local.identityComplete() || !owner.sameDomain(local) {
		return refuse(EvidenceDomainMismatch)
	}
	alive, err := s.procs.Alive(owner.PID, owner.Start)
	if err != nil {
		return refuse(EvidenceProcessUnreadable)
	}
	if alive {
		return refuse(EvidenceOwnerPresent)
	}
	// Refuse if /proc became unavailable or its domain changed during the read.
	after, err := s.procs.Self()
	if err != nil || !after.identityComplete() || !owner.sameDomain(after) {
		return refuse(EvidenceDomainChanged)
	}
	return owner, nil
}

// CheckOwner verifies a retained registration without creating or refreshing it.
// Reserve repeats this check in its own admission transaction.
func (s *Store) CheckOwner(ctx context.Context, owner Owner) error {
	if !owner.complete() {
		return ErrInvalid
	}
	return s.inTx(ctx, func(tx pgx.Tx) error { return registeredOwner(ctx, tx, owner) })
}
