package credprotect

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Request asks to reserve one submission of a secret.
type reservationInput struct {
	CredentialID uuid.UUID
	HostID       uuid.UUID
	Secret       Secret
	Kind         Kind
	// Stage is recorded for attribution only: "ssh", "sudo" and so on. The
	// restrictions are the same for every stage (spec C-03).
	Stage string
	Owner Owner
	// TTL is how long the reservation lasts before expiry records unknown.
	TTL time.Duration
}

// Submission is a reserved submission.
type Submission struct {
	ID       uuid.UUID
	Identity uuid.UUID
	Class    Class
	Kind     Kind
	Deadline time.Time
	Snapshot []uuid.UUID
}

// refusal maps a state to the error a reservation of kind gets, or nil when
// it allows it (spec C-05, C-06).
func refusal(st state, kind Kind) error {
	switch m := st.mode(); {
	case m == ModePaused:
		return ErrPaused
	case st.stuck:
		return ErrLateralBlock
	case m == ModeBlocked:
		return ErrBlocked
	case kind == KindOrdinary && m == ModeVerifying:
		return ErrVerifying
	case kind == KindVerification && m == ModeActive:
		return ErrNotVerifying
	case kind == KindVerification && st.cooldown:
		return ErrCooldown
	case kind == KindVerification && st.allowance:
		return ErrAllowanceUsed
	}
	return nil
}

// conflict is the SQL condition, over a submission s for the same username
// holding a slot, that it may reach the same account as a new attempt for
// the target in $2 (scope), $3 (class) and $4 (host) (spec C-06):
//
//   - a directory attempt conflicts with its own directory and with every
//     unconfirmed attempt;
//   - an unconfirmed attempt conflicts with every unconfirmed and every
//     directory attempt, and with a confirmed-local attempt on its host;
//   - a confirmed-local attempt conflicts with its own host record and with
//     an unconfirmed attempt on its host.
const conflict = `(
	($3 = 'directory' AND (s.identity_id = $2 OR s.class = 'unconfirmed'))
 OR ($3 = 'unconfirmed' AND (s.class IN ('unconfirmed', 'directory')
                             OR (s.class = 'confirmed_local' AND COALESCE(s.host_id, s.bound_host_id) = $4)))
 OR ($3 = 'confirmed_local' AND (s.identity_id = $2 OR (s.class = 'unconfirmed' AND COALESCE(s.host_id, s.bound_host_id) = $4))))`

// checkBinding refuses a directory attempt on a host account that is
// confirmed local, or that another directory already recorded binding
// intent for: one directory per host account (spec C-14).
func checkBinding(ctx context.Context, tx pgx.Tx, t target) error {
	if t.hostRecord != uuid.Nil {
		r, err := readIdentity(ctx, tx, t.hostRecord)
		if err != nil {
			return err
		}
		if r.confirmed {
			return fmt.Errorf("%w: the host account is confirmed local", ErrBinding)
		}
	}
	var bound uuid.UUID
	err := tx.QueryRow(ctx, `
		SELECT directory_id FROM credprotect_directory_bindings WHERE host_id = $1 AND username = $2`,
		t.host, t.username).Scan(&bound)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("credprotect: read binding intent: %w", err)
	}
	if bound != t.scope {
		return fmt.Errorf("%w: another directory identity is bound to this host account", ErrBinding)
	}
	return nil
}

// Reader runs one query on the fence's transaction. It is all of the
// transaction a read callback gets: a callback reads, and cannot commit,
// roll back or start another transaction.
type Reader interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// submissionRow is a submission as stored.
type submissionRow struct {
	id                uuid.UUID
	identity          uuid.UUID
	class             Class
	username          string
	credentialID      *uuid.UUID
	hostID            *uuid.UUID
	kind              Kind
	stage             string
	secret            Secret
	ownerMachine      string
	ownerPID          int
	ownerStart        string
	ownerRegistration *uuid.UUID
	deadline          time.Time
	snapshot          []uuid.UUID
	slotHeld          bool
	ended             bool
	overridden        bool
	outcome           *string
	outcomeBy         *string
	lateOutcome       *string
	tracking          string
	// origin and request: a verification's origin and, for an operator
	// follow-up, its request (spec C-18). NULL for legacy rows.
	origin  *string
	request *uuid.UUID
}

// lockSubmission takes the lock for a submission's username and reads the
// submission under it, row-locked.
func lockSubmission(ctx context.Context, tx pgx.Tx, id uuid.UUID) (submissionRow, error) {
	var username string
	err := tx.QueryRow(ctx, `SELECT username FROM credprotect_submissions WHERE id = $1`, id).Scan(&username)
	if errors.Is(err, pgx.ErrNoRows) {
		return submissionRow{}, fmt.Errorf("%w: submission", ErrNotFound)
	}
	if err != nil {
		return submissionRow{}, fmt.Errorf("credprotect: read submission: %w", err)
	}
	if err := lockUsername(ctx, tx, username); err != nil {
		return submissionRow{}, err
	}
	var r submissionRow
	var secretKind string
	var keyIDs []string
	var ids [][]byte
	err = tx.QueryRow(ctx, `
		SELECT id, identity_id, class, username, credential_id, host_id, kind, secret_kind, alias_key_ids, alias_ids,
		       owner_machine, owner_pid, owner_start, deadline, snapshot, slot_held,
		       ended_at IS NOT NULL, overridden_at IS NOT NULL, outcome, outcome_by, late_outcome,
		       verification_origin, verification_request_id, fence_tracking, owner_registration_id, stage
		  FROM credprotect_submissions WHERE id = $1 FOR UPDATE`, id).Scan(
		&r.id, &r.identity, &r.class, &r.username, &r.credentialID, &r.hostID, &r.kind, &secretKind, &keyIDs, &ids,
		&r.ownerMachine, &r.ownerPID, &r.ownerStart, &r.deadline, &r.snapshot, &r.slotHeld,
		&r.ended, &r.overridden, &r.outcome, &r.outcomeBy, &r.lateOutcome, &r.origin, &r.request, &r.tracking, &r.ownerRegistration, &r.stage)
	if err != nil {
		return submissionRow{}, fmt.Errorf("credprotect: read submission: %w", err)
	}
	if len(keyIDs) != len(ids) || len(ids) == 0 {
		return submissionRow{}, errors.New("credprotect: stored aliases are incomplete")
	}
	r.secret = Secret{Kind: SecretKind(secretKind)}
	for i := range ids {
		if len(ids[i]) != IDLen {
			return submissionRow{}, errors.New("credprotect: stored identifier has the wrong length")
		}
		var a Alias
		a.KeyID = keyIDs[i]
		copy(a.ID[:], ids[i])
		r.secret.Aliases = append(r.secret.Aliases, a)
	}
	return r, nil
}

// targetOf is a submission's recorded target, with its host record and the
// lateral identities read as they are now: the attempt keeps its account
// and coordination scope, and is re-evaluated against current protection
// (spec C-07, C-10).
func (s *Store) targetOf(ctx context.Context, tx pgx.Tx, r submissionRow) (target, error) {
	b, err := readBinding(ctx, tx, r.id)
	if err != nil {
		return target{}, err
	}
	if b.version == 1 {
		return target{class: r.class, scope: r.identity, username: r.username, host: b.account.host, root: b.root, hostRecord: b.hostRecord}, nil
	}

	now, err := s.now(ctx, tx)
	if err != nil {
		return target{}, err
	}
	root, err := ensureRoot(ctx, tx, r.username, now)
	if err != nil {
		return target{}, err
	}
	t := target{class: r.class, scope: r.identity, root: root, username: r.username}
	if r.hostID != nil {
		t.host = *r.hostID
		if t.hostRecord, _, err = hostRecord(ctx, tx, t.host, r.username); err != nil {
			return target{}, err
		}
	}
	return t, nil
}

// FenceStage is the transport step a fence guards, recorded with the first
// passage.
type FenceStage string

// Fence stages. A sudo invocation fences before it launches sudo and again
// at the password prompt; either one admitting it marks the attempt passed,
// because the launch may already reach PAM.
const (
	FenceSSHPassword            FenceStage = "ssh_password"
	FenceSSHPublicKey           FenceStage = "ssh_publickey"
	FenceSSHKeyboardInteractive FenceStage = "ssh_keyboard_interactive"
	FenceSudoLaunch             FenceStage = "sudo_launch"
	FenceSudoPrompt             FenceStage = "sudo_prompt"
)

func (s FenceStage) known() bool {
	switch s {
	case FenceSSHPassword, FenceSSHPublicKey, FenceSSHKeyboardInteractive, FenceSudoLaunch, FenceSudoPrompt:
		return true
	}
	return false
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
