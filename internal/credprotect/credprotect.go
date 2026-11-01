// Package credprotect decides whether a secret may be sent to a host. It owns
// identities and their lineage, the restrictions that apply to a secret on
// an identity, one durable reservation per identity, the fence run just
// before a secret reaches a transport, and the conditional settlement of
// each submission's outcome. It sends nothing itself.
//
// Callers prepare an account and one method, reserve before network I/O,
// fence immediately before transmission, and settle afterwards:
//
//	sub, err := store.Reserve(ctx, req)      // refused: send nothing
//	err = store.Fence(ctx, sub.ID, stage, auth) // refused: send nothing
//	... one submission ...
//	_, err = store.Settle(ctx, sub.ID, outcome)
//
// If the store cannot be reached, Reserve fails and the caller must not dial.
//
// Decisions take account locks before row locks. Classification locks both
// old and new account keys in signed numeric order, then rechecks the rows.
// All identities for one normalized username share a root.
//
// Spec system-credential-protection; features/OW-122, contract r2, slice 3.
package credprotect

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Hanalyx/openwatch/internal/credprotect/fingerprint"
)

// Scope is how a credential's account is identified.
type Scope string

const (
	ScopeUnconfirmed Scope = "unconfirmed"
	ScopeLocal       Scope = "local"
	ScopeDirectory   Scope = "directory"
)

// SecretKind is a password or an SSH key.
type SecretKind string

const (
	SecretPassword SecretKind = "password" // pragma: allowlist secret
	SecretKey      SecretKind = "key"      // pragma: allowlist secret
)

// IDLen is the length of a secret identifier.
const IDLen = 32

// Alias is one identifier of a secret: the id of the key that derived it,
// and the identifier itself. For an SSH key the identifier is the SHA-256 of
// the public key and KeyID is empty. For a password it is a keyed
// fingerprint from internal/credprotect/fingerprint, one per key the
// keyring holds (spec C-15).
type Alias struct {
	KeyID string
	ID    [IDLen]byte
}

// Secret identifies a secret by kind and aliases. Two secrets are the same
// when their kinds match and any alias matches. Every row that records a
// secret records all the aliases its writer presented, so callers must
// present the secret's identifier under every key still retained: a row is
// then visible to any caller that shares one key with it (spec C-03).
type Secret struct {
	Kind    SecretKind
	Aliases []Alias
	// Keyring is the fingerprint keyring snapshot the password's aliases
	// were computed from. A password is refused unless it is the keyring as
	// it stands now, so aliases from a stale or damaged keyring are never
	// recorded or matched (spec C-16). Build it with PasswordSecret. Unused
	// for keys.
	Keyring fingerprint.Snapshot
}

// PasswordKeyring identifies passwords. A loaded fingerprint.Keyring is
// the production one; admission refuses any other, because its snapshot
// is not the stored keyring's (spec C-16).
type PasswordKeyring interface {
	Snapshot() fingerprint.Snapshot
	Password(username, password string) []fingerprint.Alias
}

// PasswordSecret identifies a password through a loaded fingerprint
// keyring: an alias under every key it holds, and its snapshot.
func PasswordSecret(kr PasswordKeyring, username, password string) Secret {
	s := Secret{Kind: SecretPassword, Keyring: kr.Snapshot()}
	for _, a := range kr.Password(username, password) {
		s.Aliases = append(s.Aliases, Alias{KeyID: a.KeyID, ID: a.ID})
	}
	return s
}

// KeySecret identifies an SSH key by the SHA-256 of its public key in SSH
// wire format, the input of OpenSSH's SHA256 fingerprint (spec C-03). A
// passphrase change leaves it unchanged.
func KeySecret(publicKey []byte) Secret {
	return Secret{Kind: SecretKey, Aliases: []Alias{{ID: sha256.Sum256(publicKey)}}}
}

// String never reveals an identifier: an identifier is a sensitive equality
// value (spec C-03).
func (s Secret) String() string { return fmt.Sprintf("%s secret", s.Kind) }

// GoString keeps %#v from printing the aliases.
func (s Secret) GoString() string { return s.String() }

func (s Secret) valid() error {
	if s.Kind != SecretPassword && s.Kind != SecretKey {
		return fmt.Errorf("%w: unknown secret kind %q", ErrInvalid, s.Kind)
	}
	if len(s.Aliases) == 0 {
		return fmt.Errorf("%w: secret has no identifier", ErrInvalid)
	}
	if s.Kind == SecretPassword && s.Keyring == (fingerprint.Snapshot{}) {
		return fmt.Errorf("%w: password identified without a keyring snapshot", ErrInvalid)
	}
	return nil
}

// matches reports whether a stored (kind, key id, id) is this secret.
func (s Secret) matches(kind string, keyID string, id []byte) bool {
	if kind != string(s.Kind) {
		return false
	}
	for _, a := range s.Aliases {
		if a.KeyID == keyID && subtle.ConstantTimeCompare(a.ID[:], id) == 1 {
			return true
		}
	}
	return false
}

// Same reports whether two secrets are the same secret.
func (s Secret) Same(o Secret) bool {
	for _, a := range o.Aliases {
		if s.matches(string(o.Kind), a.KeyID, a.ID[:]) {
			return true
		}
	}
	return false
}

// Kind is what a submission is for.
type Kind string

const (
	KindOrdinary     Kind = "ordinary"
	KindVerification Kind = "verification"
)

// Mode is what may be reserved for a secret on an identity.
type Mode string

const (
	ModePaused    Mode = "PAUSED"
	ModeBlocked   Mode = "BLOCKED"
	ModeVerifying Mode = "VERIFYING"
	ModeActive    Mode = "ACTIVE"
)

// Outcome is how a submission ended. Contract r2 section 7.
type Outcome string

const (
	OutcomeVerified           Outcome = "verified"
	OutcomeRejected           Outcome = "rejected"
	OutcomeUnsuccessful       Outcome = "unsuccessful"
	OutcomeUnknown            Outcome = "unknown"
	OutcomeAmbiguous          Outcome = "ambiguous"
	OutcomeUnsupportedProfile Outcome = "unsupported_profile"
	OutcomeNotSubmitted       Outcome = "not_submitted"
	OutcomeLocalDecryptFailed Outcome = "local_decrypt_failed"
)

func (o Outcome) valid() bool {
	switch o {
	case OutcomeVerified, OutcomeRejected, OutcomeUnsuccessful, OutcomeUnknown, OutcomeAmbiguous,
		OutcomeUnsupportedProfile, OutcomeNotSubmitted, OutcomeLocalDecryptFailed:
		return true
	}
	return false
}

// restrictive reports whether an outcome blocks the secret: it may have
// consumed the account's failure budget.
func (o Outcome) restrictive() bool {
	switch o {
	case OutcomeRejected, OutcomeUnsuccessful, OutcomeUnknown, OutcomeAmbiguous, OutcomeUnsupportedProfile:
		return true
	}
	return false
}

// Owner binds a reservation to a registered execution instance. RegisterOwner
// reads the local kernel identity and supplies the random registration ID.
type Owner struct {
	Registration uuid.UUID
	Machine      string
	BootID       string
	PIDNamespace string
	PID          int
	Start        string
}

func (o Owner) identityComplete() bool {
	return o.Machine != "" && o.BootID != "" && o.PIDNamespace != "" && o.PID > 0 && o.Start != ""
}

func (o Owner) complete() bool { return o.Registration != uuid.Nil && o.identityComplete() }

func (o Owner) sameDomain(other Owner) bool {
	return o.Machine == other.Machine && o.BootID == other.BootID && o.PIDNamespace == other.PIDNamespace
}

// clock replaces the database's clock. Only tests can set one: the option
// that does is in a _test.go file, so no production build can select it. A
// Store without one decides with database time (spec C-21).
type clock interface {
	Now() time.Time
}

// Processes answers whether a process still exists on this machine.
type Processes interface {
	// Self reads this process and the domain in which Alive observes PIDs.
	Self() (Owner, error)
	// Alive reports whether a process with this PID and start time exists.
	Alive(pid int, start string) (bool, error)
}

// TxBeginner starts a transaction. *pgxpool.Pool satisfies it.
type TxBeginner interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

// Store is the protection state, kept in PostgreSQL.
type Store struct {
	db          TxBeginner
	clock       clock
	procs       Processes
	sudoSources map[string]*sudoSource
}

// Option configures a Store.
type Option func(*Store)

// WithProcesses sets how process liveness is checked.
func WithProcesses(p Processes) Option { return func(s *Store) { s.procs = p } }

// New returns a Store over db.
func New(db TxBeginner, opts ...Option) *Store {
	s := &Store{db: db, procs: LocalProcesses{}, sudoSources: productionSudoSources}
	for _, o := range opts {
		o(s)
	}
	return s
}

// K is the number of submissions an identity may have holding a slot.
const K = 1

// Cooldown is the least time between a non-verified verification and the
// next request for that secret. It is spacing, not a claim that the account
// has unlocked.
const Cooldown = 15 * time.Minute

// Errors. A refused call changes nothing.
var (
	ErrPaused          = errors.New("credprotect: paused")
	ErrBlocked         = errors.New("credprotect: blocked")
	ErrVerifying       = errors.New("credprotect: verification pending; ordinary work refused")
	ErrNotVerifying    = errors.New("credprotect: nothing to verify")
	ErrSlotBusy        = errors.New("credprotect: another submission holds the identity's slot")
	ErrCooldown        = errors.New("credprotect: cooldown applies")
	ErrAllowanceUsed   = errors.New("credprotect: verification allowance used for this secret")
	ErrFenceRefused    = errors.New("credprotect: fence refused")
	ErrOutcomeConflict = errors.New("credprotect: a different outcome is already recorded")
	ErrNotFound        = errors.New("credprotect: not found")
	ErrClassification  = errors.New("credprotect: classification refused")
	ErrOutstanding     = errors.New("credprotect: a submission is outstanding")
	ErrNotTerminated   = errors.New("credprotect: owner not verified ended")
	ErrOverride        = errors.New("credprotect: an override needs a reason and a confirmation")
	ErrInvalid         = errors.New("credprotect: invalid request")
	// ErrKeyringChanged: the password's aliases were computed from an
	// earlier keyring generation. Reload the keyring and compute them
	// again (spec C-16).
	ErrKeyringChanged = errors.New("credprotect: the fingerprint keyring changed; reload it")
	// ErrKeyringUnavailable: the fingerprint keyring is missing or not
	// initialized, so no password can be checked. Nothing is attempted
	// (spec C-16).
	ErrKeyringUnavailable = errors.New("credprotect: the fingerprint keyring is unavailable")
	// ErrLateralBlock: a block applies that this attempt's own verification
	// cannot lift: one living on a directory identity it is not bound to.
	ErrLateralBlock = errors.New("credprotect: blocked by a directory identity's restriction; verify through it")
	// ErrCandidate: the directory identity is a candidate or retired, and
	// admits nothing.
	ErrCandidate = errors.New("credprotect: directory identity is not usable")
	// ErrStaleAssertion: the usable directory identities changed since the
	// operator's assertion named them.
	ErrStaleAssertion = errors.New("credprotect: assertion no longer covers the usable directory identities")
	// ErrBinding: the attempt or confirmation contradicts a host account's
	// binding.
	ErrBinding = errors.New("credprotect: contradicts the host account's binding")
)

// normalizeUsername is the identity key's username: trimmed, lower-case.
// Lower-casing can only merge accounts, which coordinates more, never less.
func normalizeUsername(u string) string { return strings.ToLower(strings.TrimSpace(u)) }

// lockUsername takes the username's lock until tx ends. Every write in this
// package takes it first.
func lockUsername(ctx context.Context, tx ObservationDBTX, username string) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`,
		"credprotect:"+username); err != nil {
		return fmt.Errorf("credprotect: lock: %w", err)
	}
	return nil
}

// inTx runs fn in a transaction and commits it if fn succeeds.
func (s *Store) inTx(ctx context.Context, fn func(pgx.Tx) error) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("credprotect: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("credprotect: commit: %w", err)
	}
	return nil
}

func newID() uuid.UUID { return uuid.Must(uuid.NewV7()) }

// now is the time the store decides with: the database's clock, sampled with
// clock_timestamp() when it is called. now() would be the transaction's start,
// so a transaction that waited on a lock would still see itself in time.
// Every caller samples after taking its locks and doing its reads (spec C-21).
func (s *Store) now(ctx context.Context, tx pgx.Tx) (time.Time, error) {
	if s.clock != nil {
		return s.clock.Now(), nil
	}
	var t time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&t); err != nil {
		return time.Time{}, fmt.Errorf("credprotect: read database time: %w", err)
	}
	return t, nil
}
