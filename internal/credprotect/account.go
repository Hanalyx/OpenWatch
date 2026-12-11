package credprotect

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/netip"

	"github.com/Hanalyx/openwatch/internal/credential"
	"github.com/Hanalyx/openwatch/internal/credprotect/fingerprint"
	"github.com/Hanalyx/openwatch/internal/sshkey"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	cryptossh "golang.org/x/crypto/ssh"
)

// Account and classification refusals preserve errors.Is identity.
var (
	ErrAccountSnapshotChanged = errors.New("credprotect: account snapshot changed")
	ErrAccountBindingMissing  = errors.New("credprotect: account binding missing")
	ErrClassificationChanged  = errors.New("credprotect: classification changed")
	ErrClassificationHistory  = errors.New("credprotect: classification history invalid")
)

// AccountSnapshot binds an eligible credential to an exact login and endpoint.
// Only Store preparation creates a usable value. It carries no decrypted secrets.
type AccountSnapshot struct {
	host, credential                 uuid.UUID
	hostRevision, credentialRevision int64
	username, hostname               string
	ip                               netip.Addr
	port                             uint16
	sealed                           bool
}
type preparedValue struct {
	account    AccountSnapshot
	credential credential.Credential
	secret     Secret
	ring       *fingerprint.Keyring
}

// PreparedAuthentication owns one selected method and its checked account.
// It is process-local and cannot be serialized or constructed by callers.
type PreparedAuthentication struct{ value *preparedValue }

// HostID returns the pinned host.
func (a AccountSnapshot) HostID() uuid.UUID { return a.host }

// CredentialID returns the pinned credential.
func (a AccountSnapshot) CredentialID() uuid.UUID { return a.credential }

// Username returns the exact effective transport login.
func (a AccountSnapshot) Username() string { return a.username }

// Endpoint returns the pinned IP and port.
func (a AccountSnapshot) Endpoint() (netip.Addr, uint16) { return a.ip, a.port }

// Account returns the checked metadata snapshot.
func (p PreparedAuthentication) Account() AccountSnapshot {
	if p.value == nil {
		return AccountSnapshot{}
	}
	return p.value.account
}

// Kind returns the selected secret-bearing method family.
func (p PreparedAuthentication) Kind() SecretKind {
	if p.value == nil {
		return ""
	}
	return p.value.secret.Kind
}
func (a AccountSnapshot) valid() bool {
	return a.sealed && a.host != uuid.Nil && a.credential != uuid.Nil && a.hostRevision > 0 && a.credentialRevision > 0 && normalizeUsername(a.username) != "" && a.ip.IsValid() && a.port > 0
}

// Format redacts account metadata from formatted output.
func (a AccountSnapshot) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, "account snapshot") }

// Format redacts all authentication material.
func (p PreparedAuthentication) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "prepared authentication")
}

// MarshalJSON refuses persistence of process-local snapshots.
func (a AccountSnapshot) MarshalJSON() ([]byte, error) { return nil, ErrInvalid }

// MarshalJSON refuses persistence of authentication material.
func (p PreparedAuthentication) MarshalJSON() ([]byte, error) { return nil, ErrInvalid }

// UnmarshalJSON clears the receiver and refuses caller-created snapshots.
func (a *AccountSnapshot) UnmarshalJSON([]byte) error { *a = AccountSnapshot{}; return ErrInvalid }

// UnmarshalJSON clears the receiver and refuses caller-created preparations.
func (p *PreparedAuthentication) UnmarshalJSON([]byte) error {
	*p = PreparedAuthentication{}
	return ErrInvalid
}
func (p PreparedAuthentication) valid() bool {
	return p.value != nil && p.value.account.valid() && p.value.secret.valid() == nil
}

// TransportCredential returns an owned copy containing only the selected method.
func (p PreparedAuthentication) TransportCredential() (*credential.Credential, error) {
	if !p.valid() {
		return nil, ErrInvalid
	}
	c := p.value.credential
	if c.ScopeID != nil {
		id := *c.ScopeID
		c.ScopeID = &id
	}
	return &c, nil
}

func readAccount(ctx context.Context, q Reader, host, cred uuid.UUID, hostLock, credLock string) (AccountSnapshot, error) {
	a := AccountSnapshot{host: host, credential: cred}
	var ip string
	var port int
	var override *string
	var deleted bool
	err := q.QueryRow(ctx, `SELECT hostname,host(ip_address),port,username,deleted_at IS NOT NULL,auth_revision FROM hosts WHERE id=$1 `+hostLock, host).Scan(&a.hostname, &ip, &port, &override, &deleted, &a.hostRevision)
	if errors.Is(err, pgx.ErrNoRows) || deleted {
		return AccountSnapshot{}, ErrAccountSnapshotChanged
	}
	if err != nil {
		return AccountSnapshot{}, fmt.Errorf("credprotect: read host: %w", err)
	}
	var scope string
	var scopeID *uuid.UUID
	var active bool
	err = q.QueryRow(ctx, `SELECT username,scope,scope_id,is_active,auth_revision FROM credentials WHERE id=$1 `+credLock, cred).Scan(&a.username, &scope, &scopeID, &active, &a.credentialRevision)
	if errors.Is(err, pgx.ErrNoRows) {
		return AccountSnapshot{}, ErrAccountSnapshotChanged
	}
	if err != nil {
		return AccountSnapshot{}, fmt.Errorf("credprotect: read credential metadata: %w", err)
	}
	if !active || !(scope == "system" && scopeID == nil || scope == "host" && scopeID != nil && *scopeID == host) {
		return AccountSnapshot{}, ErrAccountSnapshotChanged
	}
	if override != nil && *override != "" {
		a.username = *override
	}
	a.ip, err = netip.ParseAddr(ip)
	if err != nil {
		return AccountSnapshot{}, ErrInvalid
	}
	a.ip = a.ip.Unmap()
	if port < 1 || port > 65535 {
		return AccountSnapshot{}, ErrInvalid
	}
	a.port = uint16(port)
	a.sealed = true
	if !a.valid() {
		return AccountSnapshot{}, ErrInvalid
	}
	return a, nil
}
func lockAccount(ctx context.Context, tx pgx.Tx, a AccountSnapshot, credentialLock string) error {
	if !a.valid() {
		return ErrInvalid
	}
	if err := lockUsername(ctx, tx, normalizeUsername(a.username)); err != nil {
		return err
	}
	return recheckAccount(ctx, tx, a, credentialLock)
}
func recheckAccount(ctx context.Context, q Reader, a AccountSnapshot, credentialLock string) error {
	current, err := readAccount(ctx, q, a.host, a.credential, "FOR SHARE", credentialLock)
	if err != nil {
		return err
	}
	if current != a {
		return ErrAccountSnapshotChanged
	}
	return nil
}

// PrepareAccount pins an eligible account without decrypting any material.
// A zero credential selects the current host credential or system default once.
func (s *Store) PrepareAccount(ctx context.Context, host, cred uuid.UUID) (AccountSnapshot, error) {
	if host == uuid.Nil {
		return AccountSnapshot{}, ErrInvalid
	}
	var a AccountSnapshot
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		var err error
		if cred == uuid.Nil {
			cred, err = credential.SelectIDWith(ctx, tx, host)
			if err != nil {
				return err
			}
		}
		a, err = readAccount(ctx, tx, host, cred, "", "")
		if err != nil {
			return err
		}
		return lockAccount(ctx, tx, a, "FOR SHARE")
	})
	if err != nil {
		return AccountSnapshot{}, err
	}
	return a, nil
}

// CheckAccount revalidates metadata without decryption or admission.
func (s *Store) CheckAccount(ctx context.Context, a AccountSnapshot) error {
	return s.inTx(ctx, func(tx pgx.Tx) error { return lockAccount(ctx, tx, a, "FOR SHARE") })
}
func identifyMaterial(ctx context.Context, q Reader, a AccountSnapshot, kind SecretKind, ring *fingerprint.Keyring) (credential.Credential, Secret, error) {
	c, err := credential.GetByIDWith(ctx, q, a.credential)
	if err != nil {
		return credential.Credential{}, Secret{}, err
	}
	c.Username = a.username
	switch kind {
	case SecretPassword:
		if ring == nil || c.Password == "" || (c.AuthMethod != credential.AuthPassword && c.AuthMethod != credential.AuthBoth) {
			return credential.Credential{}, Secret{}, ErrInvalid
		}
		secret := PasswordSecret(*ring, normalizeUsername(a.username), c.Password)
		c.PrivateKey = ""
		c.PrivateKeyPassphrase = ""
		c.AuthMethod = credential.AuthPassword
		return *c, secret, nil
	case SecretKey:
		if ring != nil || c.PrivateKey == "" || (c.AuthMethod != credential.AuthSSHKey && c.AuthMethod != credential.AuthBoth) {
			return credential.Credential{}, Secret{}, ErrInvalid
		}
		signer, err := sshkey.ParseSigner([]byte(c.PrivateKey), c.PrivateKeyPassphrase)
		if err != nil {
			var missing *cryptossh.PassphraseMissingError
			if errors.Is(err, x509.IncorrectPasswordError) || errors.As(err, &missing) {
				return credential.Credential{}, Secret{}, fmt.Errorf("%w: %w", ErrLocalKeyDecryptFailed, err)
			}
			return credential.Credential{}, Secret{}, err
		}
		if err := sshkey.CheckStrength(signer.PublicKey()); err != nil {
			return credential.Credential{}, Secret{}, err
		}
		c.Password = ""
		c.AuthMethod = credential.AuthSSHKey
		return *c, KeySecret(signer.PublicKey().Marshal()), nil
	default:
		return credential.Credential{}, Secret{}, ErrInvalid
	}
}

// PrepareAuthentication decrypts and identifies one method after checking a.
// Passwords require a loaded keyring; keys require a nil keyring.
func (s *Store) PrepareAuthentication(ctx context.Context, a AccountSnapshot, kind SecretKind, ring *fingerprint.Keyring) (PreparedAuthentication, error) {
	var p PreparedAuthentication
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		if err := lockAccount(ctx, tx, a, "FOR SHARE"); err != nil {
			return err
		}
		c, secret, err := identifyMaterial(ctx, tx, a, kind, ring)
		if err != nil {
			return err
		}
		if err = checkKeyring(ctx, tx, secret); err != nil {
			return err
		}
		var ownedRing *fingerprint.Keyring
		if ring != nil {
			r := *ring
			ownedRing = &r
		}
		p = PreparedAuthentication{value: &preparedValue{account: a, credential: c, secret: secret, ring: ownedRing}}
		return nil
	})
	if err != nil {
		return PreparedAuthentication{}, err
	}
	return p, nil
}

type boundCurrent struct {
	account AccountSnapshot
	secret  Secret
}

func readBoundCurrent(ctx context.Context, q Reader, p PreparedAuthentication) (boundCurrent, error) {
	if !p.valid() {
		return boundCurrent{}, ErrInvalid
	}
	if err := recheckAccount(ctx, q, p.Account(), "FOR SHARE"); err != nil {
		return boundCurrent{}, err
	}
	_, secret, err := identifyMaterial(ctx, q, p.Account(), p.Kind(), p.value.ring)
	if err != nil {
		return boundCurrent{}, err
	}
	if !secret.Same(p.value.secret) {
		return boundCurrent{}, ErrAccountSnapshotChanged
	}
	return boundCurrent{account: p.Account(), secret: secret}, nil
}

// ErrLocalKeyDecryptFailed identifies only a missing or incorrect key passphrase.
var ErrLocalKeyDecryptFailed = errors.New("credprotect: private key passphrase unavailable or incorrect")

// AuthenticationMethods contains declared method metadata, not admission.
type AuthenticationMethods struct{ Key, Password bool }

// AuthenticationMethods reads the pinned declared method without decryption.
func (s *Store) AuthenticationMethods(ctx context.Context, a AccountSnapshot) (AuthenticationMethods, error) {
	var methods AuthenticationMethods
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		if e := lockAccount(ctx, tx, a, "FOR SHARE"); e != nil {
			return e
		}
		var method string
		if e := tx.QueryRow(ctx, `SELECT auth_method FROM credentials WHERE id=$1`, a.credential).Scan(&method); e != nil {
			return e
		}
		switch credential.AuthMethod(method) {
		case credential.AuthPassword:
			methods.Password = true
		case credential.AuthSSHKey:
			methods.Key = true
		case credential.AuthBoth:
			methods.Key = true
			methods.Password = true
		default:
			return ErrInvalid
		}
		return nil
	})
	if err != nil {
		return AuthenticationMethods{}, err
	}
	return methods, nil
}
