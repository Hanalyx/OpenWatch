package ssh

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credential"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/google/uuid"
	cryptossh "golang.org/x/crypto/ssh"
)

// The old exchange cases retain their notation, but all opaque values are
// minted by the real store from encrypted database rows before transport.
type fixtureProtectedOptions struct {
	Mode                 Mode
	Store                KnownHostsStore
	Timeout              time.Duration
	Protection           Protection
	CredentialID, HostID uuid.UUID
	Secret               string
	Keyring              credprotect.PasswordKeyring
	PasswordMethod       string
	Kind                 credprotect.Kind
	Owner                credprotect.Owner
	TTL                  time.Duration
	Current              func(context.Context, credprotect.Reader) (*credential.Credential, error)
	Fixture              *protectedFixture
}
type fixtureProtectedSudoOptions struct {
	Mode         ProtectedSudoMode
	Auth         fixtureProtectedOptions
	Profile      *ValidatedSudoProfile
	Timeout      time.Duration
	CaptureLimit int
}

func (o fixtureProtectedOptions) production() ProtectedOptions {
	return ProtectedOptions{Mode: o.Mode, Store: o.Store, Timeout: o.Timeout, Protection: o.Protection, PasswordMethod: o.PasswordMethod, Kind: o.Kind, Owner: o.Owner, TTL: o.TTL}
}

type fixturePreparedSource struct {
	current func(context.Context, credprotect.Reader) (*credential.Credential, error)
}

var fixtureSources sync.Map

type fixtureRecordedRequest struct {
	credprotect.Request
	Secret               credprotect.Secret
	CredentialID, HostID uuid.UUID
}

func fixtureSecret(p credprotect.PreparedAuthentication, c *credential.Credential) credprotect.Secret {
	if c == nil || c.Username != p.Account().Username() {
		return credprotect.Secret{}
	}
	if p.Kind() == credprotect.SecretPassword {
		return credprotect.PasswordSecret(testKeyring, c.Username, c.Password)
	}
	signer, err := parseSigner([]byte(c.PrivateKey), c.PrivateKeyPassphrase)
	if err != nil {
		return credprotect.Secret{}
	}
	return credprotect.KeySecret(signer.PublicKey().Marshal())
}
func (f *protectedFixture) stage(t *testing.T, host string, port int, c *credential.Credential, kind string) (credprotect.AccountSnapshot, credprotect.PreparedAuthentication, error) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	ctx := context.Background()
	if c == nil {
		c = activePassword("ops", "P1")
	}
	if _, err := f.pool.Exec(ctx, `UPDATE hosts SET ip_address=$2::inet,port=$3 WHERE id=$1`, f.hostID, host, port); err != nil {
		return credprotect.AccountSnapshot{}, credprotect.PreparedAuthentication{}, err
	}
	a, err := f.store.PrepareAccount(ctx, f.hostID, f.credID)
	if err != nil {
		return a, credprotect.PreparedAuthentication{}, err
	}
	if kind == "" {
		return a, credprotect.PreparedAuthentication{}, nil
	}
	key := fmt.Sprintf("%s/%d/%s/%s/%s/%s", host, port, kind, c.Username, c.Password, c.PrivateKey)
	if p, ok := f.prepared[key]; ok {
		return p.Account(), p, nil
	}
	stored, err := credential.GetByIDWith(ctx, f.pool, f.credID)
	if err != nil {
		return a, credprotect.PreparedAuthentication{}, err
	}
	patch := credential.UpdateParams{ID: f.credID}
	if stored.Username != c.Username {
		patch.Username = &c.Username
	}
	if kind == SecretKindPassword && stored.Password != c.Password {
		method := credential.AuthPassword
		patch.Password = &c.Password
		patch.AuthMethod = &method
	}
	if kind == SecretKindKey && (stored.PrivateKey != c.PrivateKey || stored.PrivateKeyPassphrase != c.PrivateKeyPassphrase) {
		method := credential.AuthSSHKey
		patch.PrivateKey = &c.PrivateKey
		patch.PrivateKeyPassphrase = &c.PrivateKeyPassphrase
		patch.AuthMethod = &method
	}
	if patch.Username != nil || patch.Password != nil || patch.PrivateKey != nil {
		if _, err := credential.NewService(f.pool).Update(ctx, patch); err != nil {
			return a, credprotect.PreparedAuthentication{}, err
		}
	}
	a, err = f.store.PrepareAccount(ctx, f.hostID, f.credID)
	if err != nil {
		return a, credprotect.PreparedAuthentication{}, err
	}
	var p credprotect.PreparedAuthentication
	if kind == SecretKindPassword {
		p, err = f.store.PrepareAuthentication(ctx, a, credprotect.SecretPassword, &f.keyring)
	} else {
		p, err = f.store.PrepareAuthentication(ctx, a, credprotect.SecretKey, nil)
	}
	if err == nil {
		f.prepared[key] = p
	}
	return a, p, err
}
func fixtureProtectedDial(t *testing.T, ctx context.Context, host string, port int, c *credential.Credential, o fixtureProtectedOptions) (*cryptossh.Client, ProtectedResult, error) {
	t.Helper()
	f := o.Fixture
	if f == nil {
		user := "ops"
		if c != nil {
			user = c.Username
		}
		f = newProtectedFixture(t, user)
	}
	_, p, err := f.stage(t, host, port, c, o.Secret)
	if err != nil {
		result := ProtectedResult{Report: AuthReport{Outcomes: map[string]OutcomeKind{o.Secret: OutcomeNotSubmitted}}}
		if o.Secret == SecretKindKey && isLocalDecryptFailure(err) {
			result.Report.Outcomes[o.Secret] = OutcomeLocalDecryptFailed
		}
		return nil, result, fmt.Errorf("%w: %w", ErrProtected, err)
	}
	read := o.Current
	if read == nil {
		read = func(context.Context, credprotect.Reader) (*credential.Credential, error) { return c, nil }
	}
	fixtureSources.Store(p, fixturePreparedSource{current: read})
	return ProtectedDial(ctx, p, o.production())
}
func fixtureProtectedSudo(t *testing.T, ctx context.Context, client *cryptossh.Client, c *credential.Credential, command string, o fixtureProtectedSudoOptions) (SudoResult, error) {
	t.Helper()
	if client == nil {
		return SudoResult{}, errors.New("nil test client")
	}
	host, portText, err := net.SplitHostPort(client.RemoteAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	f := o.Auth.Fixture
	if f == nil {
		user := client.User()
		if c != nil {
			user = c.Username
		}
		f = newProtectedFixture(t, user)
	}
	kind := SecretKindPassword
	if o.Mode == SudoCachedOnly {
		kind = ""
	}
	if c == nil {
		c = activePassword(client.User(), "P1")
	}
	a, p, err := f.stage(t, host, port, c, kind)
	if err != nil {
		return SudoResult{}, fmt.Errorf("%w: %w", ErrProtected, err)
	}
	read := o.Auth.Current
	if read == nil {
		read = func(context.Context, credprotect.Reader) (*credential.Credential, error) { return c, nil }
	}
	fixtureSources.Store(p, fixturePreparedSource{current: read})
	auth := o.Auth.production()
	if auth.Protection == nil {
		auth.Protection = f.store
	}
	if o.Profile != nil && o.Profile.HostID == o.Auth.HostID {
		o.Profile.HostID = a.HostID()
	}
	return ProtectedSudo(ctx, client, a, command, ProtectedSudoOptions{Mode: o.Mode, Auth: auth, PasswordAuthentication: p, Profile: o.Profile, Timeout: o.Timeout, CaptureLimit: o.CaptureLimit})
}

type fixtureCurrent struct {
	Active bool
	Secret credprotect.Secret
}
