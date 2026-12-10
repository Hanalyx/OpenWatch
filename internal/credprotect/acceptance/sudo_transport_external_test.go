//go:build openwatch_adapter_fixture

package acceptance

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"regexp"
	"strconv"
	"sync/atomic"
	"testing"

	cp "github.com/Hanalyx/openwatch/internal/credprotect"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	gossh "github.com/gliderlabs/ssh"
	cryptossh "golang.org/x/crypto/ssh"
)

// @spec system-ssh-connectivity
// @ac AC-55
// @ac AC-56
func TestDurableSudoAdapter(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-55", func(t *testing.T) { durableAdapterCases(t, false) })
	t.Run("system-ssh-connectivity/AC-56", func(t *testing.T) { durableAdapterCases(t, true) })
}
func durableAdapterCases(t *testing.T, atPrompt bool) {
	for _, action := range []string{"valid", "revoke", "expire"} {
		t.Run(action, func(t *testing.T) {
			var launches, passwords atomic.Int32
			var beforePrompt atomic.Pointer[func()]
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			_, key, keyErr := ed25519.GenerateKey(rand.Reader)
			if keyErr != nil {
				t.Fatal(keyErr)
			}
			signer, keyErr := cryptossh.NewSignerFromKey(key)
			if keyErr != nil {
				t.Fatal(keyErr)
			}
			server := &gossh.Server{HostSigners: []gossh.Signer{signer}, Handler: func(s gossh.Session) {
				launches.Add(1)
				if callback := beforePrompt.Load(); callback != nil {
					(*callback)()
				}
				prompt := regexp.MustCompile(`OWPROMPT-[0-9a-f]{32}:`).FindString(s.RawCommand())
				if prompt == "" {
					_ = s.Exit(1)
					return
				}
				_, _ = io.WriteString(s.Stderr(), prompt)
				b, _ := io.ReadAll(s)
				if len(b) > 0 {
					passwords.Add(1)
				}
				_ = s.Exit(0)
			}, PasswordHandler: func(gossh.Context, string) bool { return true }}
			done := make(chan struct{})
			go func() { defer close(done); _ = server.Serve(listener) }()
			t.Cleanup(func() { _ = server.Close(); _ = listener.Close(); <-done })
			host, portText, _ := net.SplitHostPort(listener.Addr().String())
			port, _ := strconv.Atoi(portText)
			f := cp.NewSudoTransportFixture(t, host, port)
			client, err := cryptossh.Dial("tcp", listener.Addr().String(), &cryptossh.ClientConfig{User: "ops", Auth: []cryptossh.AuthMethod{cryptossh.Password("ssh-fixture")}, HostKeyCallback: cryptossh.FixedHostKey(signer.PublicKey())})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = client.Close() }()
			ctx := context.Background()
			session, err := owssh.NewSudoSession(ctx, client, f.Account, owssh.SudoSessionDependencies{Protection: f.Store, Owner: f.Owner, Profiles: owssh.NewStoredSudoProfiles(f.Store)})
			if err != nil {
				t.Fatal(err)
			}
			v, err := session.ResolveVerification(ctx, owssh.ExecutionLimits{TimeoutMillis: 5000, StdoutBytes: 4096, StderrBytes: 4096})
			if err != nil {
				t.Fatal(err)
			}
			descriptor, err := owssh.DescribeSudoVerification(v)
			if err != nil {
				t.Fatal(err)
			}
			ref := f.Issue(descriptor)
			update := func() {
				switch action {
				case "revoke":
					if err := f.Revoke(ref); err != nil {
						t.Error(err)
					}
				case "expire":
					f.Expire()
				}
			}
			if atPrompt {
				beforePrompt.Store(&update)
			} else {
				update()
			}
			result, err := session.Verify(ctx, v, f.Authentication)
			if action == "valid" {
				if err != nil || !result.PasswordSent || passwords.Load() != 1 || launches.Load() != 1 {
					t.Fatalf("valid durable verify refused: %v %+v", err, result)
				}
				return
			}
			if err == nil || result.PasswordSent || passwords.Load() != 0 {
				t.Fatalf("invalidated profile transmitted: %v %+v", err, result)
			}
			if !atPrompt && launches.Load() != 0 {
				t.Fatal("pre-launch refusal opened command session")
			}
			if atPrompt && launches.Load() != 1 {
				t.Fatal("prompt fixture did not reach launch")
			}
			if !errors.Is(err, owssh.ErrProtected) && !errors.Is(err, owssh.ErrSudoProfile) {
				t.Fatalf("lost refusal identity: %v", err)
			}
		})
	}
}

// @spec system-ssh-connectivity
// @ac AC-57
func TestDurableProfileProductionRefusal(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-57", func(t *testing.T) {
		f := cp.NewSudoTransportFixture(t, "192.0.2.1", 22)
		var digest [32]byte
		digest[0] = 1
		d := cp.SudoDescriptor{FormatVersion: "openwatch/sudo-invocation/v1", Digest: digest, Purpose: cp.SudoVerify, HostID: f.Account.HostID(), Username: f.Account.Username(), Target: "root", Mode: "password"}
		f.Issue(d)
		production := cp.New(f.Pool)
		if _, err := production.ResolveSudoProfile(context.Background(), f.Account, d); !errors.Is(err, cp.ErrSudoEvidenceUnavailable) && !errors.Is(err, cp.ErrSudoProfileUnavailable) {
			t.Fatalf("fixture receipt admitted by production: %v", err)
		}
	})
}
