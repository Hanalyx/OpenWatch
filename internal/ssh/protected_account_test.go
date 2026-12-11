package ssh

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/secretkey"
	gossh "github.com/gliderlabs/ssh"
	cryptossh "golang.org/x/crypto/ssh"
)

// @spec system-ssh-connectivity
// @ac AC-41
func TestProtectedAccountOverride(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-41", func(t *testing.T) {
		host, port, got := startCountingServer(t, countingServer{password: "right", offerPassword: true})
		f := newProtectedFixture(t, "credentialA")
		if _, err := f.pool.Exec(context.Background(), `UPDATE hosts SET username='overrideB',ip_address=$2::inet,port=$3 WHERE id=$1`, f.hostID, host, port); err != nil {
			t.Fatal(err)
		}
		c := activePassword("credentialA", "right")
		client, _, err := fixtureProtectedDial(t, context.Background(), host, port, c, f.opts(c, credprotect.KindVerification))
		if err != nil {
			t.Fatal(err)
		}
		client.Close()
		got.mu.Lock()
		defer got.mu.Unlock()
		if len(got.usernames) != 1 || got.usernames[0] != "overrideB" {
			t.Fatalf("wire username=%v, expected inventory overrideB", got.usernames)
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-42
func TestProtectedCachedAccountMismatch(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-42", func(t *testing.T) {
		var commands atomic.Int32
		client := sudoTestClient(t, func(s gossh.Session) { commands.Add(1); _ = s.Exit(0) })
		result, err := fixtureProtectedSudo(t, context.Background(), client, activePassword("different-user", "right"), "true", fixtureProtectedSudoOptions{Mode: SudoCachedOnly})
		if err == nil || result.CommandStarted || commands.Load() != 0 {
			t.Fatalf("wrong-account cached sudo launched: commands=%d started=%v err=%v", commands.Load(), result.CommandStarted, err)
		}
	})
}

// @spec system-credential-protection
// @ac AC-77
func TestProtectionBoundTransport(t *testing.T) {
	t.Run("system-credential-protection/AC-77", func(t *testing.T) { boundTransportCases(t) })
}

// @spec system-ssh-connectivity
// @ac AC-41
func TestProtectedBoundMethodsAndStalePreparation(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-41", func(t *testing.T) { boundTransportCases(t) })
}
func boundTransportCases(t *testing.T) {
	t.Helper()
	for _, method := range []string{SecretKindPassword, MethodKeyboardInteractive, SecretKindKey} {
		t.Run(method, func(t *testing.T) {
			c := activePassword("credentialA", "right")
			server := countingServer{password: "right", offerPassword: true}
			if method == MethodKeyboardInteractive {
				server = countingServer{kbdRounds: []kbdRound{hiddenPrompt}, kbdPassword: "right"}
			}
			if method == SecretKindKey {
				var pub cryptossh.PublicKey
				c, pub = keyCred(t, "")
				c.Username = "credentialA"
				server = countingServer{offerPublicKey: true, authorizedKey: pub}
			}
			host, port, got := startCountingServer(t, server)
			f := newProtectedFixture(t, "credentialA")
			if _, err := f.pool.Exec(context.Background(), `UPDATE hosts SET username='overrideB' WHERE id=$1`, f.hostID); err != nil {
				t.Fatal(err)
			}
			opts := f.opts(c, credprotect.KindVerification)
			if method == SecretKindKey {
				opts.Secret = SecretKindKey
			}
			if method == MethodKeyboardInteractive {
				opts.PasswordMethod = method
			}
			client, res, err := fixtureProtectedDial(t, context.Background(), host, port, c, opts)
			if err != nil {
				t.Fatal(err)
			}
			client.Close()
			if res.Outcome != credprotect.OutcomeVerified {
				t.Fatalf("method outcome=%s", res.Outcome)
			}
			got.mu.Lock()
			names := append([]string(nil), got.usernames...)
			got.mu.Unlock()
			if len(names) == 0 {
				t.Fatal("server observed no bound account")
			}
			for _, user := range names {
				if user != "overrideB" {
					t.Fatalf("method %s sent user %q", method, user)
				}
			}
		})
	}
	t.Run("ABA refuses before dial", func(t *testing.T) {
		host, port, got := startCountingServer(t, countingServer{password: "right", offerPassword: true})
		f := newProtectedFixture(t, "ops")
		c := activePassword("ops", "right")
		ctx := context.Background()
		_, prepared, err := f.stage(t, host, port, c, SecretKindPassword)
		if err != nil {
			t.Fatal(err)
		}
		for _, username := range []any{"B", nil} {
			if _, err := f.pool.Exec(ctx, `UPDATE hosts SET username=$2 WHERE id=$1`, f.hostID, username); err != nil {
				t.Fatal(err)
			}
		}
		client, res, err := ProtectedDial(ctx, prepared, f.opts(c, credprotect.KindVerification).production())
		if client != nil || res.Reserved || !errors.Is(err, credprotect.ErrAccountSnapshotChanged) {
			t.Fatalf("old preparation admitted: %+v %v", res, err)
		}
		got.mu.Lock()
		connections := got.connections
		got.mu.Unlock()
		if connections != 0 || got.secretBearing() != 0 {
			t.Fatal("stale preparation opened a connection")
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-42
func TestProtectedSudoBoundEndpointAndMetadataOnly(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-42", func(t *testing.T) {
		for _, mode := range []ProtectedSudoMode{SudoCachedOnly, SudoReadOnlyFallback, SudoPasswordOnly, SudoVerifyPassword} {
			t.Run(string(mode), func(t *testing.T) {
				var calls atomic.Int32
				client := sudoTestClient(t, func(s gossh.Session) { calls.Add(1); _ = s.Exit(0) })
				host, portText, err := net.SplitHostPort(client.RemoteAddr().String())
				if err != nil {
					t.Fatal(err)
				}
				port, err := strconv.Atoi(portText)
				if err != nil {
					t.Fatal(err)
				}
				wrongPort := port + 1
				if wrongPort > 65535 {
					wrongPort = 22
				}
				f := newProtectedFixture(t, "ops")
				a, p, err := f.stage(t, host, wrongPort, activePassword("ops", "P1"), SecretKindPassword)
				if err != nil {
					t.Fatal(err)
				}
				command := "true"
				if mode == SudoVerifyPassword {
					command = ""
				}
				result, err := ProtectedSudo(context.Background(), client, a, command, ProtectedSudoOptions{Mode: mode, Auth: ProtectedOptions{Protection: f.store, Owner: f.owner, Kind: credprotect.KindVerification}, PasswordAuthentication: p, Profile: &ValidatedSudoProfile{HostID: a.HostID(), Username: a.Username(), Command: command, EvidenceID: "bound fixture", ExpiresAt: time.Now().Add(time.Hour), PasswordTries: 1, MaxPAMFailures: 1, InvokingUser: true}})
				if err == nil || result.CommandStarted || calls.Load() != 0 {
					t.Fatal("wrong endpoint launched a sudo command")
				}
			})
		}
		t.Run("cached metadata needs no key material", func(t *testing.T) {
			var calls atomic.Int32
			client := sudoTestClient(t, func(s gossh.Session) { calls.Add(1); sudoTestReply(s, false, true, 0) })
			host, portText, _ := net.SplitHostPort(client.RemoteAddr().String())
			port, _ := strconv.Atoi(portText)
			f := newProtectedFixture(t, "ops")
			account, _, err := f.stage(t, host, port, nil, "")
			if err != nil {
				t.Fatal(err)
			}
			secretkey.Reset()
			if _, err := f.pool.Exec(context.Background(), `UPDATE credprotect_keyring SET initialized_at=NULL`); err != nil {
				t.Fatal(err)
			}
			result, err := ProtectedSudo(context.Background(), client, account, "true", ProtectedSudoOptions{Mode: SudoCachedOnly, Auth: ProtectedOptions{Protection: f.store}})
			if err != nil || calls.Load() != 1 || result.Attempt.Reserved || result.Submitted {
				t.Fatalf("cached metadata path: %+v %v", result, err)
			}
		})
	})
}

// @spec system-credential-protection
// @ac AC-78
func TestProtectionBoundSudoPrompt(t *testing.T) {
	t.Run("system-credential-protection/AC-78", func(t *testing.T) { boundSudoPromptEdit(t) })
}

// @spec system-ssh-connectivity
// @ac AC-43
func TestProtectedSudoPromptAccountEdit(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-43", func(t *testing.T) { boundSudoPromptEdit(t) })
}
func boundSudoPromptEdit(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	f := newProtectedFixture(t, "ops")
	var calls atomic.Int32
	received := make(chan string, 1)
	client := sudoTestClient(t, func(s gossh.Session) {
		calls.Add(1)
		if _, err := f.pool.Exec(ctx, `UPDATE hosts SET username='changed-after-launch' WHERE id=$1`, f.hostID); err != nil {
			t.Error(err)
		}
		_, _ = io.WriteString(s.Stderr(), sudoTestPrompt(s))
		body, _ := io.ReadAll(s)
		received <- string(body)
		_ = s.Exit(1)
	})
	host, portText, _ := net.SplitHostPort(client.RemoteAddr().String())
	port, _ := strconv.Atoi(portText)
	account, p, err := f.stage(t, host, port, activePassword("ops", "P1"), SecretKindPassword)
	if err != nil {
		t.Fatal(err)
	}
	profile := &ValidatedSudoProfile{HostID: account.HostID(), Username: account.Username(), EvidenceID: "single-attempt fixture", ExpiresAt: time.Now().Add(time.Hour), PasswordTries: 1, MaxPAMFailures: 1, InvokingUser: true}
	result, err := ProtectedSudo(ctx, client, account, "", ProtectedSudoOptions{Mode: SudoVerifyPassword, Auth: ProtectedOptions{Protection: legacySudoProtocolProtection{f.store}, Owner: f.owner, Kind: credprotect.KindVerification}, PasswordAuthentication: p, Profile: profile, Timeout: 5 * time.Second})
	if !errors.Is(err, credprotect.ErrAccountSnapshotChanged) || !errors.Is(err, credprotect.ErrFenceRefused) || result.Submitted || result.Attempt.Outcome != credprotect.OutcomeUnknown {
		t.Fatalf("prompt edit lost launched uncertainty: %+v %v", result, err)
	}
	select {
	case body := <-received:
		if body != "" {
			t.Fatal("password written after account edit")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server exchange did not end")
	}
	if calls.Load() != 1 {
		t.Fatal("sudo operation repeated")
	}
}
