package ssh

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/openwatch/internal/credential"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/secretkey"
	gossh "github.com/gliderlabs/ssh"
)

// @spec system-ssh-connectivity
// @ac AC-47
func TestInvocationOpaqueDecode(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-47", func(t *testing.T) {
		s, _, _, e := invocationSessionFixture(t, func(remote gossh.Session) { _ = remote.Exit(0) })
		i := resolveFixture(t, s, e, CommandCached)
		if err := json.Unmarshal([]byte(`{}`), &i); err == nil || i.data != nil {
			t.Fatal("JSON decode retained a usable descriptor")
		}
		c, err := productionCatalog()
		if err != nil {
			t.Fatal(err)
		}
		for key, e := range c.entries {
			if e.verification {
				s.catalog.entries[key] = e
			}
		}
		v, err := s.ResolveVerification(context.Background(), ExecutionLimits{TimeoutMillis: 5000, StdoutBytes: 4096, StderrBytes: 4096})
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(`{}`), &v); err == nil || v.invocation.data != nil {
			t.Fatal("JSON decode retained a usable verification")
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-54
func TestInvocationProfileAndMethodRefusals(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-54", func(t *testing.T) {
		for _, field := range []string{"digest", "format", "host", "user", "target", "evidence", "expiry", "tries", "pam", "invoking"} {
			t.Run(field, func(t *testing.T) {
				var calls atomic.Int32
				s, f, p, e := invocationSessionFixture(t, func(remote gossh.Session) { calls.Add(1); _ = remote.Exit(0) })
				activateInvocation(t, f, p)
				i := resolveFixture(t, s, e, CommandPassword)
				s.deps.Profiles = invocationProfiles{alter: func(b *SudoProfileBinding) {
					switch field {
					case "digest":
						b.Digest[0] ^= 1
					case "format":
						b.FormatVersion = "unknown"
					case "host":
						b.HostID[0] ^= 1
					case "user":
						b.Username = "other"
					case "target":
						b.Target = "nobody"
					case "evidence":
						b.EvidenceID = ""
					case "expiry":
						b.ExpiresAt = b.ExpiresAt.AddDate(-1, 0, 0)
					case "tries":
						b.PasswordTries = 2
					case "pam":
						b.MaxPAMFailures = 2
					case "invoking":
						b.InvokingUser = false
					}
				}}
				r, err := s.Run(context.Background(), i, p)
				if !errors.Is(err, ErrSudoProfile) || calls.Load() != 0 || r.Attempt.Reserved {
					t.Fatal("profile mismatch admitted")
				}
			})
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-51
func TestInvocationSplitPromptAndUnknown(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-51", func(t *testing.T) {
		s, f, p, e := invocationSessionFixture(t, func(remote gossh.Session) {
			prompt := sudoTestPrompt(remote)
			for _, b := range []byte(prompt) {
				_, _ = io.WriteString(remote.Stderr(), string(b))
			}
			input, _ := io.ReadAll(remote)
			if string(input) != "P1\n" {
				_ = remote.Exit(1)
				return
			}
			_ = remote.Exit(0)
		})
		activateInvocation(t, f, p)
		i := resolveFixture(t, s, e, CommandPassword)
		r, err := s.Run(context.Background(), i, p)
		if err != nil || !r.PasswordSent || !r.Complete || r.Attempt.Outcome != credprotect.OutcomeVerified {
			t.Fatalf("split prompt: %+v %v", r, err)
		}
		// A launched prompt-time account edit must not be relabeled not_submitted.
		s, f, p, e = invocationSessionFixture(t, func(remote gossh.Session) {
			if _, err := f.pool.Exec(context.Background(), `UPDATE hosts SET username='edited' WHERE id=$1`, s.account.HostID()); err != nil {
				t.Error(err)
			}
			_, _ = io.WriteString(remote.Stderr(), sudoTestPrompt(remote))
			_, _ = io.ReadAll(remote)
			_ = remote.Exit(1)
		})
		activateInvocation(t, f, p)
		i = resolveFixture(t, s, e, CommandPassword)
		r, err = s.Run(context.Background(), i, p)
		if err == nil || r.PasswordSent || r.Attempt.Outcome != credprotect.OutcomeUnknown || r.Execution != ExecutionNotEstablished {
			t.Fatalf("prompt edit: %+v %v", r, err)
		}
	})
}

// @spec system-kensa-executor
// @ac AC-24
func TestInvocationSourcePinCanonical(t *testing.T) {
	t.Run("system-kensa-executor/AC-24", func(t *testing.T) {
		l, err := compiledSources()
		if err != nil {
			t.Fatal(err)
		}
		s := l.Sources[1]
		s.ModuleH1 = s.ModuleH1[:10] + "\n" + s.ModuleH1[10:]
		if pin, err := sourcePin(s); err == nil {
			t.Fatal(fmt.Sprint("noncanonical module checksum accepted: ", strings.Contains(pin, "\n")))
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-53
func TestInvocationCancellationNoReplay(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-53", func(t *testing.T) {
		var calls atomic.Int32
		started := make(chan struct{})
		s, f, p, e := invocationSessionFixture(t, func(remote gossh.Session) {
			calls.Add(1)
			_, _ = io.WriteString(remote.Stderr(), sudoTestPrompt(remote))
			_, _ = io.ReadAll(remote)
			close(started)
			<-remote.Context().Done()
		})
		activateInvocation(t, f, p)
		i := resolveFixture(t, s, e, CommandPassword)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan struct{})
		var r SudoExecutionResult
		var err error
		go func() { defer close(done); r, err = s.Run(ctx, i, p) }()
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("command did not start")
		}
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("cancellation did not close exchange")
		}
		if err == nil || r.Execution != ExecutionNotEstablished || r.Attempt.Outcome != credprotect.OutcomeUnknown || !r.PasswordSent || calls.Load() != 1 {
			t.Fatalf("cancel: %+v %v", r, err)
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-51
func TestInvocationLostStatus(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-51", func(t *testing.T) {
		var calls atomic.Int32
		s, _, _, e := invocationSessionFixture(t, func(remote gossh.Session) { calls.Add(1); _, _ = io.WriteString(remote, "partial"); _ = remote.Close() })
		i := resolveFixture(t, s, e, CommandCached)
		r, err := s.Run(context.Background(), i, credprotect.PreparedAuthentication{})
		if !errors.Is(err, ErrExecutionNotEstablished) || r.Complete || r.ExitStatus != nil || r.Execution != ExecutionNotEstablished || calls.Load() != 1 {
			t.Fatalf("lost status: %+v %v", r, err)
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-47
func TestInvocationWrongPreparedAccountAndCachedNoDEK(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-47", func(t *testing.T) {
		var calls atomic.Int32
		s, f, p, e := invocationSessionFixture(t, func(remote gossh.Session) { calls.Add(1); _ = remote.Exit(0) })
		ctx := context.Background()
		activateInvocation(t, f, p)
		clone, err := credential.NewService(f.pool).CloneCredential(ctx, credential.CloneParams{SourceID: f.credID, Scope: credential.ScopeSystem, Name: "other pinned credential", CreatedBy: f.userID})
		if err != nil {
			t.Fatal(err)
		}
		a, err := f.store.PrepareAccount(ctx, f.hostID, clone)
		if err != nil {
			t.Fatal(err)
		}
		other, err := f.store.PrepareAuthentication(ctx, a, credprotect.SecretPassword, &f.keyring)
		if err != nil {
			t.Fatal(err)
		}
		i := resolveFixture(t, s, e, CommandPassword)
		if r, err := s.Run(ctx, i, other); !errors.Is(err, ErrProtected) || !errors.Is(err, credprotect.ErrAccountSnapshotChanged) || r.Attempt.Reserved || calls.Load() != 0 {
			t.Fatal("another credential snapshot admitted")
		}
		keyCred, _ := generateEd25519CredAndAuthKey(t)
		keyID, err := credential.NewService(f.pool).NewCredential(ctx, credential.NewParams{Scope: credential.ScopeSystem, Name: "key only", Username: "ops", AuthMethod: credential.AuthSSHKey, PrivateKey: keyCred.PrivateKey, CreatedBy: f.userID})
		if err != nil {
			t.Fatal(err)
		}
		ka, err := f.store.PrepareAccount(ctx, f.hostID, keyID)
		if err != nil {
			t.Fatal(err)
		}
		kp, err := f.store.PrepareAuthentication(ctx, ka, credprotect.SecretKey, nil)
		if err != nil {
			t.Fatal(err)
		}
		if r, err := s.Run(ctx, i, kp); err == nil || r.Attempt.Reserved || calls.Load() != 0 {
			t.Fatal("key used as sudo password")
		}
		cached := resolveFixture(t, s, e, CommandCached)
		s.deps.Profiles = nil
		secretkey.Reset()
		if _, err := f.pool.Exec(ctx, `DELETE FROM credprotect_fingerprint_keys`); err != nil {
			t.Fatal(err)
		}
		r, err := s.Run(ctx, cached, credprotect.PreparedAuthentication{})
		if err != nil || r.PasswordSent || r.Attempt.Reserved || calls.Load() != 1 {
			t.Fatalf("cached without DEK/profile/keyring: %+v %v", r, err)
		}
	})
}

type invocationFenceGate struct {
	Protection
	after func(credprotect.FenceStage)
}

func (g invocationFenceGate) Fence(ctx context.Context, id uuid.UUID, stage credprotect.FenceStage, p credprotect.PreparedAuthentication) error {
	// Model a wait inside Fence, before its final authoritative expiry check.
	g.after(stage)
	return g.Protection.Fence(ctx, id, stage, p)
}

// @spec system-ssh-connectivity
// @ac AC-54
func TestInvocationProfileExpiryAfterFence(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-54", func(t *testing.T) {
		var calls atomic.Int32
		s, f, p, e := invocationSessionFixture(t, func(remote gossh.Session) { calls.Add(1); _ = remote.Exit(0) })
		activateInvocation(t, f, p)
		i := resolveFixture(t, s, e, CommandPassword)
		s.deps.Profiles = invocationProfiles{alter: func(b *SudoProfileBinding) { b.ExpiresAt = time.Now().Add(200 * time.Millisecond) }}
		s.deps.Protection = invocationFenceGate{Protection: s.deps.Protection, after: func(stage credprotect.FenceStage) {
			if stage == credprotect.FenceSudoLaunch {
				time.Sleep(300 * time.Millisecond)
			}
		}}
		r, err := s.Run(context.Background(), i, p)
		if !errors.Is(err, ErrSudoProfile) || r.PasswordSent || r.Execution != ExecutionNotStarted || r.Attempt.Outcome != credprotect.OutcomeNotSubmitted || calls.Load() != 0 {
			t.Fatalf("expired profile: %+v %v", r, err)
		}
	})
}
