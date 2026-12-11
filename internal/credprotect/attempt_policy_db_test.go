//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credential"
	"github.com/Hanalyx/openwatch/internal/secretkey"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	cryptossh "golang.org/x/crypto/ssh"
)

// @spec system-credential-protection
// @ac AC-101
func TestAttemptPolicyBinding(t *testing.T) {
	t.Run("system-credential-protection/AC-101", func(t *testing.T) {
		for _, n := range []int32{1, 2, 4} {
			t.Run(fmt.Sprintf("pool-%d", n), func(t *testing.T) {
				f, h, p := accountFixture(t)
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				cfg := f.pool.Config()
				cfg.MaxConns = n
				pool, e := pgxpool.NewWithConfig(ctx, cfg)
				if e != nil {
					t.Fatal(e)
				}
				defer pool.Close()
				store := New(pool, WithClock(f.clock), WithProcesses(f.procs))
				methods, e := store.AuthenticationMethods(ctx, p.Account())
				if e != nil || !methods.Password || methods.Key {
					t.Fatalf("methods=%+v err=%v", methods, e)
				}
				policy, _ := NewAttemptPolicy(store)
				w, _ := NewReadWindow(context.Background())
				s, e := policy.Reserve(ctx, Request{Authentication: p, Stage: "ssh", Owner: owner, TTL: time.Minute}, AutomaticSSH, w)
				if e != nil || s.Kind != KindVerification {
					t.Fatalf("reserve: %v", e)
				}
				if e = store.Fence(ctx, s.ID, FenceSSHPassword, p); e != nil {
					t.Fatal(e)
				}
				if _, e = store.Settle(ctx, s.ID, OutcomeVerified); e != nil {
					t.Fatal(e)
				}
				for _, name := range []any{"B", nil} {
					if _, e = f.pool.Exec(ctx, `UPDATE hosts SET username=$2 WHERE id=$1`, h, name); e != nil {
						t.Fatal(e)
					}
				}
				if _, e = store.AuthenticationMethods(ctx, p.Account()); !errors.Is(e, ErrAccountSnapshotChanged) {
					t.Fatalf("stale method metadata: %v", e)
				}
				fresh := refreshAuth(t, f, h, p.Account().CredentialID())
				st, e := store.Status(ctx, fresh)
				if e != nil || st.Mode != ModeActive {
					t.Fatalf("ABA history lost: mode=%s err=%v", st.Mode, e)
				}
			})
		}
	})
}

// @spec system-credential-protection
// @ac AC-102
func TestLocalKeyPreparationReason(t *testing.T) {
	t.Run("system-credential-protection/AC-102", func(t *testing.T) {
		f, h, _ := accountFixture(t)
		ctx := context.Background()
		_, key, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		block, e := cryptossh.MarshalPrivateKeyWithPassphrase(key, "", []byte("right"))
		if e != nil {
			t.Fatal(e)
		}
		id, e := credential.NewService(f.pool).NewCredential(ctx, credential.NewParams{Scope: credential.ScopeSystem, Name: "protected-key", Username: "ops", AuthMethod: credential.AuthSSHKey, PrivateKey: string(pem.EncodeToMemory(block)), PrivateKeyPassphrase: "right", CreatedBy: f.user})
		if e != nil {
			t.Fatal(e)
		}
		dek, e := secretkey.Active()
		if e != nil {
			t.Fatal(e)
		}
		wrong, e := dek.Encrypt([]byte("wrong"))
		if e != nil {
			t.Fatal(e)
		}
		if _, e = f.pool.Exec(ctx, `UPDATE credentials SET encrypted_private_key_passphrase=$2 WHERE id=$1`, id, wrong); e != nil {
			t.Fatal(e)
		}
		a, e := f.store.PrepareAccount(ctx, h, id)
		if e != nil {
			t.Fatal(e)
		}
		_, e = f.store.PrepareAuthentication(ctx, a, SecretKey, nil)
		if !errors.Is(e, ErrLocalKeyDecryptFailed) || !errors.Is(e, x509.IncorrectPasswordError) {
			t.Fatalf("wrong-passphrase type: %v", e)
		}
		if _, e = f.pool.Exec(ctx, `UPDATE credentials SET encrypted_private_key_passphrase=NULL WHERE id=$1`, id); e != nil {
			t.Fatal(e)
		}
		a, e = f.store.PrepareAccount(ctx, h, id)
		if e != nil {
			t.Fatal(e)
		}
		_, e = f.store.PrepareAuthentication(ctx, a, SecretKey, nil)
		var missing *cryptossh.PassphraseMissingError
		if !errors.Is(e, ErrLocalKeyDecryptFailed) || !errors.As(e, &missing) {
			t.Fatalf("missing-passphrase type: %v", e)
		}
		for _, raw := range [][]byte{[]byte("not a PEM key"), {1, 2, 3}} {
			encrypted := raw
			if string(raw) == "not a PEM key" {
				encrypted, e = dek.Encrypt(raw)
				if e != nil {
					t.Fatal(e)
				}
			}
			if _, e = f.pool.Exec(ctx, `UPDATE credentials SET encrypted_private_key=$2 WHERE id=$1`, id, encrypted); e != nil {
				t.Fatal(e)
			}
			a, e = f.store.PrepareAccount(ctx, h, id)
			if e != nil {
				t.Fatal(e)
			}
			methods, e := f.store.AuthenticationMethods(ctx, a)
			if e != nil || !methods.Key {
				t.Fatalf("metadata decrypted key: %v", e)
			}
			if _, e = f.store.PrepareAuthentication(ctx, a, SecretKey, nil); e == nil || errors.Is(e, ErrLocalKeyDecryptFailed) {
				t.Fatalf("generic key error became local passphrase: %v", e)
			}
		}
		var count int
		if e = f.pool.QueryRow(ctx, `SELECT count(*) FROM credprotect_submissions`).Scan(&count); e != nil || count != 0 {
			t.Fatalf("preparation reserved %d err=%v", count, e)
		}
	})
}

// @spec system-credential-protection
// @ac AC-103
func TestAttemptOwnerMetadata(t *testing.T) {
	t.Run("system-credential-protection/AC-103", func(t *testing.T) {
		f, _, p := accountFixture(t)
		ctx := context.Background()
		var before int
		if e := f.pool.QueryRow(ctx, `SELECT count(*) FROM credprotect_owner_registrations`).Scan(&before); e != nil {
			t.Fatal(e)
		}
		if e := f.store.CheckOwner(ctx, owner); e != nil {
			t.Fatal(e)
		}
		bad := owner
		bad.Registration = uuid.New()
		if e := f.store.CheckOwner(ctx, bad); !errors.Is(e, ErrInvalid) {
			t.Fatalf("forged owner: %v", e)
		}
		bad = owner
		bad.Start = "different"
		if e := f.store.CheckOwner(ctx, bad); !errors.Is(e, ErrInvalid) {
			t.Fatalf("foreign owner identity: %v", e)
		}
		var after int
		if e := f.pool.QueryRow(ctx, `SELECT count(*) FROM credprotect_owner_registrations`).Scan(&after); e != nil || after != before {
			t.Fatal("metadata check created registration")
		}
		w, _ := NewReadWindow(context.Background())
		policy, _ := NewAttemptPolicy(f.store.Store)
		if _, e := policy.Reserve(ctx, Request{Authentication: p, Stage: "ssh", Owner: bad, TTL: time.Minute}, AutomaticSSH, w); !errors.Is(e, ErrInvalid) {
			t.Fatalf("reservation trusted constructor owner check: %v", e)
		}
	})
}

// @spec system-credential-protection
// @ac AC-98
func TestAttemptFirstUseRace(t *testing.T) {
	t.Run("system-credential-protection/AC-98", func(t *testing.T) {
		f, _, p := accountFixture(t)
		policy, _ := NewAttemptPolicy(f.store.Store)
		var verify, ordinary atomic.Int32
		const count = 12
		ready := make(chan struct{})
		failures := make(chan error, count)
		var wg sync.WaitGroup
		for range count {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-ready
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				w, _ := NewReadWindow(context.Background())
				s, e := policy.Reserve(ctx, Request{Authentication: p, Stage: "ssh", Owner: owner, TTL: time.Minute}, AutomaticSSH, w)
				if e != nil {
					failures <- e
					return
				}
				if s.Kind == KindVerification {
					verify.Add(1)
				} else {
					ordinary.Add(1)
				}
				_, e = f.store.Settle(ctx, s.ID, OutcomeVerified)
				failures <- e
			}()
		}
		close(ready)
		wg.Wait()
		close(failures)
		for e := range failures {
			if e != nil {
				t.Fatal(e)
			}
		}
		if verify.Load() != 1 || ordinary.Load() != count-1 {
			t.Fatalf("first verification=%d ordinary=%d", verify.Load(), ordinary.Load())
		}
		st, e := f.store.Store.Status(context.Background(), p)
		if e != nil || st.Mode != ModeActive || st.O != 0 {
			t.Fatalf("final state: %+v %v", st, e)
		}
	})
}
