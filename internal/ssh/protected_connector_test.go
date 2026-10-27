package ssh

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credential"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/credprotect/fingerprint"
	"github.com/Hanalyx/openwatch/internal/secretkey"
	"github.com/google/uuid"
)

type connectorRing struct {
	ring fingerprint.Keyring
	err  error
}

func (r connectorRing) Current(context.Context) (fingerprint.Keyring, error) { return r.ring, r.err }

type connectorRetry struct {
	mu       sync.Mutex
	ids      []uuid.UUID
	outcomes []credprotect.Outcome
	err      error
}

func (q *connectorRetry) Enqueue(_ context.Context, id uuid.UUID, o credprotect.Outcome) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.ids = append(q.ids, id)
	q.outcomes = append(q.outcomes, o)
	return q.err
}
func connectorDeps(f *protectedFixture) ProtectedDependencies {
	return ProtectedDependencies{Store: f.store, Keyrings: connectorRing{ring: f.keyring}, Owner: f.owner, KnownHosts: NewMemoryStore(), HostKeyMode: ModeTOFU, Retry: &connectorRetry{}}
}
func connectorRequest(f *protectedFixture, login LoginChoice) ConnectRequest {
	return ConnectRequest{HostID: f.hostID, CredentialID: f.credID, Login: login, Use: General, HandshakeTimeout: time.Second}
}

// @spec system-ssh-connectivity
// @ac AC-58
func TestProtectedConnector(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-58", func(t *testing.T) {
		f, _, _, got := attemptProbe(t)
		deps := connectorDeps(f)
		for _, mutate := range []func(*ProtectedDependencies){func(d *ProtectedDependencies) { d.Store = nil }, func(d *ProtectedDependencies) { d.KnownHosts = nil }, func(d *ProtectedDependencies) { d.Retry = nil }, func(d *ProtectedDependencies) { d.Keyrings = nil }, func(d *ProtectedDependencies) { d.Owner = credprotect.Owner{} }, func(d *ProtectedDependencies) { d.HostKeyMode = Mode(100) }} {
			bad := deps
			mutate(&bad)
			if c, e := NewProtectedConnector(context.Background(), bad); c != nil || e == nil {
				t.Fatal("invalid dependencies accepted")
			}
		}
		got.mu.Lock()
		n := got.connections
		got.mu.Unlock()
		if n != 0 {
			t.Fatal("construction opened TCP")
		}
		c, e := NewProtectedConnector(context.Background(), deps)
		if e != nil {
			t.Fatal(e)
		}
		w, _ := credprotect.NewReadWindow(context.Background())
		client, report, e := c.Connect(context.Background(), connectorRequest(f, PasswordOnly), w)
		if e != nil || client == nil || len(report.Attempts) != 1 {
			t.Fatalf("first-use connect: legs=%d err=%v", len(report.Attempts), e)
		}
		defer client.Close()
		a := report.Attempts[0]
		if a.Kind != credprotect.KindVerification || a.Result.Kind != a.Kind || a.Result.Outcome != credprotect.OutcomeVerified || !a.Result.Settled.Released || a.Result.Settled.Late || a.Result.Settled.Overridden || a.Result.Settled.Duplicate {
			t.Fatalf("invalid client handoff evidence: %+v", a.Result)
		}
		typ := reflect.TypeFor[ProtectedClient]()
		for i := 0; i < typ.NumField(); i++ {
			if typ.Field(i).IsExported() {
				t.Fatal("owned client exports mutable connection state")
			}
		}
		if e = client.Close(); e != nil {
			t.Fatal(e)
		}
		if e = client.Close(); e != nil {
			t.Fatal("Close not idempotent")
		}
		var zero ProtectedConnector
		if client, _, e = zero.Connect(context.Background(), connectorRequest(f, PasswordOnly), w); client != nil || e == nil {
			t.Fatal("zero connector enabled a path")
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-59
func TestProtectedFallbackEligible(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-59", func(t *testing.T) {
		for _, localDecrypt := range []bool{false, true} {
			t.Run("key-or-local-decrypt", func(t *testing.T) {
				f, p, _, got := attemptProbe(t)
				attemptSeedActive(t, f, p)
				key, _ := keyCred(t, "")
				method := credential.AuthBoth
				patch := credential.UpdateParams{ID: f.credID, AuthMethod: &method, PrivateKey: &key.PrivateKey, PrivateKeyPassphrase: &key.PrivateKeyPassphrase}
				if _, e := credential.NewService(f.pool).Update(context.Background(), patch); e != nil {
					t.Fatal(e)
				}
				if localDecrypt {
					encrypted, _ := keyCred(t, "correct-passphrase")
					good := "correct-passphrase"
					patch.PrivateKey = &encrypted.PrivateKey
					patch.PrivateKeyPassphrase = &good
					if _, e := credential.NewService(f.pool).Update(context.Background(), patch); e != nil {
						t.Fatal(e)
					}
					dek, e := secretkey.Active()
					if e != nil {
						t.Fatal(e)
					}
					wrong, e := dek.Encrypt([]byte("wrong-passphrase"))
					if e != nil {
						t.Fatal(e)
					}
					if _, e = f.pool.Exec(context.Background(), `UPDATE credentials SET encrypted_private_key_passphrase=$2 WHERE id=$1`, f.credID, wrong); e != nil {
						t.Fatal(e)
					}
				}
				c, e := NewProtectedConnector(context.Background(), connectorDeps(f))
				if e != nil {
					t.Fatal(e)
				}
				w, _ := credprotect.NewReadWindow(context.Background())
				client, r, e := c.Connect(context.Background(), connectorRequest(f, KeyThenActivePassword), w)
				if e != nil || client == nil || len(r.Attempts) != 2 {
					t.Fatalf("eligible fallback: legs=%d err=%v", len(r.Attempts), e)
				}
				defer client.Close()
				first, last := r.Attempts[0], r.Attempts[1]
				if last.Kind != credprotect.KindOrdinary || last.Result.Outcome != credprotect.OutcomeVerified || last.Result.Submission == uuid.Nil || got.secretBearing() != 1 {
					t.Fatalf("fallback lacked independent ACTIVE admission: %+v writes=%d", last.Result, got.secretBearing())
				}
				if localDecrypt {
					if first.Result.Reserved || first.Failure == nil || !errors.Is(first.Failure, credprotect.ErrLocalKeyDecryptFailed) {
						t.Fatal("local key failure had no narrow evidence")
					}
				} else {
					if !first.Result.Reserved || first.Result.Outcome != credprotect.OutcomeNotSubmitted || !first.Result.Settled.Released || first.Result.Submission == last.Result.Submission {
						t.Fatal("method-not-offered lacked a separate settled reservation")
					}
				}
			})
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-60
func TestProtectedFallbackDenied(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-60", func(t *testing.T) {
		for _, why := range []string{"password-verifying", "malformed-key", "host-key-refused", "canceled"} {
			t.Run(why, func(t *testing.T) {
				f, p, _, got := attemptProbe(t)
				if why != "password-verifying" {
					attemptSeedActive(t, f, p)
				}
				key, _ := keyCred(t, "")
				method := credential.AuthBoth
				if _, e := credential.NewService(f.pool).Update(context.Background(), credential.UpdateParams{ID: f.credID, AuthMethod: &method, PrivateKey: &key.PrivateKey}); e != nil {
					t.Fatal(e)
				}
				if why == "malformed-key" {
					dek, e := secretkey.Active()
					if e != nil {
						t.Fatal(e)
					}
					bad, e := dek.Encrypt([]byte("not a private key"))
					if e != nil {
						t.Fatal(e)
					}
					if _, e = f.pool.Exec(context.Background(), `UPDATE credentials SET encrypted_private_key=$2 WHERE id=$1`, f.credID, bad); e != nil {
						t.Fatal(e)
					}
				}
				deps := connectorDeps(f)
				if why == "host-key-refused" {
					deps.HostKeyMode = ModeStrict
				}
				c, e := NewProtectedConnector(context.Background(), deps)
				if e != nil {
					t.Fatal(e)
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if why == "canceled" {
					cancel()
				}
				w, _ := credprotect.NewReadWindow(context.Background())
				client, report, e := c.Connect(ctx, connectorRequest(f, KeyThenActivePassword), w)
				if client != nil {
					client.Close()
				}
				pw, _, _ := got.snapshot()
				got.mu.Lock()
				tcp := got.connections
				got.mu.Unlock()
				expectedTCP, expectedLegs := 1, 1
				if why == "malformed-key" {
					expectedTCP = 0
				}
				if why == "canceled" {
					expectedTCP = 0
					expectedLegs = 0
				}
				if why == "password-verifying" {
					expectedLegs = 2
				}
				if tcp != expectedTCP || len(report.Attempts) != expectedLegs {
					t.Fatalf("ineligible %s started another leg: tcp=%d legs=%d", why, tcp, len(report.Attempts))
				}
				if e == nil || client != nil || len(pw) != 0 {
					t.Fatalf("ineligible %s fell back: writes=%d err=%v", why, len(pw), e)
				}
			})
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-63
func TestProtectedPlainCatalogRefusal(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-63", func(t *testing.T) {
		f, _, _, _ := attemptProbe(t)
		c, e := NewProtectedConnector(context.Background(), connectorDeps(f))
		if e != nil {
			t.Fatal(e)
		}
		w, _ := credprotect.NewReadWindow(context.Background())
		client, _, e := c.Connect(context.Background(), connectorRequest(f, PasswordOnly), w)
		if e != nil {
			t.Fatal(e)
		}
		defer client.Close()
		result, e := client.RunPlain(context.Background(), ManifestSelection{InputCommand: []byte("sudo -S /usr/bin/true")}, ExecutionLimits{TimeoutMillis: 1000, StdoutBytes: 100, StderrBytes: 100}, w)
		if e == nil || result.Execution != ExecutionNotStarted || result.ExitStatus != nil {
			t.Fatalf("unknown plain selection executed: %+v %v", result, e)
		}
		req := connectorRequest(f, PasswordOnly)
		req.Use = Liveness
		live, _, e := c.Connect(context.Background(), req, w)
		if e != nil {
			t.Fatal(e)
		}
		defer live.Close()
		if r, e := live.VerifySudoPassword(context.Background(), ExecutionLimits{TimeoutMillis: 1000, StdoutBytes: 100, StderrBytes: 100}, w); e == nil || r.Attempt.Reserved {
			t.Fatal("liveness initiated password sudo verification")
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-58
func TestProtectedLateHandoff(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-58", func(t *testing.T) {
		f, p, o, got := attemptProbe(t)
		attemptSeedActive(t, f, p)
		o.TTL = time.Second
		o.Protection = attemptProbeProtection{Protection: f.store, beforeSettle: func(id uuid.UUID, _ credprotect.Outcome) {
			var deadline time.Time
			if e := f.pool.QueryRow(context.Background(), `SELECT deadline FROM credprotect_submissions WHERE id=$1`, id).Scan(&deadline); e != nil {
				t.Error(e)
				return
			}
			time.Sleep(max(0, time.Until(deadline)) + 20*time.Millisecond)
		}}
		c, r, e := attemptBridgeDial(t, context.Background(), f, p, o)
		if c != nil {
			defer c.Close()
		}
		st, se := f.store.Status(context.Background(), p)
		if !r.Settled.Late || !r.Settled.Released || r.Outcome != credprotect.OutcomeVerified || st.Mode != credprotect.ModeActive || se != nil || got.secretBearing() != 1 {
			t.Fatalf("late ordinary setup invalid: %+v %v", r, se)
		}
		if c != nil || e == nil {
			t.Fatal("late ordinary success yielded a usable client")
		}
	})
}
