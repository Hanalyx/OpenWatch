package sshprivilege

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credential"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/Hanalyx/openwatch/internal/knownhosts"
	"github.com/Hanalyx/openwatch/internal/protectedread"
	"github.com/Hanalyx/openwatch/internal/protectedread/readfixture"
	"github.com/Hanalyx/openwatch/internal/secretkey"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	gossh "github.com/gliderlabs/ssh"
	"github.com/google/uuid"
	cryptossh "golang.org/x/crypto/ssh"
)

// @spec system-ssh-connectivity
// @ac AC-18
// @ac AC-66
func TestProtectedPrivilegeHardenedLogin(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-18", func(t *testing.T) {
		t.Run("system-ssh-connectivity/AC-66", func(t *testing.T) {
			for _, mode := range []string{"key-only", "pam-primary", "both-key", "key-rejected", "key-unoffered-active", "key-unoffered-verifying"} {
				t.Run(mode, func(t *testing.T) {
					ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
					defer cancel()
					pool := dbtest.FreshPool(t)
					if err := secretkey.SetEphemeral(); err != nil {
						t.Fatal(err)
					}
					wrapper, err := secretkey.Active()
					if err != nil {
						t.Fatal(err)
					}
					user, host := uuid.New(), uuid.New()
					if _, err = pool.Exec(ctx, `INSERT INTO users(id,username,email,password_hash) VALUES($1,$2,$3,'fixture')`, user, user.String(), user.String()+"@example.test"); err != nil {
						t.Fatal(err)
					}
					listener, err := net.Listen("tcp", "127.0.0.1:0")
					if err != nil {
						t.Fatal(err)
					}
					if _, err = pool.Exec(ctx, `INSERT INTO hosts(id,hostname,ip_address,port,created_by) VALUES($1,'hardened','127.0.0.1',$2,$3)`, host, listener.Addr().(*net.TCPAddr).Port, user); err != nil {
						t.Fatal(err)
					}
					_, private, err := ed25519.GenerateKey(rand.Reader)
					if err != nil {
						t.Fatal(err)
					}
					block, err := cryptossh.MarshalPrivateKey(private, "fixture")
					if err != nil {
						t.Fatal(err)
					}
					signer, err := cryptossh.NewSignerFromKey(private)
					if err != nil {
						t.Fatal(err)
					}
					password := uuid.NewString()
					params := credential.NewParams{Scope: credential.ScopeSystem, Name: "hardened", Username: "ops", AuthMethod: credential.AuthBoth, PrivateKey: string(pem.EncodeToMemory(block)), Password: password, IsDefault: true, CreatedBy: user}
					if mode == "key-only" {
						params.AuthMethod = credential.AuthSSHKey
						params.Password = ""
					}
					if mode == "pam-primary" {
						params.AuthMethod = credential.AuthPassword
						params.PrivateKey = ""
					}
					id, err := credential.NewService(pool).NewCredential(ctx, params)
					if err != nil {
						t.Fatal(err)
					}
					var passwords, execs, stdin atomic.Int64
					server := &gossh.Server{Handler: func(s gossh.Session) {
						execs.Add(1)
						raw, _ := io.ReadAll(s)
						stdin.Add(int64(len(raw)))
						_ = s.Exit(0)
					}}
					// No bare password handler: emulate PasswordAuthentication no.
					if mode != "key-only" {
						server.KeyboardInteractiveHandler = func(_ gossh.Context, challenge cryptossh.KeyboardInteractiveChallenge) bool {
							passwords.Add(1)
							replies, e := challenge("", "", []string{"Password: "}, []bool{false})
							return e == nil && len(replies) == 1 && replies[0] == password
						}
					}
					if mode == "key-only" || mode == "both-key" || mode == "key-rejected" {
						server.PublicKeyHandler = func(_ gossh.Context, presented gossh.PublicKey) bool {
							return mode != "key-rejected" && bytes.Equal(presented.Marshal(), signer.PublicKey().Marshal())
						}
					}
					done := make(chan struct{})
					go func() { defer close(done); _ = server.Serve(listener) }()
					t.Cleanup(func() { _ = server.Close(); _ = listener.Close(); <-done })
					process, err := credprotect.StartProcess(ctx, pool, wrapper)
					if process != nil {
						t.Cleanup(process.Close)
					}
					if err != nil {
						t.Fatal(err)
					}
					known := knownhosts.NewStore(pool)
					if mode == "key-unoffered-active" || mode == "key-rejected" {
						admission, err := process.Admission()
						if err != nil {
							t.Fatal(err)
						}
						connector, err := owssh.NewProtectedConnector(ctx, owssh.ProtectedDependencies{Store: admission.Store, Owner: admission.Owner, Keyrings: admission.Keyrings, Retry: admission.Retry, KnownHosts: known, HostKeyMode: owssh.ModeTOFU})
						if err != nil {
							t.Fatal(err)
						}
						budget, err := credprotect.NewReadBudget(ctx, time.Minute)
						if err != nil {
							t.Fatal(err)
						}
						window, err := budget.Window()
						if err != nil {
							t.Fatal(err)
						}
						client, _, err := connector.Connect(ctx, owssh.ConnectRequest{HostID: host, CredentialID: id, Login: owssh.PasswordOnly, Use: owssh.General, HandshakeTimeout: 3 * time.Second}, window)
						if err != nil {
							t.Fatal("independent password activation", err)
						}
						if err = client.Close(); err != nil {
							t.Fatal(err)
						}
						budget.Close()
						passwords.Store(0)
					}
					reads, err := protectedread.New(protectedread.Dependencies{Process: process, Observations: process.Observations(), KnownHosts: known, HostKeyMode: owssh.ModeTOFU, Policy: &readfixture.Policy{Allow: true}})
					if err != nil {
						t.Fatal(err)
					}
					origin, err := process.Observations().CaptureObservation(ctx, credprotect.ObservationSelection{HostID: host, Consumer: credprotect.ObservationScheduled})
					if err != nil {
						t.Fatal(err)
					}
					budget, err := credprotect.NewReadBudget(ctx, time.Minute)
					if err != nil {
						t.Fatal(err)
					}
					defer budget.Close()
					result := ProtectedProbe(reads)(ctx, origin, budget, 3*time.Second)
					refused := mode == "key-rejected" || mode == "key-unoffered-verifying"
					if refused {
						if result.OK || result.Err == nil || execs.Load() != 0 || passwords.Load() != 0 {
							t.Fatal("ineligible fallback reached password or command", result.Err)
						}
					} else {
						wantPassword := int64(0)
						if mode == "pam-primary" || mode == "key-unoffered-active" {
							wantPassword = 1
						}
						if !result.OK || result.Err != nil || execs.Load() != 1 || passwords.Load() != wantPassword {
							t.Fatal("hardened protected login failed", result.Err, execs.Load(), passwords.Load())
						}
					}
					if stdin.Load() != 0 {
						t.Fatal("liveness sent a sudo password")
					}
					var unresolved int
					if err = pool.QueryRow(ctx, `SELECT count(*) FROM credprotect_submissions WHERE outcome IS NULL OR slot_held`).Scan(&unresolved); err != nil || unresolved != 0 {
						t.Fatal("login outcome not settled", unresolved, err)
					}
				})
			}
		})
	})
}
