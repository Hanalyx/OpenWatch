//go:build openwatch_adapter_fixture

package acceptance

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/audit"
	cp "github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/intelligence/collector"
	"github.com/Hanalyx/openwatch/internal/knownhosts"
	"github.com/Hanalyx/openwatch/internal/protectedread"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	"github.com/Hanalyx/openwatch/internal/systemconfig"
	gossh "github.com/gliderlabs/ssh"
	cryptossh "golang.org/x/crypto/ssh"
)

type inventoryPasswordPolicy bool

func (p inventoryPasswordPolicy) LoadSecurity(context.Context) (systemconfig.SecurityConfig, error) {
	return systemconfig.SecurityConfig{AllowCredentialSudoPassword: bool(p)}, nil
}

// @spec system-ssh-connectivity
// @ac AC-16
// @spec system-connection-profile
// @ac AC-17
func TestCollectorExactProfilePasswordAndAudit(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-16", func(t *testing.T) {
		t.Run("system-connection-profile/AC-17", func(t *testing.T) {
			for _, mode := range []string{"exact", "policy-off", "missing", "revoked", "cached-denied"} {
				t.Run(mode, func(t *testing.T) {
					ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
					defer cancel()
					listener, err := net.Listen("tcp", "127.0.0.1:0")
					if err != nil {
						t.Fatal(err)
					}
					f := cp.NewSudoTransportFixture(t, "127.0.0.1", listener.Addr().(*net.TCPAddr).Port)
					if _, err = f.Pool.Exec(ctx, `UPDATE credentials SET is_default=true WHERE id=$1`, f.Account.CredentialID()); err != nil {
						t.Fatal(err)
					}
					_, key, err := ed25519.GenerateKey(rand.Reader)
					if err != nil {
						t.Fatal(err)
					}
					signer, err := cryptossh.NewSignerFromKey(key)
					if err != nil {
						t.Fatal(err)
					}
					var passwordCommands, shadowCommands atomic.Int64
					var badPassword atomic.Bool
					promptPattern := regexp.MustCompile(`OWPROMPT-[0-9a-f]{32}:`)
					server := &gossh.Server{HostSigners: []gossh.Signer{signer}, PasswordHandler: func(_ gossh.Context, p string) bool { return p == "account-test-password" }, Handler: func(remote gossh.Session) {
						command := remote.RawCommand()
						if strings.Contains(command, "/usr/bin/id") {
							_, _ = io.WriteString(remote, "1001\n")
							_ = remote.Exit(0)
							return
						}
						if strings.Contains(command, "/usr/bin/cat") && strings.Contains(command, "/etc/passwd") {
							_, _ = io.WriteString(remote, "ops:x:1001:1001:Operator:/home/ops:/bin/bash\n")
							_ = remote.Exit(0)
							return
						}
						if strings.Contains(command, "/usr/bin/cat") && strings.Contains(command, "/etc/shadow") {
							shadowCommands.Add(1)
							if prompt := promptPattern.FindString(command); prompt != "" {
								_, _ = io.WriteString(remote.Stderr(), prompt)
								raw, readErr := io.ReadAll(remote)
								if readErr != nil || string(raw) != "account-test-password\n" {
									badPassword.Store(true)
								}
								passwordCommands.Add(1)
							} else if mode == "cached-denied" {
								_ = remote.Exit(1)
								return
							}
							_, _ = io.WriteString(remote, "ops:!:20000:0:30:7:::\n")
							_ = remote.Exit(0)
							return
						}
						_ = remote.Exit(127)
					}}
					done := make(chan struct{})
					go func() { defer close(done); _ = server.Serve(listener) }()
					t.Cleanup(func() { _ = server.Close(); _ = listener.Close(); <-done })
					// This separate test connection resolves the immutable catalog descriptor
					// only. It does not execute any command or grant production authority.
					raw, err := cryptossh.Dial("tcp", listener.Addr().String(), &cryptossh.ClientConfig{User: f.Account.Username(), Auth: []cryptossh.AuthMethod{cryptossh.Password("account-test-password")}, HostKeyCallback: cryptossh.FixedHostKey(signer.PublicKey())})
					if err != nil {
						t.Fatal(err)
					}
					defer raw.Close()
					session, err := owssh.NewSudoSession(ctx, raw, f.Account, owssh.SudoSessionDependencies{Protection: f.Store, Owner: f.Owner, Profiles: owssh.NewStoredSudoProfiles(f.Store)})
					if err != nil {
						t.Fatal(err)
					}
					selection, limits, _, err := owssh.SelectInventoryCommand("collector", "shadow")
					if err != nil {
						t.Fatal(err)
					}
					invocation, err := session.ResolveCommand(ctx, selection, owssh.CommandPassword, limits)
					if err != nil {
						t.Fatal(err)
					}
					descriptor, err := owssh.DescribeSudoInvocation(invocation)
					if err != nil {
						t.Fatal(err)
					}
					if mode != "missing" && mode != "cached-denied" {
						reference := f.Issue(descriptor)
						if mode == "revoked" {
							if err = f.Revoke(reference); err != nil {
								t.Fatal(err)
							}
						}
					}
					process := f.ObservationProcess(f.Pool)
					reads, err := protectedread.New(protectedread.Dependencies{Process: process, Observations: process.Observations(), KnownHosts: knownhosts.NewStore(f.Pool), HostKeyMode: owssh.ModeTOFU, Policy: inventoryPasswordPolicy(mode != "policy-off")})
					if err != nil {
						t.Fatal(err)
					}
					var audits []audit.Event
					service := collector.NewService(f.Pool, func(_ context.Context, code audit.Code, event audit.Event) {
						if code == audit.SystemIntelligenceSudoPasswordUsed {
							audits = append(audits, event)
						}
					}, nil).WithProtectedReads(process.Observations(), reads)
					if _, err = service.RunCycle(ctx, f.Account.HostID()); err != nil {
						t.Fatal("protected collector", err)
					}
					want := int64(0)
					if mode == "exact" {
						want = 1
					}
					if passwordCommands.Load() != want || shadowCommands.Load() != 1 || badPassword.Load() {
						t.Fatalf("mode selection or replay: password=%d shadow=%d", passwordCommands.Load(), shadowCommands.Load())
					}
					if int64(len(audits)) != want {
						t.Fatalf("password audit count=%d want=%d", len(audits), want)
					}
					if want != 0 {
						var detail map[string]any
						if err = json.Unmarshal(audits[0].Detail, &detail); err != nil {
							t.Fatal(err)
						}
						if detail["credential_id"] != f.Account.CredentialID().String() || detail["host_id"] != f.Account.HostID().String() || detail["command_count"] != float64(1) {
							t.Fatal("audit attribution lost", detail)
						}
					}
					var unresolved int
					if err = f.Pool.QueryRow(ctx, `SELECT count(*) FROM credprotect_submissions WHERE outcome IS NULL OR slot_held`).Scan(&unresolved); err != nil || unresolved != 0 {
						t.Fatal("unsettled protected operation", unresolved, err)
					}
				})
			}
		})
	})
}
