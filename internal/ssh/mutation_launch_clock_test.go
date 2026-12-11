package ssh

import (
	"context"
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	gossh "github.com/gliderlabs/ssh"
	cryptossh "golang.org/x/crypto/ssh"
)

// @spec system-ssh-connectivity
// @ac AC-73
func TestMutationCommandClockStartsAtLaunch(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-73", func(t *testing.T) {
		for _, family := range []string{"plain", "cached"} {
			t.Run(family, func(t *testing.T) {
				done := make(chan struct{})
				var launches atomic.Int32
				raw := sudoTestClientWithChannel(t, func(s gossh.Session) {
					launches.Add(1)
					_, _ = io.WriteString(s, "complete\n")
					if family == "cached" {
						_, _ = io.WriteString(s.Stderr(), sudoTestMarker(s))
					}
					_ = s.Exit(0)
				}, func(server *gossh.Server, conn *cryptossh.ServerConn, ch cryptossh.NewChannel, ctx gossh.Context) {
					defer close(done)
					time.Sleep(500 * time.Millisecond)
					gossh.DefaultSessionHandler(server, conn, ch, ctx)
				})
				t.Cleanup(func() {
					_ = raw.Close()
					select {
					case <-done:
					case <-time.After(3 * time.Second):
						t.Error("session fixture did not join")
					}
				})
				f := newProtectedFixture(t, "ops")
				host, portText, e := net.SplitHostPort(raw.RemoteAddr().String())
				if e != nil {
					t.Fatal(e)
				}
				port, e := strconv.Atoi(portText)
				if e != nil {
					t.Fatal(e)
				}
				account, _, e := f.stage(t, host, port, activePassword("ops", "P1"), SecretKindPassword)
				if e != nil {
					t.Fatal(e)
				}
				budget, e := credprotect.NewMutationBudget(context.Background(), time.Minute)
				if e != nil {
					t.Fatal(e)
				}
				defer budget.Close()
				client, e := newProtectedClient(withRecordingBudget(context.Background(), mutationOwnedBudget{budget}), raw, account, connectorDeps(f), General)
				if e != nil {
					t.Fatal(e)
				}
				defer client.Close()
				window, e := budget.CommandWindow()
				if e != nil {
					t.Fatal(e)
				}
				if family == "plain" {
					selection, limits, _, e := SelectInventoryCommand("collector", "kernel")
					if e != nil {
						t.Fatal(e)
					}
					limits.TimeoutMillis = 200
					report, e := client.RunPlain(budget.WorkContext(), selection, limits, window)
					if e != nil || !report.Complete || report.ExitStatus == nil || *report.ExitStatus != 0 {
						t.Fatal("setup consumed command execution clock", report.Complete, e)
					}
				} else {
					entry := fixtureCatalogEntry(t)
					client.sudo.catalog = catalogFixture(t, entry)
					limits := ExecutionLimits{TimeoutMillis: 200, StdoutBytes: 4096, StderrBytes: 4096}
					report, e := client.RunSudo(budget.WorkContext(), selectionOf(entry), CommandCached, limits, window)
					if e != nil || !report.Command.Complete || report.Command.ExitStatus == nil || *report.Command.ExitStatus != 0 {
						t.Fatal("setup consumed sudo execution clock", report.Command.Complete, e)
					}
				}
				if launches.Load() != 1 {
					t.Fatal("command replay or no launch", launches.Load())
				}
			})
		}
	})
}
