package kensa

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"testing"

	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	"github.com/Hanalyx/openwatch/internal/systemconfig"
	gossh "github.com/gliderlabs/ssh"
)

// @spec system-ssh-connectivity
// @ac AC-69
func TestKensaOwnedRootReads(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-69", func(t *testing.T) {
		for _, exit := range []int{0, 1} {
			t.Run(fmt.Sprint(exit), func(t *testing.T) {
				var uid atomic.Int64
				f := newOwnedReadHandlerFixture(t, func(s gossh.Session) {
					if strings.Contains(s.RawCommand(), "/usr/bin/id") {
						uid.Add(1)
						_, _ = io.WriteString(s, "0\n")
						_ = s.Exit(0)
						return
					}
					if s.RawCommand() != "sysctl -n 'net.ipv4.ip_forward'" {
						t.Error("unexpected command", s.RawCommand())
						_ = s.Exit(99)
						return
					}
					_, _ = io.WriteString(s, "1\n")
					_, _ = io.WriteString(s.Stderr(), "fixture stderr\n")
					_ = s.Exit(exit)
				})
				op := f.begin(t, ScanRead)
				factory, e := newReadFactory(op)
				if e != nil {
					t.Fatal(e)
				}
				client, e := factory.Connect(context.Background(), op.hostConfig())
				if e != nil {
					t.Fatal(e)
				}
				for i := 0; i < 2; i++ {
					r, e := client.Run(context.Background(), "sysctl -n 'net.ipv4.ip_forward'")
					if e != nil || r == nil {
						t.Fatal("exact root read refused", e)
					}
					if r.ExitCode != exit || r.Stdout != "1" || r.Stderr != "fixture stderr" {
						t.Fatal("numeric negative/output lost", r)
					}
				}
				if uid.Load() != 1 || f.commands.Load() != 3 {
					t.Fatal("identity not established once", uid.Load(), f.commands.Load())
				}
				d, e := op.Finish()
				if e != nil || d.Commands != 3 || d.Unsupported != 0 {
					t.Fatal("complete read evidence lost", d, e)
				}
			})
		}
	})
}

// @spec system-kensa-executor
// @ac AC-27
// Preview still has unreviewed commands, so its refusal latches. A scan runs
// any command and latches nothing for it (the scan half below); its latch is a
// sudo refusal (TestScanSudoPasswordRequiredFailsClosed).
func TestKensaOwnedRefusalLatch(t *testing.T) {
	t.Run("system-kensa-executor/AC-27", func(t *testing.T) {
		f := newOwnedReadFixture(t)
		op := f.begin(t, PreviewRead)
		factory, e := newReadFactory(op)
		if e != nil {
			t.Fatal(e)
		}
		client, e := factory.Connect(context.Background(), op.hostConfig())
		if e != nil {
			t.Fatal(e)
		}
		if r, e := client.Run(context.Background(), "unreviewed command"); e == nil || r != nil || !errors.Is(e, owssh.ErrUnsupportedInvocation) {
			t.Fatal("unsupported input accepted", e)
		}
		if r, e := client.Run(context.Background(), "sysctl -n 'net.ipv4.ip_forward'"); e == nil || r != nil {
			t.Fatal("later read after swallowed refusal", e)
		}
		if f.commands.Load() != 0 {
			t.Fatal("refusal launched a command")
		}
		d, e := op.Finish()
		if e == nil || d.Unsupported != 1 {
			t.Fatal("refusal absent from terminal evidence", d, e)
		}
		// Scan side (C-30, AC-41): the same unreviewed input runs, nothing
		// latches, and the next command runs too.
		g := newOwnedReadFixture(t)
		scan := g.begin(t, ScanRead)
		sf, e := newReadFactory(scan)
		if e != nil {
			t.Fatal(e)
		}
		sc, e := sf.Connect(context.Background(), scan.hostConfig())
		if e != nil {
			t.Fatal(e)
		}
		for _, input := range []string{"unreviewed command", "sysctl -n 'net.ipv4.ip_forward'"} {
			if r, e := sc.Run(context.Background(), input); e != nil || r == nil {
				t.Fatal("scan refused or latched on an unreviewed input", input, e)
			}
		}
		if sd, e := scan.Finish(); e != nil || sd.Unsupported != 0 || sd.Commands != 3 {
			t.Fatal("scan evidence", sd.Unsupported, sd.Commands, e)
		}
	})
}

type cancelReadPolicy struct{ cancel context.CancelFunc }

func (p *cancelReadPolicy) LoadSecurity(ctx context.Context) (systemconfig.SecurityConfig, error) {
	p.cancel()
	<-ctx.Done()
	return systemconfig.SecurityConfig{}, context.Canceled
}

// @spec system-kensa-executor
// @ac AC-30
// Preview's sudo path waits on policy; a scan never loads it (C-30).
func TestKensaPrelaunchFailureKeepsCommandIdentity(t *testing.T) {
	t.Run("system-kensa-executor/AC-30", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		f := newOwnedReadHandlerFixture(t, func(s gossh.Session) {
			if !strings.Contains(s.RawCommand(), "/usr/bin/id") {
				t.Error("command launched after policy cancellation")
			}
			_, _ = io.WriteString(s, "1000\n")
			_ = s.Exit(0)
		})
		f.coordinator.state.deps.Policy = &cancelReadPolicy{cancel: cancel}
		op := f.begin(t, PreviewRead)
		factory, e := newReadFactory(op)
		if e != nil {
			t.Fatal(e)
		}
		client, e := factory.Connect(context.Background(), op.hostConfig())
		if e != nil {
			t.Fatal(e)
		}
		if _, e = client.Run(ctx, "sysctl -n 'net.ipv4.ip_forward'"); !errors.Is(e, context.Canceled) {
			t.Fatal("policy wait lost cancellation", e)
		}
		d, _ := op.Finish()
		if len(d.Ledger) != 2 {
			t.Fatal("prelaunch failure lost selected command evidence", len(d.Ledger))
		}
		last := d.Ledger[1]
		if last.Entry == "" || last.InputSHA256 == "" || last.Reason != "canceled" || last.Execution != owssh.ExecutionNotStarted || last.ExitStatus != nil {
			t.Fatal("incomplete prelaunch refusal evidence", last)
		}
		if f.commands.Load() != 1 || d.Commands != 1 {
			t.Fatal("refusal counted as execution", f.commands.Load(), d.Commands)
		}
		// Scan side (C-30): a scan never consults sudo policy. The same
		// canceling policy is never called, and the command runs.
		scanCtx, scanCancel := context.WithCancel(context.Background())
		defer scanCancel()
		var consulted atomic.Bool
		g := newOwnedReadHandlerFixture(t, func(s gossh.Session) { _, _ = io.WriteString(s, "1000\n"); _ = s.Exit(0) })
		g.coordinator.state.deps.Policy = &cancelReadPolicy{cancel: func() { consulted.Store(true); scanCancel() }}
		scan := g.begin(t, ScanRead)
		sf, e := newReadFactory(scan)
		if e != nil {
			t.Fatal(e)
		}
		sc, e := sf.Connect(context.Background(), scan.hostConfig())
		if e != nil {
			t.Fatal(e)
		}
		if r, e := sc.Run(scanCtx, "sysctl -n 'net.ipv4.ip_forward'"); e != nil || r == nil || consulted.Load() {
			t.Fatal("scan consulted sudo policy", e, consulted.Load())
		}
		if sd, e := scan.Finish(); e != nil || sd.Commands != 2 {
			t.Fatal("scan evidence", sd.Commands, e)
		}
	})
}
