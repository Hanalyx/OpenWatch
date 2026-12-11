package kensa

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	gossh "github.com/gliderlabs/ssh"
)

// @spec system-kensa-executor
// @ac AC-27
func TestProtectedKensaRealDetectionFailure(t *testing.T) {
	t.Run("system-kensa-executor/AC-27", func(t *testing.T) {
		f := newOwnedReadHandlerFixture(t, func(s gossh.Session) {
			if strings.Contains(s.RawCommand(), "/usr/bin/id") {
				_, _ = io.WriteString(s, "0\n")
				_ = s.Exit(0)
				return
			}
			_ = s.Close()
			<-s.Context().Done()
		})
		scan, _, e := NewProductionReadFuncs(f.coordinator.state.deps)
		if e != nil {
			t.Fatal(e)
		}
		op := f.begin(t, ScanRead)
		result, e := NewExecutor(nil, nil).WithScanFunc(scan).RunRead(context.Background(), op)
		if e == nil || !errors.Is(e, owssh.ErrExecutionNotEstablished) {
			t.Fatal("real detection swallowed the transport failure", e)
		}
		if f.commands.Load() != 2 {
			t.Fatal("detection launched after failure", f.commands.Load())
		}
		d, finishErr := op.Finish()
		if !errors.Is(finishErr, owssh.ErrExecutionNotEstablished) || d.Reason == "" {
			t.Fatal("terminal cause lost", finishErr)
		}
		if result != nil && result.HostID != f.host {
			t.Fatal("partial result retargeted")
		}
	})
}

// @spec system-kensa-executor
// @ac AC-28
func TestProtectedKensaRealPreview(t *testing.T) {
	t.Run("system-kensa-executor/AC-28", func(t *testing.T) {
		f := newOwnedReadHandlerFixture(t, func(s gossh.Session) {
			command := s.RawCommand()
			switch {
			case strings.Contains(command, "/usr/bin/id"):
				_, _ = io.WriteString(s, "0\n")
			case command == "sysctl -n 'net.ipv4.ip_forward'":
				_, _ = io.WriteString(s, "0\n")
			case strings.HasPrefix(command, "if [ -e '/etc/sysctl.d/99-kensa_net.ipv4.ip_forward.conf'"):
				_, _ = io.WriteString(s, "__KENSA_ABSENT__")
			default:
				t.Error("preview attempted a non-capture command", command)
				_ = s.Exit(99)
				return
			}
			_ = s.Exit(0)
		})
		_, preview, e := NewProductionReadFuncs(f.coordinator.state.deps)
		if e != nil {
			t.Fatal(e)
		}
		wrong := f.begin(t, ScanRead)
		if _, _, e = preview(context.Background(), wrong); !errors.Is(e, credprotect.ErrInvalid) || f.auth.Load() != 0 {
			t.Fatal("preview accepted scan operation", e)
		}
		op := f.begin(t, PreviewRead)
		plan, _, e := preview(context.Background(), op)
		if e != nil || plan == nil || plan.RuleID != "sysctl-net-ipv4-ip-forward" || len(plan.Before) == 0 {
			t.Fatal("real capture preview failed", plan, e)
		}
		if f.commands.Load() != 3 {
			t.Fatal("unexpected preview execution count", f.commands.Load())
		}
		if _, e = op.Finish(); e != nil {
			t.Fatal(e)
		}
	})
}

// @spec system-kensa-executor
// @ac AC-25
func TestProtectedKensaReadCompositionBinding(t *testing.T) {
	t.Run("system-kensa-executor/AC-25", func(t *testing.T) {
		f := newOwnedReadFixture(t)
		strict := f.coordinator.state.deps
		strict.HostKeyMode = owssh.ModeStrict
		scan, _, e := NewProductionReadFuncs(strict)
		if e != nil {
			t.Fatal(e)
		}
		op := f.begin(t, ScanRead)
		if _, _, e = scan(context.Background(), op); !errors.Is(e, credprotect.ErrInvalid) || f.auth.Load() != 0 {
			t.Fatal("different composition accepted operation and authenticated", e, f.auth.Load())
		}
	})
}

// @spec system-kensa-executor
// @ac AC-27
func TestProtectedKensaRealOSAndCheckFailures(t *testing.T) {
	t.Run("system-kensa-executor/AC-27", func(t *testing.T) {
		for _, stage := range []string{"os", "check"} {
			t.Run(stage, func(t *testing.T) {
				f := newOwnedReadHandlerFixture(t, func(s gossh.Session) {
					switch {
					case strings.Contains(s.RawCommand(), "/usr/bin/id"):
						_, _ = io.WriteString(s, "0\n")
						_ = s.Exit(0)
					case s.RawCommand() == "cat /etc/os-release 2>/dev/null":
						if stage == "os" {
							_ = s.Close()
							<-s.Context().Done()
							return
						}
						_, _ = io.WriteString(s, "ID=rhel\nVERSION_ID=9\n")
						_ = s.Exit(0)
					default:
						_ = s.Exit(1)
					}
				})
				scan, _, e := NewProductionReadFuncs(f.coordinator.state.deps)
				if e != nil {
					t.Fatal(e)
				}
				op := f.begin(t, ScanRead)
				result, e := NewExecutor(nil, nil).WithScanFunc(scan).RunRead(context.Background(), op)
				if e == nil {
					t.Fatal("real engine turned missing observation into completed scan", result)
				}
				d, finishErr := op.Finish()
				if finishErr == nil || d.Rules != 779 {
					t.Fatal("lost terminal failure or full rule denominator", d, finishErr)
				}
				if stage == "os" && !errors.Is(e, owssh.ErrExecutionNotEstablished) {
					t.Fatal("OS failure identity lost", e)
				}
				if stage == "check" && (!errors.Is(e, owssh.ErrUnsupportedInvocation) || d.Unsupported != 1) {
					t.Fatal("unknown check not retained exactly once", d.Unsupported, e)
				}
				t.Logf("stage=%s remote_commands=%d rules=%d unsupported=%d", stage, f.commands.Load(), d.Rules, d.Unsupported)
			})
		}
	})
}

// @spec system-kensa-evidence-key
// @ac AC-08
// The protected plan preview composes with KENSA_SIGNING_KEY empty, so an
// operator's unusable key cannot take the preview down, and the operator's
// setting is put back afterwards (C-04).
func TestProtectedPreviewComposesWithoutSigningKey(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-08", func(t *testing.T) {
		f := newOwnedReadHandlerFixture(t, func(s gossh.Session) {
			command := s.RawCommand()
			switch {
			case strings.Contains(command, "/usr/bin/id"):
				_, _ = io.WriteString(s, "0\n")
			case command == "sysctl -n 'net.ipv4.ip_forward'":
				_, _ = io.WriteString(s, "0\n")
			case strings.HasPrefix(command, "if [ -e '/etc/sysctl.d/99-kensa_net.ipv4.ip_forward.conf'"):
				_, _ = io.WriteString(s, "__KENSA_ABSENT__")
			default:
				_ = s.Exit(99)
				return
			}
			_ = s.Exit(0)
		})
		gone := filepath.Join(t.TempDir(), "operator-gone.key")
		t.Setenv(KensaSigningKeyEnv, gone)
		_, preview, e := NewProductionReadFuncs(f.coordinator.state.deps)
		if e != nil {
			t.Fatal(e)
		}
		op := f.begin(t, PreviewRead)
		plan, _, e := preview(context.Background(), op)
		if e != nil || plan == nil || plan.RuleID != "sysctl-net-ipv4-ip-forward" {
			t.Fatal("preview failed with an unusable operator signing key", plan, e)
		}
		if _, e = op.Finish(); e != nil {
			t.Fatal(e)
		}
		if got := os.Getenv(KensaSigningKeyEnv); got != gone {
			t.Fatalf("KENSA_SIGNING_KEY = %q after the preview, want the operator's %q", got, gone)
		}
	})
}
