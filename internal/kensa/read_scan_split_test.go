package kensa

import (
	"context"
	"errors"
	"io"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	kensaapi "github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	"github.com/Hanalyx/openwatch/internal/systemconfig"
	gossh "github.com/gliderlabs/ssh"
)

// An input that no reviewed catalog entry names. Scans run it; preview refuses it.
const unreviewedScanInput = "grep -E '^PASS_MAX_DAYS' /etc/login.defs"

// passwordReadPolicy permits credential sudo passwords, so a test proves that
// scan never uses one even when policy would allow it.
type passwordReadPolicy struct{}

func (*passwordReadPolicy) LoadSecurity(context.Context) (systemconfig.SecurityConfig, error) {
	return systemconfig.SecurityConfig{AllowCredentialSudoPassword: true}, nil
}

// scanTestMarker reproduces the marker wrapper's command-start line from the
// nonce the wrapper passes after its ow-exec argument.
// stdinCounter counts bytes a host receives on stdin.
type stdinCounter struct{ n *atomic.Int64 }

func (c stdinCounter) Write(b []byte) (int, error) { c.n.Add(int64(len(b))); return len(b), nil }

func scanTestMarker(s gossh.Session) string {
	args := s.Command()
	for i, a := range args {
		if a == "ow-exec" && i+1 < len(args) {
			return "OWEXEC-" + args[i+1] + "\n"
		}
	}
	return ""
}

// scanHostFixture answers the UID probe with uid, then hands every other
// command to reply. It records each command.
type scanHostFixture struct {
	*ownedReadFixture
	mu  sync.Mutex
	raw []string
}

func (h *scanHostFixture) launched() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.raw...)
}

func newScanHostFixture(t *testing.T, uid string, reply func(gossh.Session)) *scanHostFixture {
	t.Helper()
	h := &scanHostFixture{}
	h.ownedReadFixture = newOwnedReadHandlerFixture(t, func(s gossh.Session) {
		if strings.Contains(s.RawCommand(), "/usr/bin/id") {
			_, _ = io.WriteString(s, uid+"\n")
			_ = s.Exit(0)
			return
		}
		h.mu.Lock()
		h.raw = append(h.raw, s.RawCommand())
		h.mu.Unlock()
		reply(s)
	})
	return h
}

func (h *scanHostFixture) connect(t *testing.T, kind ReadKind) (*ReadOperation, kensaapi.Transport) {
	t.Helper()
	op := h.begin(t, kind)
	factory, e := newReadFactory(op)
	if e != nil {
		t.Fatal(e)
	}
	client, e := factory.Connect(context.Background(), op.hostConfig())
	if e != nil {
		t.Fatal(e)
	}
	return op, client
}

func (h *scanHostFixture) sudoSubmissions(t *testing.T) int {
	t.Helper()
	var n int
	if e := h.pool.QueryRow(context.Background(), "SELECT count(*) FROM credprotect_submissions WHERE stage='sudo'").Scan(&n); e != nil {
		t.Fatal(e)
	}
	return n
}

// scanBeyondLogin reports attempts or password writes beyond the SSH login's
// own legs: the fixture logs in with a password, which is counted, but no
// scan command may reserve an attempt or write a password.
func scanBeyondLogin(d ReadDiagnostics) bool {
	if d.Attempts != int64(len(d.Login)) || d.PasswordWrites > int64(len(d.Login)) {
		return true
	}
	for _, v := range d.Ledger {
		if v.Attempt != nil || v.Verification != nil {
			return true
		}
	}
	return false
}

// @spec system-kensa-executor
// @ac AC-41
// A root login runs an unreviewed scan input verbatim, with no stdin, and a
// nonzero exit stays data.
func TestScanRunsUnreviewedRootCommand(t *testing.T) {
	t.Run("system-kensa-executor/AC-41", func(t *testing.T) {
		h := newScanHostFixture(t, "0", func(s gossh.Session) {
			_, _ = io.WriteString(s, "PASS_MAX_DAYS 99999\n")
			_ = s.Exit(1)
		})
		op, client := h.connect(t, ScanRead)
		r, e := client.Run(context.Background(), unreviewedScanInput)
		if e != nil || r == nil {
			t.Fatal("unreviewed scan input refused on a root login", e)
		}
		if r.ExitCode != 1 || r.Stdout != "PASS_MAX_DAYS 99999" {
			t.Fatal("scan result lost", r)
		}
		if len(h.launched()) != 1 || h.launched()[0] != unreviewedScanInput {
			t.Fatal("root scan input not run verbatim", h.launched())
		}
		d, e := op.Finish()
		if e != nil || d.Commands != 2 || d.Unsupported != 0 || scanBeyondLogin(d) {
			t.Fatal("root scan evidence", d, e)
		}
	})
}

// @spec system-kensa-executor
// @ac AC-41
// A non-root login runs an unreviewed scan input under cached sudo only, even
// when policy permits a credential sudo password: no reservation, no stdin.
// The host acts as a sudo that prompts: it echoes any OpenWatch prompt token
// on stderr and counts every byte that then arrives on stdin.
func TestScanRunsUnreviewedCachedSudo(t *testing.T) {
	t.Run("system-kensa-executor/AC-41", func(t *testing.T) {
		var stdin atomic.Int64
		prompt := regexp.MustCompile(`OWPROMPT-[0-9a-f]+:`)
		h := newScanHostFixture(t, "1000", func(s gossh.Session) {
			if p := prompt.FindString(s.RawCommand()); p != "" {
				_, _ = io.WriteString(s.Stderr(), p)
			}
			read := make(chan struct{})
			go func() { defer close(read); _, _ = io.Copy(stdinCounter{&stdin}, s) }()
			select {
			case <-read:
			case <-time.After(2 * time.Second):
			}
			_, _ = io.WriteString(s.Stderr(), scanTestMarker(s))
			_, _ = io.WriteString(s, "PASS_MAX_DAYS 90\n")
			_ = s.Exit(0)
		})
		h.coordinator.state.deps.Policy = &passwordReadPolicy{}
		op, client := h.connect(t, ScanRead)
		r, e := client.Run(context.Background(), unreviewedScanInput)
		if e != nil || r == nil {
			t.Fatal("unreviewed scan input refused under cached sudo", e)
		}
		if r.ExitCode != 0 || r.Stdout != "PASS_MAX_DAYS 90" || strings.Contains(r.Stderr, "OWEXEC-") {
			t.Fatal("cached sudo scan result", r)
		}
		if len(h.launched()) != 1 || !strings.HasPrefix(h.launched()[0], "'/usr/bin/sudo' '-n' '-u' 'root' '--' '/bin/sh' '-c'") || strings.Contains(h.launched()[0], "OWPROMPT-") || !strings.Contains(h.launched()[0], "PASS_MAX_DAYS") {
			t.Fatal("scan input not run in the sudo -n marker shell form", h.launched())
		}
		if n := stdin.Load(); n != 0 {
			t.Fatal("scan wrote to a prompting sudo's stdin", n)
		}
		d, e := op.Finish()
		if e != nil || d.Commands != 2 || d.Unsupported != 0 || scanBeyondLogin(d) {
			t.Fatal("cached sudo scan evidence", d, e)
		}
		if n := h.sudoSubmissions(t); n != 0 {
			t.Fatal("scan reserved a sudo password attempt", n)
		}
	})
}

// @spec system-kensa-executor
// @ac AC-41
// A host whose sudo asks for a password fails the scan closed with
// sudo_password_required, writes no password and launches nothing more.
func TestScanSudoPasswordRequiredFailsClosed(t *testing.T) {
	t.Run("system-kensa-executor/AC-41", func(t *testing.T) {
		h := newScanHostFixture(t, "1000", func(s gossh.Session) {
			_, _ = io.WriteString(s.Stderr(), "sudo: a password is required\n")
			_ = s.Exit(1)
		})
		h.coordinator.state.deps.Policy = &passwordReadPolicy{}
		op, client := h.connect(t, ScanRead)
		if r, e := client.Run(context.Background(), unreviewedScanInput); e == nil || r != nil || !errors.Is(e, owssh.ErrSudoPasswordRequired) {
			t.Fatal("password sudo host not refused as sudo_password_required", r, e)
		}
		if r, e := client.Run(context.Background(), "cat /etc/os-release"); e == nil || r != nil {
			t.Fatal("scan continued after a sudo refusal", r, e)
		}
		if len(h.launched()) != 1 {
			t.Fatal("refusal launched more commands", h.launched())
		}
		d, e := op.Finish()
		var failure *credprotect.AttemptFailure
		if e == nil || !errors.As(e, &failure) || failure.Reason != credprotect.FailureSudoPasswordRequired || scanBeyondLogin(d) {
			t.Fatal("refusal evidence", d, e)
		}
		if n := h.sudoSubmissions(t); n != 0 {
			t.Fatal("scan reserved a sudo password attempt", n)
		}
	})
}

// @spec system-kensa-executor
// @ac AC-26
// Preview keeps the exact-bytes catalog: an unreviewed input refuses before any
// launch and latches, as scans did before the split.
func TestPreviewRefusesUnreviewedCommand(t *testing.T) {
	t.Run("system-kensa-executor/AC-26", func(t *testing.T) {
		h := newScanHostFixture(t, "0", func(s gossh.Session) { _ = s.Exit(0) })
		op, client := h.connect(t, PreviewRead)
		if r, e := client.Run(context.Background(), unreviewedScanInput); e == nil || r != nil || !errors.Is(e, owssh.ErrUnsupportedInvocation) {
			t.Fatal("preview admitted an unreviewed input", r, e)
		}
		if r, e := client.Run(context.Background(), "sysctl -n 'net.ipv4.ip_forward'"); e == nil || r != nil {
			t.Fatal("preview continued after a refusal", r, e)
		}
		if h.commands.Load() != 0 || len(h.launched()) != 0 {
			t.Fatal("preview refusal launched a command", h.commands.Load(), h.launched())
		}
		d, e := op.Finish()
		if e == nil || d.Unsupported != 1 {
			t.Fatal("preview refusal evidence", d, e)
		}
	})
}

// @spec system-kensa-executor
// @ac AC-45
// An over-cap output fails only that command: Run returns ErrScanOutputCap,
// the ledger keeps a full entry for it, and later commands still run.
func TestScanOutputCapDoesNotLatch(t *testing.T) {
	t.Run("system-kensa-executor/AC-45", func(t *testing.T) {
		previous := scanReadStdoutCap
		scanReadStdoutCap = 1024
		t.Cleanup(func() { scanReadStdoutCap = previous })
		h := newScanHostFixture(t, "0", func(s gossh.Session) {
			if strings.HasPrefix(s.RawCommand(), "find") {
				_, _ = io.WriteString(s, strings.Repeat("x", 4096))
			} else {
				_, _ = io.WriteString(s, "2\n")
			}
			_ = s.Exit(0)
		})
		op, client := h.connect(t, ScanRead)
		const big = "find / -xdev -perm -0002 -type f"
		if r, e := client.Run(context.Background(), big); r != nil || !errors.Is(e, ErrScanOutputCap) {
			t.Fatal("over-cap output not refused as ErrScanOutputCap", r, e)
		}
		r, e := client.Run(context.Background(), "sysctl -n kernel.randomize_va_space")
		if e != nil || r == nil || r.Stdout != "2" {
			t.Fatal("capped output latched the scan", r, e)
		}
		d, e := op.Finish()
		if e != nil {
			t.Fatal("capped output failed the operation", e)
		}
		found := false
		for _, v := range d.Ledger {
			if v.InputSHA256 == readHash([]byte(big)) && v.Reason == "output_cap" {
				found = true
			}
		}
		if !found {
			t.Fatal("capped command has no full ledger entry", d.Ledger)
		}
	})
}
