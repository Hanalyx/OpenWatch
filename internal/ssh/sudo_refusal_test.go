package ssh

import (
	"context"
	"errors"
	"io"
	"path"
	"regexp"
	"strings"
	"testing"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	gossh "github.com/gliderlabs/ssh"
)

// @spec system-sudo-refusal-reason
// @ac AC-01
func TestCachedSudoRefusalReasons(t *testing.T) {
	t.Run("system-sudo-refusal-reason/AC-01", func(t *testing.T) {
		const required = "sudo: a password is required\n"
		type reply struct {
			marker bool   // print the exact command-start marker first
			stderr string // what sudo or the command prints
			exit   int    // -1 drops the channel without an exit status
		}
		for _, tc := range []struct {
			name     string
			shell    bool
			password bool
			argv     []string // direct form's input, executable and args; default the fixture's cat
			reply    reply
			want     error // nil: neither sudo sentinel
		}{
			{name: "shell password required", shell: true, reply: reply{stderr: required, exit: 1}, want: ErrSudoPasswordRequired},
			{name: "shell password required any case", shell: true, reply: reply{stderr: "SUDO: A PASSWORD IS REQUIRED\n", exit: 1}, want: ErrSudoPasswordRequired},
			{name: "shell other locale refused", shell: true, reply: reply{stderr: "sudo: se requiere una contraseña\n", exit: 1}, want: ErrSudoRefused},
			{name: "shell silent refusal", shell: true, reply: reply{exit: 1}, want: ErrSudoRefused},
			{name: "direct password required", reply: reply{stderr: required, exit: 1}, want: ErrSudoPasswordRequired},
			// Controls: each boundary keeps execution_not_established or an answer.
			{name: "shell command itself failed", shell: true, reply: reply{marker: true, stderr: required, exit: 1}},
			{name: "shell incomplete exchange", shell: true, reply: reply{stderr: required, exit: -1}},
			{name: "shell other exit status", shell: true, reply: reply{stderr: required, exit: 2}},
			{name: "direct command failed", reply: reply{stderr: "iptables: permission denied\n", exit: 1}},
			{name: "password mode", shell: true, password: true, reply: reply{stderr: required, exit: 1}},
			// /usr/bin/true cannot exit 1 itself, so there exit 1 is sudo's refusal in any locale.
			{name: "direct true probe silent refusal", argv: []string{"/usr/bin/true"}, reply: reply{exit: 1}, want: ErrSudoRefused},
			{name: "direct true probe other locale", argv: []string{"/usr/bin/true"}, reply: reply{stderr: "sudo: se requiere una contraseña\n", exit: 1}, want: ErrSudoRefused},
			{name: "direct true probe password required", argv: []string{"/usr/bin/true"}, reply: reply{stderr: required, exit: 1}, want: ErrSudoPasswordRequired},
			{name: "direct true probe other exit status", argv: []string{"/usr/bin/true"}, reply: reply{exit: 2}},
			{name: "direct nft failed without the text", argv: []string{"/usr/sbin/nft", "list", "ruleset"}, reply: reply{stderr: "nft: permission denied\n", exit: 1}},
			{name: "direct true with an argument", argv: []string{"/usr/bin/true", "x"}, reply: reply{exit: 1}},
			{name: "direct id without arguments", argv: []string{"/usr/bin/id"}, reply: reply{exit: 1}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				s, f, p, e := invocationSessionFixture(t, func(remote gossh.Session) {
					if tc.reply.marker {
						_, _ = io.WriteString(remote.Stderr(), sudoTestMarker(remote))
					}
					_, _ = io.WriteString(remote.Stderr(), tc.reply.stderr)
					if tc.reply.exit < 0 {
						_ = remote.Close()
						return
					}
					_ = remote.Exit(tc.reply.exit)
				})
				if tc.shell {
					e.form, e.executable, e.script, e.args, e.exit = "shell", "", "exit 1", nil, "negative_as_data"
					s.catalog = catalogFixture(t, e)
				}
				if tc.argv != nil {
					e.input = strings.Join(append([]string{path.Base(tc.argv[0])}, tc.argv[1:]...), " ")
					e.executable, e.args, e.modes = tc.argv[0], tc.argv[1:], []CommandMode{CommandCached}
					s.catalog = catalogFixture(t, e)
				}
				mode, auth := CommandCached, credprotect.PreparedAuthentication{}
				if tc.password {
					mode, auth = CommandPassword, p
					activateInvocation(t, f, p)
				}
				r, err := s.Run(context.Background(), resolveFixture(t, s, e, mode), auth)
				for _, sentinel := range []error{ErrSudoPasswordRequired, ErrSudoRefused} {
					if got := errors.Is(err, sentinel); got != (sentinel == tc.want) {
						t.Fatalf("errors.Is(%v)=%v want %v: %+v %v", sentinel, got, sentinel == tc.want, r, err)
					}
				}
				if tc.want != nil && (!errors.Is(err, ErrExecutionNotEstablished) || r.Execution != ExecutionNotEstablished || !r.Complete) {
					t.Fatalf("a sudo refusal must stay not established: %+v %v", r, err)
				}
				if tc.reply.marker && (err != nil || r.Execution != ExecutionEstablished) {
					t.Fatalf("a started command's failure is its answer: %+v %v", r, err)
				}
				// The reason is a fixed label: host stderr never becomes error text.
				if err != nil && regexp.MustCompile(`(?i)password is required|contraseña|permission denied`).MatchString(err.Error()) {
					t.Fatalf("host stderr reached the error text: %v", err)
				}
				if tc.password || tc.reply.exit < 0 {
					return
				}
				// The owned client reports the same fact as its fixed failure reason.
				c, ce := newProtectedClient(context.Background(), s.client, p.Account(), connectorDeps(f), General)
				if ce != nil {
					t.Fatal(ce)
				}
				c.sudo.catalog = s.catalog
				t.Cleanup(func() { _ = c.Close() })
				w, we := credprotect.NewReadWindow(context.Background())
				if we != nil {
					t.Fatal(we)
				}
				_, err = c.RunSudo(context.Background(), selectionOf(e), CommandCached, ExecutionLimits{TimeoutMillis: 5000, StdoutBytes: 4096, StderrBytes: 4096}, w)
				want := credprotect.FailureExecutionNotEstablished
				switch {
				case tc.reply.marker:
					want = ""
				case tc.want == ErrSudoPasswordRequired:
					want = credprotect.FailureSudoPasswordRequired
				case tc.want == ErrSudoRefused:
					want = credprotect.FailureSudoRefused
				}
				var failure *credprotect.AttemptFailure
				got := credprotect.FailureReason("")
				if errors.As(err, &failure) {
					got = failure.Reason
				}
				if got != want || (want == "") != (err == nil) || want != "" && !errors.Is(err, ErrExecutionNotEstablished) {
					t.Fatalf("owned reason=%q want %q: %v", got, want, err)
				}
			})
		}
	})
}

// @spec system-sudo-refusal-reason
// @ac AC-01
// The classifier itself, at each boundary, independent of the call site's
// own established check: a started command and an exchange that ended
// without completing are never a sudo refusal, even with exit 1 and the text.
func TestCachedSudoRefusalBoundaries(t *testing.T) {
	t.Run("system-sudo-refusal-reason/AC-01", func(t *testing.T) {
		const marker = "OWEXEC-fixture-nonce\n"
		exchange := func(complete bool, exit int, marker, stderr string) *sudoExchange {
			x := &sudoExchange{marker: marker, exit: exit, complete: complete, invoked: true}
			x.prompt.capture.data = []byte(stderr)
			return x
		}
		for _, tc := range []struct {
			name string
			x    *sudoExchange
			only bool // the command cannot exit 1 itself
			want error
		}{
			{"shell refused with text", exchange(true, 1, marker, "sudo: a password is required\n"), false, ErrSudoPasswordRequired},
			{"shell refused silently", exchange(true, 1, marker, ""), false, ErrSudoRefused},
			{"direct refused with text", exchange(true, 1, "", "sudo: a password is required\n"), false, ErrSudoPasswordRequired},
			{"started then failed", exchange(true, 1, marker, marker+"sudo: a password is required\n"), false, nil},
			{"exit 1 but incomplete", exchange(false, 1, marker, "sudo: a password is required\n"), false, nil},
			{"exit 2", exchange(true, 2, marker, "sudo: a password is required\n"), false, nil},
			{"direct without text", exchange(true, 1, "", "denied\n"), false, nil},
			{"true probe without text", exchange(true, 1, "", ""), true, ErrSudoRefused},
			{"true probe with text", exchange(true, 1, "", "sudo: a password is required\n"), true, ErrSudoPasswordRequired},
			{"true probe incomplete", exchange(false, 1, "", ""), true, nil},
			{"true probe exit 2", exchange(true, 2, "", ""), true, nil},
		} {
			if got := cachedSudoRefusal(tc.x, tc.only); got != tc.want {
				t.Errorf("%s: got %v want %v", tc.name, got, tc.want)
			}
		}
	})
}
