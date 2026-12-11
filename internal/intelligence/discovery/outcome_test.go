// @spec system-host-discovery
//
// AC traceability (this file):
//
//	AC-26  TestClassifyOutcome_AndSudoDenied
//	AC-28  TestProbeFirewall_ReasonOnNonObservation

package discovery

import (
	"context"
	"errors"
	"testing"

	"github.com/Hanalyx/openwatch/internal/intelligence/probe"
)

// @ac AC-26
// AC-26: classifyOutcome maps a probe's (out, err) to a non-observed reason —
// deadline→timeout, other error→failed, sudo signature→denied, non-zero exit
// without a signature→failed; sudoDenied is a case-insensitive substring match.
func TestClassifyOutcome_AndSudoDenied(t *testing.T) {
	t.Run("system-host-discovery/AC-26", func(t *testing.T) {
		cases := []struct {
			name string
			out  string
			err  error
			want string
		}{
			{"deadline is timeout", "partial", context.DeadlineExceeded, probe.OutcomeTimeout},
			{"wrapped deadline is timeout", "x", errWrap(context.DeadlineExceeded), probe.OutcomeTimeout},
			{"transport error is failed", "x", errors.New("ssh: connection lost"), probe.OutcomeFailed},
			{"sudo password signature is denied", "sudo: a password is required", nil, probe.OutcomeDenied},
			{"sudoers signature is denied", "owadmin is not in the sudoers file", nil, probe.OutcomeDenied},
			{"not-allowed signature is denied", "user is not allowed to execute", nil, probe.OutcomeDenied},
			{"command-not-found is failed", "bash: getenforce: command not found", nil, probe.OutcomeFailed},
			{"empty non-zero is failed", "", nil, probe.OutcomeFailed},
		}
		for _, c := range cases {
			if got := probe.ClassifyOutcome([]byte(c.out), c.err); got != c.want {
				t.Errorf("%s: probe.ClassifyOutcome(%q, %v) = %q, want %q", c.name, c.out, c.err, got, c.want)
			}
		}

		// sudoDenied is case-insensitive and does not false-positive on benign
		// output.
		if !probe.SudoDenied([]byte("SUDO: A PASSWORD IS REQUIRED")) {
			t.Error("sudoDenied should match case-insensitively")
		}
		if probe.SudoDenied([]byte("Status: active")) {
			t.Error("sudoDenied should not match benign firewall output")
		}
	})
}

// errWrap wraps err so errors.Is still finds it — proves classifyOutcome uses
// errors.Is, not ==.
func errWrap(err error) error { return errWrapped{err} }

type errWrapped struct{ err error }

func (e errWrapped) Error() string { return "wrapped: " + e.err.Error() }
func (e errWrapped) Unwrap() error { return e.err }

// @ac AC-28
func TestProtectedFirewallReasonOnNonObservation(t *testing.T) {
	t.Run("system-host-discovery/AC-28", func(t *testing.T) {
		for _, success := range []bool{false, true} {
			f, svc, commands := discoveryFixture(t, nil, nil)
			commands.firewall = success
			ctx := testCtx(t)
			facts, err := svc.Discover(ctx, f.Host, claimLease(t, f.Pool, f.Host))
			if err != nil {
				t.Fatal(err)
			}
			if success {
				if !facts.Observed[CatFirewall] || facts.Attempts[CatFirewall] != "" {
					t.Fatal("observed firewall has refusal")
				}
			} else if facts.Observed[CatFirewall] || facts.Attempts[CatFirewall] != "execution_not_established" {
				t.Fatal("cached refusal inferred a result", facts.Attempts[CatFirewall])
			}
		}
	})
}
