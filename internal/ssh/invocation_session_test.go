package ssh

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	gossh "github.com/gliderlabs/ssh"
)

type invocationProfiles struct{ alter func(*SudoProfileBinding) }

func (p invocationProfiles) binding(i SudoInvocation) SudoProfileBinding {
	b := SudoProfileBinding{FormatVersion: invocationFormat, Digest: i.Digest(), HostID: i.session.account.HostID(), Username: i.session.account.Username(), Target: "root", EvidenceID: "synthetic-profile", ExpiresAt: time.Now().Add(time.Hour), PasswordTries: 1, MaxPAMFailures: 1, InvokingUser: true}
	if p.alter != nil {
		p.alter(&b)
	}
	return b
}
func (p invocationProfiles) Command(_ context.Context, i SudoInvocation) (CommandProfileEvidence, error) {
	return CommandProfileEvidence{Binding: p.binding(i)}, nil
}
func (p invocationProfiles) Verification(_ context.Context, v SudoVerification) (VerificationProfileEvidence, error) {
	return VerificationProfileEvidence{Binding: p.binding(v.invocation)}, nil
}
func invocationSessionFixture(t *testing.T, handler func(gossh.Session)) (*SudoCommandSession, *protectedFixture, credprotect.PreparedAuthentication, catalogEntry) {
	t.Helper()
	client := sudoTestClient(t, handler)
	f := newProtectedFixture(t, "ops")
	host, portText, err := net.SplitHostPort(client.RemoteAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	a, p, err := f.stage(t, host, port, activePassword("ops", "P1"), SecretKindPassword)
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewSudoSession(context.Background(), client, a, SudoSessionDependencies{Protection: f.store, Owner: f.owner, Profiles: invocationProfiles{}})
	if err != nil {
		t.Fatalf("valid session refused: %v", err)
	}
	e := fixtureCatalogEntry(t)
	s.catalog = catalogFixture(t, e)
	return s, f, p, e
}
func resolveFixture(t *testing.T, s *SudoCommandSession, e catalogEntry, mode CommandMode) SudoInvocation {
	t.Helper()
	i, err := s.ResolveCommand(context.Background(), selectionOf(e), mode, ExecutionLimits{TimeoutMillis: 5000, StdoutBytes: 4096, StderrBytes: 4096})
	if err != nil {
		t.Fatalf("valid invocation refused: %v", err)
	}
	return i
}
func activateInvocation(t *testing.T, f *protectedFixture, p credprotect.PreparedAuthentication) {
	t.Helper()
	sub, err := f.store.Reserve(context.Background(), credprotect.Request{Authentication: p, Kind: credprotect.KindVerification, Stage: "fixture", Owner: f.owner, TTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.store.Settle(context.Background(), sub.ID, credprotect.OutcomeVerified); err != nil {
		t.Fatal(err)
	}
}

// @spec system-ssh-connectivity
// @ac AC-47
func TestInvocationSessionRefusals(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-47", func(t *testing.T) {
		var calls atomic.Int32
		s, f, p, e := invocationSessionFixture(t, func(remote gossh.Session) { calls.Add(1); _ = remote.Exit(0) })
		i := resolveFixture(t, s, e, CommandCached)
		copySession := SudoCommandSession{client: s.client, account: s.account, deps: s.deps, catalog: s.catalog}
		bad := i
		data := *i.data
		data.args = []string{"tampered"}
		bad.data = &data
		bad.seal = invocationDigest(data)
		for _, tc := range []struct {
			name string
			s    *SudoCommandSession
			i    SudoInvocation
			p    credprotect.PreparedAuthentication
		}{
			{"zero", s, SudoInvocation{}, credprotect.PreparedAuthentication{}}, {"foreign", &copySession, i, credprotect.PreparedAuthentication{}}, {"changed", s, bad, credprotect.PreparedAuthentication{}}, {"cached-password", s, i, p},
		} {
			t.Run(tc.name, func(t *testing.T) {
				r, err := tc.s.Run(context.Background(), tc.i, tc.p)
				if err == nil || r.Attempt.Reserved || r.Execution != ExecutionNotStarted {
					t.Fatal("unsafe input admitted")
				}
			})
		}
		for _, limits := range []ExecutionLimits{{}, {TimeoutMillis: ^uint64(0), StdoutBytes: 1, StderrBytes: 1}, {TimeoutMillis: 1, StdoutBytes: 1 << 30, StderrBytes: 1}} {
			if _, err := s.ResolveCommand(context.Background(), selectionOf(e), CommandCached, limits); err == nil {
				t.Fatal("invalid limits admitted")
			}
		}
		if _, err := f.pool.Exec(context.Background(), `UPDATE hosts SET username='edited' WHERE id=$1`, s.account.HostID()); err != nil {
			t.Fatal(err)
		}
		if r, err := s.Run(context.Background(), i, credprotect.PreparedAuthentication{}); err == nil || r.Attempt.Reserved {
			t.Fatal("stale account admitted")
		}
		if calls.Load() != 0 {
			t.Fatal("refusal opened a command session")
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-49
func TestInvocationDirectUncertainty(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-49", func(t *testing.T) {
		s, _, _, e := invocationSessionFixture(t, func(remote gossh.Session) {
			_, _ = io.WriteString(remote, "negative")
			_, _ = io.WriteString(remote.Stderr(), "diagnostic")
			_ = remote.Exit(1)
		})
		i := resolveFixture(t, s, e, CommandCached)
		r, err := s.Run(context.Background(), i, credprotect.PreparedAuthentication{})
		if !errors.Is(err, ErrExecutionNotEstablished) || r.Execution != ExecutionNotEstablished || !r.Complete || r.ExitStatus == nil || *r.ExitStatus != 1 || string(r.Stdout) != "negative" || r.PasswordSent || r.Attempt.Reserved {
			t.Fatalf("direct nonzero: %+v %v", r, err)
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-51
func TestInvocationCaptureLimits(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-51", func(t *testing.T) {
		var calls atomic.Int32
		s, _, _, e := invocationSessionFixture(t, func(remote gossh.Session) {
			calls.Add(1)
			_, _ = io.WriteString(remote, "oversized-answer")
			_ = remote.Exit(0)
		})
		i, err := s.ResolveCommand(context.Background(), selectionOf(e), CommandCached, ExecutionLimits{TimeoutMillis: 5000, StdoutBytes: 2, StderrBytes: 4096})
		if err != nil {
			t.Fatal(err)
		}
		r, err := s.Run(context.Background(), i, credprotect.PreparedAuthentication{})
		if !errors.Is(err, ErrExecutionNotEstablished) || r.Complete || r.Execution == ExecutionEstablished || len(r.Stdout) != 2 || calls.Load() != 1 {
			t.Fatalf("truncated answer: %+v %v", r, err)
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-54
func TestInvocationOrdinaryAndVerification(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-54", func(t *testing.T) {
		var calls atomic.Int32
		s, f, p, e := invocationSessionFixture(t, func(remote gossh.Session) {
			calls.Add(1)
			prompt := regexp.MustCompile(`OWPROMPT-[0-9a-f]{32}:`).FindString(remote.RawCommand())
			if prompt == "" {
				_ = remote.Exit(1)
				return
			}
			_, _ = io.WriteString(remote.Stderr(), prompt)
			body, _ := io.ReadAll(remote)
			if string(body) != "P1\n" {
				_ = remote.Exit(1)
				return
			}
			_ = remote.Exit(0)
		})
		i := resolveFixture(t, s, e, CommandPassword)
		if r, err := s.Run(context.Background(), i, p); err == nil || r.Attempt.Reserved || calls.Load() != 0 {
			t.Fatal("command spent verification allowance")
		}
		production, err := productionCatalog()
		if err != nil {
			t.Fatal(err)
		}
		for key, v := range production.entries {
			if v.verification {
				s.catalog.entries[key] = v
			}
		}
		v, err := s.ResolveVerification(context.Background(), ExecutionLimits{TimeoutMillis: 5000, StdoutBytes: 4096, StderrBytes: 4096})
		if err != nil {
			t.Fatal(err)
		}
		vr, err := s.Verify(context.Background(), v, p)
		if err != nil || !vr.PasswordSent || vr.Attempt.Outcome != credprotect.OutcomeVerified {
			t.Fatalf("dedicated verify: %+v %v", vr, err)
		}
		r, err := s.Run(context.Background(), i, p)
		if err != nil || r.Attempt.Outcome != credprotect.OutcomeVerified || r.Execution != ExecutionEstablished {
			t.Fatalf("ordinary zero: %+v %v", r, err)
		}
		var kinds []string
		rows, err := f.pool.Query(context.Background(), `SELECT kind FROM credprotect_submissions ORDER BY reserved_at,id`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var k string
			if err := rows.Scan(&k); err != nil {
				t.Fatal(err)
			}
			kinds = append(kinds, k)
		}
		if rows.Err() != nil {
			t.Fatal(rows.Err())
		}
		if strings.Join(kinds, ",") != "verification,ordinary" {
			t.Fatal(fmt.Sprint(kinds))
		}
	})
}
