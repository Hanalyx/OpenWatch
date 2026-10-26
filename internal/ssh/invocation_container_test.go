package ssh

import (
	"context"
	"errors"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
)

func invocationContainerPolicy(c *sshdContainer, rules, defaults string) {
	c.t.Helper()
	content := "Defaults:ops !lecture,passwd_tries=1,timestamp_type=global" + defaults + "\nops ALL=(root) " + rules + "\n"
	c.exec("/bin/sh", "-c", "printf %s "+sudoArgv(content)+" > /etc/sudoers.d/openwatch-test && chmod 440 /etc/sudoers.d/openwatch-test && visudo -cf /etc/sudoers.d/openwatch-test")
}
func invocationContainerFixture(t *testing.T, c *sshdContainer, e catalogEntry) (*SudoCommandSession, *protectedFixture, credprotect.PreparedAuthentication) {
	t.Helper()
	client := sudoContainerClient(t, c)
	f := newProtectedFixture(t, "ops")
	a, p, err := f.stage(t, "127.0.0.1", c.port, activePassword("ops", "P1"), SecretKindPassword)
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewSudoSession(context.Background(), client, a, SudoSessionDependencies{Protection: f.store, Owner: f.owner, Profiles: invocationProfiles{}})
	if err != nil {
		t.Fatal(err)
	}
	production, err := productionCatalog()
	if err != nil {
		t.Fatal(err)
	}
	entries := []catalogEntry{e}
	for _, entry := range production.entries {
		if entry.verification {
			entries = append(entries, entry)
		}
	}
	installInvocationProtocolProtection(s)
	s.catalog = catalogFixture(t, entries...)
	return s, f, p
}
func fixtureDirect(t *testing.T, path string, args ...string) catalogEntry {
	e := fixtureCatalogEntry(t)
	e.executable = path
	e.args = args
	e.input = path + " " + strings.Join(args, " ")
	return e
}
func verifyContainerInvocation(t *testing.T, s *SudoCommandSession, p credprotect.PreparedAuthentication) {
	t.Helper()
	v, err := s.ResolveVerification(context.Background(), ExecutionLimits{TimeoutMillis: 10000, StdoutBytes: 4096, StderrBytes: 4096})
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.Verify(context.Background(), v, p)
	if err != nil || r.Attempt.Outcome != credprotect.OutcomeVerified {
		t.Fatalf("fixture verify: %+v %v", r, err)
	}
}

// @spec system-ssh-connectivity
// @ac AC-44
func TestInvocationContainerDirectArgv(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-44", func(t *testing.T) {
		c := startSSHD(t)
		c.setPassword("P1")
		invocationContainerPolicy(c, "NOPASSWD: /usr/bin/printf", "")
		values := []string{"", "a b", "one'quote", `two"quotes`, "line\nbreak", "$(touch /tmp/OWINJECTED)", ";touch /tmp/OWINJECTED", "*"}
		args := append([]string{"<%s>"}, values...)
		e := fixtureDirect(t, "/usr/bin/printf", args...)
		s, _, _ := invocationContainerFixture(t, c, e)
		i := resolveFixture(t, s, e, CommandCached)
		r, err := s.Run(context.Background(), i, credprotect.PreparedAuthentication{})
		want := ""
		for _, v := range values {
			want += "<" + v + ">"
		}
		if err != nil || string(r.Stdout) != want || r.Execution != ExecutionEstablished || r.PasswordSent {
			t.Fatalf("wire argv: %q %v", r.Stdout, err)
		}
		c.exec("/bin/sh", "-c", "test ! -e /tmp/OWINJECTED")
		// The same host denies an elevated shell; direct execution did not require it.
		denied := fixtureDirect(t, "/bin/sh", "-c", "true")
		denied.id = "denied-shell"
		s.catalog = catalogFixture(t, denied)
		j := resolveFixture(t, s, denied, CommandCached)
		rr, err := s.Run(context.Background(), j, credprotect.PreparedAuthentication{})
		if !errors.Is(err, ErrExecutionNotEstablished) || rr.ExitStatus == nil || *rr.ExitStatus == 0 {
			t.Fatal("unexpected shell authority")
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-48
func TestInvocationContainerRootAndArguments(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-48", func(t *testing.T) {
		c := startSSHD(t)
		c.setPassword("P1")
		invocationContainerPolicy(c, "NOPASSWD: /usr/bin/id -u", "")
		e := fixtureDirect(t, "/usr/bin/id", "-u")
		s, _, _ := invocationContainerFixture(t, c, e)
		i := resolveFixture(t, s, e, CommandCached)
		r, err := s.Run(context.Background(), i, credprotect.PreparedAuthentication{})
		if err != nil || string(r.Stdout) != "0\n" {
			t.Fatalf("root target: %+v %v", r, err)
		}
		d := *i.data
		d.text[10] = "nobody"
		bad := i
		bad.data = &d
		bad.seal = invocationDigest(d)
		if _, err := s.Run(context.Background(), bad, credprotect.PreparedAuthentication{}); err == nil {
			t.Fatal("other target admitted")
		}
		e.id = "wrong-arguments"
		e.args = []string{"-un"}
		s.catalog = catalogFixture(t, e)
		j := resolveFixture(t, s, e, CommandCached)
		r, err = s.Run(context.Background(), j, credprotect.PreparedAuthentication{})
		if !errors.Is(err, ErrExecutionNotEstablished) || r.ExitStatus == nil || *r.ExitStatus == 0 {
			t.Fatal("command-specific argument rule bypassed")
		}
	})
}
func shellFixtureRule(d invocationData) string {
	// Exact argument regex. Only the format's 32-hex nonce slot varies.
	args := []string{"-c", d.text[26], "ow-exec", "NONCESLOT", d.text[27], d.text[28]}
	args = append(args, d.args...)
	expression := "^" + regexp.QuoteMeta(strings.Join(args, " ")) + "$"
	expression = strings.ReplaceAll(expression, "NONCESLOT", "[0-9a-f]{32}")
	return "NOPASSWD: /bin/sh " + expression
}

// @spec system-ssh-connectivity
// @ac AC-45
func TestInvocationContainerShellArgs(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-45", func(t *testing.T) { shellContainerAcceptance(t) })
}

// @spec system-ssh-connectivity
// @ac AC-52
func TestInvocationContainerMarkedNegative(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-52", func(t *testing.T) { shellContainerAcceptance(t) })
}
func shellContainerAcceptance(t *testing.T) {
	t.Helper()
	c := startSSHD(t)
	c.setPassword("P1")
	e := fixtureCatalogEntry(t)
	e.form = "shell"
	e.executable = ""
	e.script = `printf '<%s>' "$@"; exit 1`
	e.args = []string{"", "a b", "one'quote"}
	e.exit = "negative_as_data"
	e.modes = []CommandMode{CommandCached, CommandPassword}
	s, _, _ := invocationContainerFixture(t, c, e)
	i := resolveFixture(t, s, e, CommandCached)
	invocationContainerPolicy(c, shellFixtureRule(*i.data), "")
	r, err := s.Run(context.Background(), i, credprotect.PreparedAuthentication{})
	if err != nil || r.Execution != ExecutionEstablished || !r.Complete || r.ExitStatus == nil || *r.ExitStatus != 1 || string(r.Stdout) != "<><a b><one'quote>" || r.PasswordSent {
		t.Fatalf("exact shell form: %+v %v", r, err)
	}
	// A different script under the same executable has no host grant.
	e.id = "wrong-script"
	e.script = "id -u"
	s.catalog = catalogFixture(t, e)
	j := resolveFixture(t, s, e, CommandCached)
	r, err = s.Run(context.Background(), j, credprotect.PreparedAuthentication{})
	if !errors.Is(err, ErrExecutionNotEstablished) || r.Execution == ExecutionEstablished {
		t.Fatal("ungranted shell script admitted")
	}
}
func invocationListing(t *testing.T, s *SudoCommandSession, args ...string) int {
	t.Helper()
	remote, err := s.client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = remote.Close() }()
	_, err = remote.CombinedOutput(sudoArgv(args...))
	if err == nil {
		return 0
	}
	var status interface{ ExitStatus() int }
	if errors.As(err, &status) {
		return status.ExitStatus()
	}
	t.Fatal(err)
	return -1
}

// @spec system-ssh-connectivity
// @ac AC-50
func TestInvocationContainerPreflightIsNotAuthority(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-50", func(t *testing.T) {
		c := startSSHD(t)
		c.setPassword("P1")
		e := fixtureDirect(t, "/usr/bin/true")
		s, _, _ := invocationContainerFixture(t, c, e)
		i := resolveFixture(t, s, e, CommandCached)
		list := []string{"/usr/bin/sudo", "-n", "-l", "-u", "root", "/usr/bin/true"}
		invocationContainerPolicy(c, "NOPASSWD: /usr/bin/true", "")
		if invocationListing(t, s, list...) != 0 {
			t.Fatal("positive list control")
		}
		invocationContainerPolicy(c, "NOPASSWD: /usr/bin/false", "")
		r, err := s.Run(context.Background(), i, credprotect.PreparedAuthentication{})
		if !errors.Is(err, ErrExecutionNotEstablished) || r.Execution == ExecutionEstablished {
			t.Fatal("listing survived revocation")
		}
		invocationContainerPolicy(c, "NOPASSWD: /usr/bin/true", ",listpw=always")
		if invocationListing(t, s, list...) == 0 {
			t.Fatal("listpw always did not refuse")
		}
		r, err = s.Run(context.Background(), i, credprotect.PreparedAuthentication{})
		if err != nil || r.Execution != ExecutionEstablished {
			t.Fatal("listing refusal became command refusal")
		}
		invocationContainerPolicy(c, "PASSWD: /usr/bin/true", ",listpw=never")
		c.exec("runuser", "-u", "ops", "--", "/usr/bin/sudo", "-K")
		if invocationListing(t, s, list...) != 0 {
			t.Fatal("listpw never did not allow listing")
		}
		r, err = s.Run(context.Background(), i, credprotect.PreparedAuthentication{})
		if !errors.Is(err, ErrExecutionNotEstablished) || r.PasswordSent {
			t.Fatal("listing authorized password-free execution")
		}
		// Seed a real timestamp with the synthetic fixture password, then let it expire.
		invocationContainerPolicy(c, "PASSWD: /usr/bin/true", ",timestamp_timeout=0.01")
		remote, err := s.client.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		remote.Stdin = strings.NewReader("P1\n")
		remote.Stdout = io.Discard
		remote.Stderr = io.Discard
		err = remote.Run("/usr/bin/sudo -S -p fixture: -v")
		_ = remote.Close()
		if err != nil {
			t.Fatal(err)
		}
		if r, err = s.Run(context.Background(), i, credprotect.PreparedAuthentication{}); err != nil || r.Execution != ExecutionEstablished {
			t.Fatal("timestamp positive control")
		}
		time.Sleep(1200 * time.Millisecond)
		if r, err = s.Run(context.Background(), i, credprotect.PreparedAuthentication{}); !errors.Is(err, ErrExecutionNotEstablished) || r.Execution == ExecutionEstablished {
			t.Fatal("expired timestamp treated as authority")
		}
		// Missing executable after a valid list is still unavailable.
		c.exec("/bin/sh", "-c", "printf '#!/bin/sh\\nexit 0\\n' > /tmp/ow-read && chmod 755 /tmp/ow-read")
		e = fixtureDirect(t, "/tmp/ow-read")
		s.catalog = catalogFixture(t, e)
		i = resolveFixture(t, s, e, CommandCached)
		invocationContainerPolicy(c, "NOPASSWD: /tmp/ow-read", "")
		if invocationListing(t, s, "/usr/bin/sudo", "-n", "-l", "-u", "root", "/tmp/ow-read") != 0 {
			t.Fatal("missing-executable list control")
		}
		c.exec("/usr/bin/rm", "/tmp/ow-read")
		if r, err = s.Run(context.Background(), i, credprotect.PreparedAuthentication{}); !errors.Is(err, ErrExecutionNotEstablished) || r.Execution == ExecutionEstablished {
			t.Fatal("listing hid missing executable")
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-53
func TestInvocationContainerNoReplay(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-53", func(t *testing.T) {
		c := startSSHD(t)
		c.setPassword("P1")
		c.exec("/bin/sh", "-c", "printf '#!/bin/sh\\nn=$(cat /tmp/ow-count 2>/dev/null || echo 0)\\necho $((n+1)) >/tmp/ow-count\\nexit 1\\n' > /tmp/ow-once && chmod 755 /tmp/ow-once")
		invocationContainerPolicy(c, "PASSWD: /tmp/ow-once", "")
		e := fixtureDirect(t, "/tmp/ow-once")
		s, f, p := invocationContainerFixture(t, c, e)
		verifyContainerInvocation(t, s, p)
		i := resolveFixture(t, s, e, CommandPassword)
		r, err := s.Run(context.Background(), i, p)
		if !errors.Is(err, ErrExecutionNotEstablished) || !r.PasswordSent || r.Attempt.Outcome != credprotect.OutcomeUnsuccessful || r.Execution == ExecutionEstablished || strings.TrimSpace(c.exec("/usr/bin/cat", "/tmp/ow-count")) != "1" || f.mode(t, "P1") != credprotect.ModeBlocked {
			t.Fatalf("direct password nonzero: %+v %v", r, err)
		}
		if _, err = s.Run(context.Background(), i, p); err == nil {
			t.Fatal("blocked secret retried")
		}
		if strings.TrimSpace(c.exec("/usr/bin/cat", "/tmp/ow-count")) != "1" || c.failures() != 0 {
			t.Fatal("replayed command or invented confirmed rejection")
		}
		// Profile binding must still retain the exact dedicated verification identity.
		if reflect.DeepEqual(i.Digest(), [32]byte{}) {
			t.Fatal(fmt.Sprint("missing invocation digest"))
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-53
func TestInvocationContainerCachedNoReplay(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-53", func(t *testing.T) {
		c := startSSHD(t)
		c.setPassword("P1")
		c.exec("/bin/sh", "-c", "printf '#!/bin/sh\\nn=$(cat /tmp/ow-count 2>/dev/null || echo 0)\\necho $((n+1)) >/tmp/ow-count\\nexit 1\\n' > /tmp/ow-once && chmod 755 /tmp/ow-once")
		invocationContainerPolicy(c, "NOPASSWD: /tmp/ow-once", "")
		e := fixtureDirect(t, "/tmp/ow-once")
		s, _, _ := invocationContainerFixture(t, c, e)
		i := resolveFixture(t, s, e, CommandCached)
		r, err := s.Run(context.Background(), i, credprotect.PreparedAuthentication{})
		if !errors.Is(err, ErrExecutionNotEstablished) || r.PasswordSent || r.Attempt.Reserved || strings.TrimSpace(c.exec("/usr/bin/cat", "/tmp/ow-count")) != "1" {
			t.Fatalf("cached replay: %+v %v", r, err)
		}
	})
}
