package ssh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	gossh "github.com/gliderlabs/ssh"
	cryptossh "golang.org/x/crypto/ssh"
)

func testInvocationLostStatusClosesOwnedConnection(t *testing.T) {
	var calls atomic.Int32
	firstActive := make(chan struct{})
	firstEnded := make(chan struct{})
	s, _, _, e := invocationSessionFixture(t, func(remote gossh.Session) {
		if calls.Add(1) > 1 {
			_ = remote.Exit(0)
			return
		}
		close(firstActive)
		defer close(firstEnded)
		_, _ = io.WriteString(remote, "partial")
		_ = remote.Close()
		<-remote.Context().Done()
	})
	i := resolveFixture(t, s, e, CommandCached)
	r, err := s.Run(context.Background(), i, credprotect.PreparedAuthentication{})
	if !errors.Is(err, ErrExecutionNotEstablished) || r.Complete || r.ExitStatus != nil {
		t.Fatalf("invalid setup: %+v %v", r, err)
	}
	done := make(chan error, 1)
	go func() { _, _, err := s.client.SendRequest("keepalive@openssh.com", true, nil); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			select {
			case <-firstActive:
			default:
				t.Fatal("first command did not run")
			}
			select {
			case <-firstEnded:
				t.Fatal("fixture ended early")
			default:
			}
			next, nextErr := s.Run(context.Background(), i, credprotect.PreparedAuthentication{})
			if nextErr == nil && next.Execution == ExecutionEstablished && calls.Load() == 2 {
				t.Fatal("second command ran on the same session while first handler remained active after lost status")
			}
			t.Fatalf("unresolved launched command returned with reusable owned connection: next=%s err=%v", next.Execution, nextErr)
		}
	case <-time.After(3 * time.Second):
		_ = s.client.Close()
		t.Fatal("owned connection neither closed nor responsive")
	}
}

func testInvocationExitSignalHasNoReceivedExitStatus(t *testing.T) {
	s, _, _, e := invocationSessionFixture(t, func(remote gossh.Session) {
		payload := cryptossh.Marshal(struct {
			Signal            string
			Core              bool
			Message, Language string
		}{"TERM", false, "terminated", ""})
		_, _ = remote.SendRequest("exit-signal", false, payload)
		_ = remote.Close()
	})
	i := resolveFixture(t, s, e, CommandCached)
	r, err := s.Run(context.Background(), i, credprotect.PreparedAuthentication{})
	if !errors.Is(err, ErrExecutionNotEstablished) || r.Complete {
		t.Fatalf("invalid setup: %+v %v", r, err)
	}
	if r.ExitStatus != nil {
		t.Fatalf("no exit-status packet sent, but raw ExitStatus is %d", *r.ExitStatus)
	}
	var signal *cryptossh.ExitError
	if !errors.As(err, &signal) || signal.Signal() != "TERM" {
		t.Fatalf("typed signal evidence lost: %v", err)
	}
	if _, _, err := s.client.SendRequest("keepalive@openssh.com", true, nil); err == nil {
		t.Fatal("signal-only exchange left connection reusable")
	}

}

func testInvocationExplicit143IsPreserved(t *testing.T) {
	s, _, _, e := invocationSessionFixture(t, func(remote gossh.Session) { _ = remote.Exit(143) })
	i := resolveFixture(t, s, e, CommandCached)
	r, err := s.Run(context.Background(), i, credprotect.PreparedAuthentication{})
	if !errors.Is(err, ErrExecutionNotEstablished) || !r.Complete || r.ExitStatus == nil || *r.ExitStatus != 143 {
		t.Fatalf("actual exit-status must remain: %+v %v", r, err)
	}
}

// @spec system-ssh-connectivity
// @ac AC-51
func TestInvocationTransportCorrections(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-51", func(t *testing.T) {
		t.Run("lost-status", testInvocationLostStatusClosesOwnedConnection)
		t.Run("signal-only", testInvocationExitSignalHasNoReceivedExitStatus)
		t.Run("numeric-143", testInvocationExplicit143IsPreserved)
		t.Run("healthy-sequential", func(t *testing.T) {
			var calls atomic.Int32
			s, _, _, e := invocationSessionFixture(t, func(remote gossh.Session) { calls.Add(1); _ = remote.Exit(0) })
			i := resolveFixture(t, s, e, CommandCached)
			for n := 0; n < 2; n++ {
				r, err := s.Run(context.Background(), i, credprotect.PreparedAuthentication{})
				if err != nil || !r.Complete || r.ExitStatus == nil || *r.ExitStatus != 0 || r.Execution != ExecutionEstablished {
					t.Fatalf("healthy sequential work %d: %+v %v", n, r, err)
				}
			}
			if calls.Load() != 2 {
				t.Fatal("healthy command count")
			}
		})
	})
}

func invocationRequestClient(t *testing.T, handler gossh.Handler, allow gossh.SessionRequestCallback) *cryptossh.Client {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &gossh.Server{Handler: handler, PasswordHandler: func(gossh.Context, string) bool { return true }, SessionRequestCallback: allow}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := cryptossh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	server.AddHostKey(signer)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close(); _ = listener.Close() })
	client, err := cryptossh.Dial("tcp", listener.Addr().String(), &cryptossh.ClientConfig{
		User: "ops", Auth: []cryptossh.AuthMethod{cryptossh.Password("synthetic-login")},
		HostKeyCallback: cryptossh.FixedHostKey(signer.PublicKey()), Timeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// @spec system-ssh-connectivity
// @ac AC-51
func TestInvocationEarlyTransportFailure(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-51", func(t *testing.T) {
		for _, mode := range []string{"launch-refused", "malformed-status"} {
			t.Run(mode, func(t *testing.T) {
				var calls atomic.Int32
				client := invocationRequestClient(t, func(remote gossh.Session) {
					calls.Add(1)
					_, _ = remote.SendRequest("exit-status", false, []byte{1})
					_ = remote.Close()
				}, func(_ gossh.Session, kind string) bool { return mode != "launch-refused" || kind != "exec" })
				d := invocationData{limits: ExecutionLimits{StdoutBytes: 4096, StderrBytes: 4096}}
				d.text[13], d.text[14], d.text[23] = "direct", "sudo", "/usr/bin/true"
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				x, err := invocationExec(ctx, client, d, false, false, nil)
				if err == nil || !x.invoked || x.complete || x.exit >= 0 {
					t.Fatalf("failure setup: %+v %v", x, err)
				}
				if _, _, err := client.SendRequest("keepalive@openssh.com", true, nil); err == nil {
					t.Fatal("unresolved early exchange left owned connection reusable")
				}
				if mode == "launch-refused" && calls.Load() != 0 {
					t.Fatal("refused exec ran a handler")
				}
			})
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-51
func TestInvocationPasswordLostStatus(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-51", func(t *testing.T) {
		var calls atomic.Int32
		s, f, p, e := invocationSessionFixture(t, func(remote gossh.Session) {
			calls.Add(1)
			_, _ = io.WriteString(remote.Stderr(), sudoTestPrompt(remote))
			_, _ = io.ReadAll(remote)
			_ = remote.Close()
			<-remote.Context().Done()
		})
		activateInvocation(t, f, p)
		i := resolveFixture(t, s, e, CommandPassword)
		r, err := s.Run(context.Background(), i, p)
		if !errors.Is(err, ErrExecutionNotEstablished) || !r.PasswordSent || r.Complete || r.ExitStatus != nil || r.Attempt.Outcome != credprotect.OutcomeUnknown {
			t.Fatalf("lost password status: %+v %v", r, err)
		}
		if _, _, err := s.client.SendRequest("keepalive@openssh.com", true, nil); err == nil {
			t.Fatal("unknown settled attempt left owned connection reusable")
		}
		if calls.Load() != 1 {
			t.Fatal("unresolved password command replayed")
		}
	})
}
