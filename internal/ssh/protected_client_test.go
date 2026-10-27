package ssh

import (
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	gossh "github.com/gliderlabs/ssh"
	cryptossh "golang.org/x/crypto/ssh"
)

func ownedCommandFixture(t *testing.T, handler func(gossh.Session)) (*ProtectedClient, *protectedFixture, credprotect.PreparedAuthentication, catalogEntry) {
	t.Helper()
	s, f, p, e := invocationSessionFixture(t, handler)
	c, err := newProtectedClient(context.Background(), s.client, p.Account(), connectorDeps(f), General)
	if err != nil {
		t.Fatal(err)
	}
	c.sudo.catalog = s.catalog
	t.Cleanup(func() { _ = c.Close() })
	return c, f, p, e
}
func ownedPlainFixture(t *testing.T, c *ProtectedClient, e catalogEntry) ManifestSelection {
	t.Helper()
	sel := selectionOf(e)
	sel.ManifestID = "adapter-fixture/plain"
	sel.EntryID = "plain-command"
	sel.InputCommand = []byte("printf plain")
	lock, err := compiledSources()
	if err != nil {
		t.Fatal(err)
	}
	c.plain, err = validatePlainCatalog(lock, []plainEntry{{selection: sel, source: e.source, command: string(sel.InputCommand), max: ExecutionLimits{TimeoutMillis: 5000, StdoutBytes: 4096, StderrBytes: 4096}}})
	if err != nil {
		t.Fatal(err)
	}
	return sel
}

// @spec system-ssh-connectivity
// @ac AC-64
func TestProtectedTerminalEvidence(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-64", func(t *testing.T) {
		for _, mode := range []string{"numeric143", "signal", "lost-status"} {
			t.Run(mode, func(t *testing.T) {
				var calls atomic.Int32
				c, _, _, e := ownedCommandFixture(t, func(remote gossh.Session) {
					calls.Add(1)
					_, _ = io.WriteString(remote, "answer")
					switch mode {
					case "numeric143":
						_ = remote.Exit(143)
					case "signal":
						payload := cryptossh.Marshal(struct {
							Signal            string
							Core              bool
							Message, Language string
						}{"TERM", false, "test signal", ""})
						_, _ = remote.SendRequest("exit-signal", false, payload)
						_ = remote.Close()
					case "lost-status":
						_ = remote.Close()
						<-remote.Context().Done()
					}
				})
				selection := ownedPlainFixture(t, c, e)
				w, _ := credprotect.NewReadWindow(context.Background())
				limits := ExecutionLimits{TimeoutMillis: 5000, StdoutBytes: 4096, StderrBytes: 4096}
				r, err := c.RunPlain(context.Background(), selection, limits, w)
				if mode == "numeric143" {
					if err != nil || !r.Complete || r.ExitStatus == nil || *r.ExitStatus != 143 || r.Execution != ExecutionEstablished || string(r.Stdout) != "answer" {
						t.Fatalf("numeric plain status lost: %+v %v", r, err)
					}
					return
				}
				if !errors.Is(err, ErrExecutionNotEstablished) || r.Complete || r.ExitStatus != nil {
					t.Fatalf("fabricated terminal certainty: %+v %v", r, err)
				}
				probe := make(chan error, 1)
				go func() { _, _, e := c.raw.SendRequest("owned-close-check", true, nil); probe <- e }()
				select {
				case e := <-probe:
					if e == nil {
						t.Fatal("poison marked state but did not close transport")
					}
				case <-time.After(time.Second):
					_ = c.raw.Close()
					t.Fatal("poison left transport open")
				}
				if _, err = c.RunPlain(context.Background(), selection, limits, w); err == nil || calls.Load() != 1 {
					t.Fatalf("poisoned connection reused: calls=%d err=%v", calls.Load(), err)
				}
			})
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-63
func TestProtectedQueueCancellation(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-63", func(t *testing.T) {
		started := make(chan struct{})
		release := make(chan struct{})
		var calls atomic.Int32
		c, _, _, e := ownedCommandFixture(t, func(remote gossh.Session) { calls.Add(1); close(started); <-release; _ = remote.Exit(0) })
		selection := ownedPlainFixture(t, c, e)
		w, _ := credprotect.NewReadWindow(context.Background())
		limits := ExecutionLimits{TimeoutMillis: 5000, StdoutBytes: 4096, StderrBytes: 4096}
		done := make(chan error, 1)
		go func() { _, err := c.RunPlain(context.Background(), selection, limits, w); done <- err }()
		select {
		case <-started:
		case <-time.After(time.Second):
			close(release)
			t.Fatal("first operation did not start")
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := c.RunPlain(ctx, selection, limits, w)
		close(release)
		if !errors.Is(err, context.Canceled) || calls.Load() != 1 {
			t.Fatalf("queued cancellation launched: calls=%d err=%v", calls.Load(), err)
		}
		if err = <-done; err != nil {
			t.Fatal(err)
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-63
func TestProtectedQueuedClose(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-63", func(t *testing.T) {
		started := make(chan struct{})
		var calls atomic.Int32
		c, _, _, entry := ownedCommandFixture(t, func(remote gossh.Session) { calls.Add(1); close(started); <-remote.Context().Done() })
		selection := ownedPlainFixture(t, c, entry)
		w, _ := credprotect.NewReadWindow(context.Background())
		limits := ExecutionLimits{TimeoutMillis: 5000, StdoutBytes: 4096, StderrBytes: 4096}
		done := make(chan error, 2)
		go func() { _, e := c.RunPlain(context.Background(), selection, limits, w); done <- e }()
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("active command absent")
		}
		go func() { _, e := c.RunPlain(context.Background(), selection, limits, w); done <- e }()
		if e := c.Close(); e != nil {
			t.Fatal(e)
		}
		for range 2 {
			select {
			case e := <-done:
				if e == nil {
					t.Fatal("close admitted queued command")
				}
			case <-time.After(time.Second):
				t.Fatal("Close did not wake owned operation")
			}
		}
		if calls.Load() != 1 {
			t.Fatal("Close allowed another channel")
		}
	})
}
