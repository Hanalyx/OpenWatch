//go:build openwatch_adapter_fixture

package protectedmutation

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/mutationresult"
	"github.com/Hanalyx/openwatch/internal/protectedread/readfixture"
	gossh "github.com/gliderlabs/ssh"
	"github.com/google/uuid"
	cryptossh "golang.org/x/crypto/ssh"
)

// @spec system-ssh-connectivity
// @ac AC-72
func TestMutationConnectionPoisoning(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-72", func(t *testing.T) {
		for _, mode := range []string{"signal-only", "lost-status", "truncation", "command-cancel", "numeric-143"} {
			t.Run(mode, func(t *testing.T) {
				active, ended := make(chan struct{}), make(chan struct{})
				f, c, op, claim, network := networkMutation(t, func(s gossh.Session) {
					if s.RawCommand() != "cat /etc/os-release" {
						_, _ = fmt.Fprintln(s, "0")
						_ = s.Exit(0)
						return
					}
					close(active)
					defer close(ended)
					switch mode {
					case "signal-only":
						_, _ = s.SendRequest("exit-signal", false, cryptossh.Marshal(struct {
							Signal            string
							Core              bool
							Message, Language string
						}{"TERM", false, "fixture", ""}))
						_ = s.Close()
					case "lost-status":
						_, _ = fmt.Fprint(s, "partial")
						_ = s.Close()
						<-s.Context().Done()
					case "truncation":
						_, _ = fmt.Fprint(s, strings.Repeat("x", (1<<20)+1))
						_ = s.Exit(0)
					case "command-cancel":
						<-s.Context().Done()
					default:
						_ = s.Exit(143)
					}
				})
				caller, cancel := context.WithCancel(f.ctx)
				defer cancel()
				if mode == "command-cancel" {
					go func() {
						select {
						case <-active:
							cancel()
						case <-caller.Done():
						}
					}()
				}
				var firstErr error
				c.state.run = func(ctx context.Context, o *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
					factory, e := newMutationFactory(o)
					if e != nil {
						return nil, nil, e
					}
					transport, e := factory.Connect(ctx, o.hostConfig())
					if e != nil {
						return nil, nil, e
					}
					defer transport.Close()
					result, e := transport.Run(ctx, "cat /etc/os-release")
					firstErr = e
					if mode == "numeric-143" {
						if e != nil || result == nil || result.ExitCode != 143 {
							t.Error("received numeric status was lost", result, e)
						}
						return nil, nil, errors.New("synthetic engine interprets nonzero status")
					}
					if e == nil {
						t.Error("uncertain command returned success")
					}
					if _, next := transport.Run(context.WithoutCancel(ctx), "cat /etc/os-release"); next == nil {
						t.Error("poisoned transport ran queued work")
					}
					return nil, nil, e
				}
				_, returned := c.Apply(caller, op)
				if mode != "numeric-143" && returned == nil {
					t.Fatal("engine failure lost")
				}
				if mode == "command-cancel" && !errors.Is(returned, context.Canceled) {
					t.Fatal("cancellation identity lost", returned)
				}
				if mode == "signal-only" {
					var signal *cryptossh.ExitError
					if !errors.As(firstErr, &signal) || signal.Signal() != "TERM" {
						t.Fatal("signal cause lost", firstErr)
					}
				}
				out, _ := op.Finish(nil)
				frozen, e := f.store.FreezeTerminal(claim, out)
				if e != nil {
					t.Fatal(e)
				}
				report := frozen.state.input.Report
				if len(report.Commands) != 2 || len(report.Settlements) != 1 || !report.Settlements[0].Recorded || !report.Settlements[0].Released {
					t.Fatal("incorrect command or settlement ledger", report)
				}
				last := report.Commands[1]
				if mode == "numeric-143" {
					if last.ExitStatus == nil || *last.ExitStatus != 143 || !last.Complete {
						t.Fatal("numeric evidence lost", last)
					}
				} else {
					if report.RemoteComplete || last.Complete {
						t.Fatal("uncertain result became complete", last)
					}
					if (mode == "signal-only" || mode == "lost-status") && last.ExitStatus != nil {
						t.Fatal("invented numeric exit status", *last.ExitStatus)
					}
				}
				if mode != "numeric-143" {
					select {
					case <-ended:
					case <-time.After(time.Second):
						t.Fatal("command handler not joined")
					}
				}
				if _, e = f.store.Finalize(f.ctx, claim, frozen); e != nil {
					t.Fatal(e)
				}
				var held bool
				var status string
				if e = f.pool.QueryRow(f.ctx, "SELECT h.active_entry_id IS NOT NULL,q.status FROM mutation_host_heads h JOIN mutation_actions a ON a.host_record_id=h.host_record_id JOIN job_queue q ON q.id=a.job_id WHERE a.id=$1", claim.state.payload.ActionID).Scan(&held, &status); e != nil || status != "failed" {
					t.Fatal(held, status, e)
				}
				if mode != "numeric-143" && !held {
					t.Fatal("uncertain remote result cleared hold")
				}
				if network.Execs.Load() != 2 || network.Authentications.Load() != 1 {
					t.Fatal("command replay or secret retransmission", network.Execs.Load(), network.Authentications.Load())
				}
			})
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-72
func TestMutationHandshakeCancellation(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-72", func(t *testing.T) {
		active, joined := make(chan struct{}), make(chan struct{})
		f, c, op, claim, network := networkMutation(t, func(s gossh.Session) { _ = s.Exit(0) }, func(ctx gossh.Context) { close(active); <-ctx.Done(); close(joined) })
		caller, cancel := context.WithCancel(f.ctx)
		defer cancel()
		c.state.run = func(ctx context.Context, o *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
			factory, e := newMutationFactory(o)
			if e != nil {
				return nil, nil, e
			}
			client, e := factory.Connect(ctx, o.hostConfig())
			if client != nil {
				_ = client.Close()
			}
			return nil, nil, e
		}
		done := make(chan error, 1)
		go func() { _, e := c.Apply(caller, op); done <- e }()
		select {
		case <-active:
		case <-time.After(time.Second):
			t.Fatal("handshake not reached")
		}
		cancel()
		select {
		case e := <-done:
			if !errors.Is(e, context.Canceled) {
				t.Fatal("handshake cancellation identity lost", e)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("handshake cancellation not joined")
		}
		select {
		case <-joined:
		case <-time.After(time.Second):
			t.Fatal("authentication handler not joined")
		}
		out, _ := op.Finish(nil)
		frozen, e := f.store.FreezeTerminal(claim, out)
		if e != nil {
			t.Fatal(e)
		}
		report := frozen.state.input.Report
		if len(report.Commands) != 0 || len(report.Settlements) != 1 || !report.Settlements[0].Recorded || !report.Settlements[0].Released || report.Settlements[0].Outcome != "ambiguous" {
			t.Fatal("incorrect canceled authentication settlement", report)
		}
		if _, e = f.store.Finalize(f.ctx, claim, frozen); e != nil {
			t.Fatal(e)
		}
		if network.Authentications.Load() != 1 || network.Execs.Load() != 0 {
			t.Fatal("authentication or execution replay", network.Authentications.Load(), network.Execs.Load())
		}
	})
}

// @spec system-credential-protection
// @ac AC-115
func TestMutationAuthoritativeOverrideReceipt(t *testing.T) {
	t.Run("system-credential-protection/AC-115", func(t *testing.T) {
		var f *storeFixture
		var network *readfixture.Fixture
		failures := make(chan error, 1)
		var c *Coordinator
		var op *Operation
		var claim Claim
		f, c, op, claim, network = networkMutation(t, func(s gossh.Session) { _ = s.Exit(0) }, func(ctx gossh.Context) {
			bounded, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			var sub, actor uuid.UUID
			e := network.Pool.QueryRow(bounded, "SELECT s.id,h.created_by FROM credprotect_submissions s JOIN hosts h ON h.id=s.host_id WHERE s.slot_held AND s.host_id=$1", network.Host).Scan(&sub, &actor)
			if e == nil {
				e = network.Process.Observations().Override(bounded, sub, actor, "synthetic mutation override risk acknowledgment", true)
			}
			if e != nil {
				failures <- e
			}
		})
		c.state.run = func(ctx context.Context, o *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
			factory, e := newMutationFactory(o)
			if e != nil {
				return nil, nil, e
			}
			transport, e := factory.Connect(ctx, o.hostConfig())
			if transport != nil {
				_ = transport.Close()
			}
			return nil, nil, e
		}
		if _, e := c.Apply(f.ctx, op); e == nil {
			t.Fatal("overridden successful authentication returned usable transport")
		}
		select {
		case e := <-failures:
			t.Fatal(e)
		default:
		}
		out, _ := op.Finish(nil)
		frozen, e := f.store.FreezeTerminal(claim, out)
		if e != nil {
			t.Fatal(e)
		}
		report := frozen.state.input.Report
		if len(report.Settlements) != 1 {
			t.Fatal(report)
		}
		leg := report.Settlements[0]
		// Store.Settle returned a recorded, timely release. Only its authoritative
		// Overridden bit establishes that the apparent success cannot be accepted.
		if !leg.Overridden || !leg.Recorded || !leg.Released || leg.Late || report.RecordingComplete {
			t.Fatal("override provenance inferred from release or lateness", leg, report)
		}
		if _, e = f.store.Finalize(f.ctx, claim, frozen); e != nil {
			t.Fatal(e)
		}
		var held bool
		var decision string
		if e = f.pool.QueryRow(f.ctx, "SELECT h.active_entry_id IS NOT NULL,r.decision FROM mutation_host_heads h JOIN mutation_receipts r ON r.action_id=$1 WHERE h.host_record_id=$2", claim.state.payload.ActionID, f.host).Scan(&held, &decision); e != nil || !held || decision == "completed" {
			t.Fatal("overridden mutation succeeded", held, decision, e)
		}
		if network.Authentications.Load() != 1 || network.Execs.Load() != 0 {
			t.Fatal("override permitted transmission", network.Authentications.Load(), network.Execs.Load())
		}
	})
}
