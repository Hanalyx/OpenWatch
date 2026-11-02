package ssh

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	gossh "github.com/gliderlabs/ssh"
	cryptossh "golang.org/x/crypto/ssh"
)

type shortMutationReservation struct {
	Protection
	ttl   time.Duration
	after func(credprotect.Submission)
}

func (p shortMutationReservation) Reserve(ctx context.Context, r credprotect.Request) (credprotect.Submission, error) {
	r.TTL = p.ttl
	sub, e := p.Protection.Reserve(ctx, r)
	if e == nil && p.after != nil {
		p.after(sub)
	}
	return sub, e
}

// @spec system-ssh-connectivity
// @ac AC-71
func TestMutationReservationExpiryBeforeTCP(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-71", func(t *testing.T) {
		f, auth, options, received := attemptProbe(t)
		budget, e := credprotect.NewMutationBudget(context.Background(), time.Minute)
		if e != nil {
			t.Fatal(e)
		}
		defer budget.Close()
		window, e := budget.PreEntryWindow()
		if e != nil {
			t.Fatal(e)
		}
		options.Kind = credprotect.KindVerification
		options.Timeout = 100 * time.Millisecond
		options.TTL = 100 * time.Millisecond
		options.Protection = shortMutationReservation{Protection: f.store, ttl: 100 * time.Millisecond, after: func(sub credprotect.Submission) {
			timer := time.NewTimer(time.Until(sub.Deadline) + 5*time.Millisecond)
			defer timer.Stop()
			<-timer.C
		}}
		ctx := withRecordingBudget(budget.WorkContext(), mutationOwnedBudget{budget})
		client, result, e := protectedDialOwned(ctx, auth, options, window)
		if client != nil {
			_ = client.Close()
		}
		received.mu.Lock()
		connections := received.connections
		received.mu.Unlock()
		if connections != 0 || client != nil || !errors.Is(e, credprotect.ErrAdmissionWindowExpired) || !result.Reserved || result.Outcome != credprotect.OutcomeNotSubmitted || !result.Settled.Released {
			t.Fatalf("expired reservation started TCP: connections=%d reserved=%t outcome=%s released=%t error=%v", connections, result.Reserved, result.Outcome, result.Settled.Released, e)
		}
		var changed int
		if e = f.pool.QueryRow(context.Background(), "SELECT (SELECT count(*) FROM credprotect_untransmittable_proofs)+(SELECT count(*) FROM credprotect_termination_proofs)+(SELECT count(*) FROM credprotect_recoveries)+(SELECT count(*) FROM credprotect_restrictions)").Scan(&changed); e != nil || changed != 0 {
			t.Fatal("expiry fabricated proof or protection effects", changed, e)
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-71
func TestMutationReservationExpiryDuringSessionSetup(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-71", func(t *testing.T) {
		var launches atomic.Int32
		raw := sudoTestClientWithChannel(t, func(s gossh.Session) {
			launches.Add(1)
			_, _ = io.WriteString(s.Stderr(), sudoTestMarker(s))
			_ = s.Exit(0)
		}, func(server *gossh.Server, conn *cryptossh.ServerConn, ch cryptossh.NewChannel, ctx gossh.Context) {
			time.Sleep(300 * time.Millisecond)
			gossh.DefaultSessionHandler(server, conn, ch, ctx)
		})
		f := newProtectedFixture(t, "ops")
		host, portText, e := net.SplitHostPort(raw.RemoteAddr().String())
		if e != nil {
			t.Fatal(e)
		}
		port, e := strconv.Atoi(portText)
		if e != nil {
			t.Fatal(e)
		}
		account, auth, e := f.stage(t, host, port, activePassword("ops", "P1"), SecretKindPassword)
		if e != nil {
			t.Fatal(e)
		}
		budget, e := credprotect.NewMutationBudget(context.Background(), time.Minute)
		if e != nil {
			t.Fatal(e)
		}
		defer budget.Close()
		client, e := newProtectedClient(withRecordingBudget(context.Background(), mutationOwnedBudget{budget}), raw, account, connectorDeps(f), General)
		if e != nil {
			t.Fatal(e)
		}
		defer client.Close()
		entry := fixtureCatalogEntry(t)
		client.sudo.catalog = catalogFixture(t, entry)
		// This protocol fixture delegates reservation/settlement to the real Store.
		// It does not attest a durable sudo profile or native Kensa evidence.
		client.sudo.deps.Profiles = invocationProfiles{}
		installInvocationProtocolProtection(client.sudo)
		activateInvocation(t, f, auth)
		client.sudo.deps.Protection = shortMutationReservation{Protection: client.sudo.deps.Protection, ttl: 100 * time.Millisecond}
		window, e := budget.CommandWindow()
		if e != nil {
			t.Fatal(e)
		}
		invocation, e := client.sudo.ResolveCommand(context.Background(), selectionOf(entry), CommandPassword, ExecutionLimits{TimeoutMillis: 1000, StdoutBytes: 4096, StderrBytes: 4096})
		if e != nil {
			t.Fatal(e)
		}
		result, e := client.sudo.executeOwned(withRecordingBudget(budget.WorkContext(), mutationOwnedBudget{budget}), invocation, auth, false, window)
		if launches.Load() != 0 || e == nil || !result.Attempt.Reserved || result.PasswordSent {
			t.Fatal("expired reservation launched sudo", launches.Load(), result.PasswordSent, e)
		}
	})
}
