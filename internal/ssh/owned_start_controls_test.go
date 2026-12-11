//go:build openwatch_adapter_fixture

package ssh

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/google/uuid"
)

type ownedStartFailure struct {
	Protection
	expire  func()
	settles atomic.Int32
}

func (p *ownedStartFailure) Reserve(ctx context.Context, r credprotect.Request) (credprotect.Submission, error) {
	s, e := p.Protection.Reserve(ctx, r)
	if e == nil {
		p.expire()
	}
	return s, e
}
func (p *ownedStartFailure) Settle(context.Context, uuid.UUID, credprotect.Outcome) (credprotect.Result, error) {
	p.settles.Add(1)
	return credprotect.Result{}, errors.New("isolated recording outage")
}

// @spec system-ssh-connectivity
// @ac AC-62
// @ac AC-65
func TestOwnedStartRecordingFailure(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-62", func(t *testing.T) { ownedStartRecordingCases(t) })
	t.Run("system-ssh-connectivity/AC-65", func(t *testing.T) { ownedStartRecordingCases(t) })
}
func ownedStartRecordingCases(t *testing.T) {
	for _, queueError := range []error{nil, credprotect.ErrRetryQueueFull, credprotect.ErrRetryQueueStopped} {
		t.Run("enqueue", func(t *testing.T) {
			f, p, o, got := attemptProbe(t)
			w, expire := credprotect.NewAdapterFixtureWindow(t, context.Background())
			protection := &ownedStartFailure{Protection: f.store, expire: expire}
			o.Protection = protection
			q := &connectorRetry{err: queueError}
			deps := connectorDeps(f)
			deps.Retry = q
			c, e := NewProtectedConnector(context.Background(), deps)
			if e != nil {
				t.Fatal(e)
			}
			client, r, e := c.dialPrepared(context.Background(), p, o, credprotect.AutomaticSSH, General, w)
			if client != nil {
				defer client.Close()
			}
			got.mu.Lock()
			tcp := got.connections
			got.mu.Unlock()
			if client != nil || !errors.Is(e, ErrNotRecorded) || !errors.Is(e, credprotect.ErrAdmissionWindowExpired) || !r.Reserved || r.Kind != credprotect.KindVerification || r.Outcome != credprotect.OutcomeNotSubmitted || protection.settles.Load() != 1 || tcp != 0 || got.secretBearing() != 0 {
				t.Fatalf("unrecorded start: reserved=%v kind=%s outcome=%s settles=%d tcp=%d err=%v", r.Reserved, r.Kind, r.Outcome, protection.settles.Load(), tcp, e)
			}
			if len(q.ids) != 1 || q.ids[0] != r.Submission || q.outcomes[0] != r.Outcome {
				t.Fatal("lost exact ID/outcome on failed start settlement")
			}
			var held, unrecorded bool
			if e = f.pool.QueryRow(context.Background(), `SELECT slot_held,outcome IS NULL FROM credprotect_submissions WHERE id=$1`, r.Submission).Scan(&held, &unrecorded); e != nil || !held || !unrecorded {
				t.Fatalf("unsettled reservation lost: held=%v pending=%v err=%v", held, unrecorded, e)
			}
			if _, e = f.store.Settle(context.Background(), r.Submission, r.Outcome); e != nil {
				t.Fatal(e)
			}
			got.mu.Lock()
			after := got.connections
			got.mu.Unlock()
			if after != 0 {
				t.Fatal("Settle replay started TCP")
			}
		})
	}
}

// @spec system-ssh-connectivity
// @ac AC-62
func TestOwnedStartedExchangeKeepsBudget(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-62", func(t *testing.T) {
		f, p, o, got := attemptProbe(t)
		w, expire := credprotect.NewAdapterFixtureWindow(t, context.Background())
		old := netDial
		defer func() { netDial = old }()
		netDial = func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, e := old(ctx, network, address)
			if e == nil {
				expire()
			}
			return conn, e
		}
		c, e := NewProtectedConnector(context.Background(), connectorDeps(f))
		if e != nil {
			t.Fatal(e)
		}
		client, r, e := c.dialPrepared(context.Background(), p, o, credprotect.AutomaticSSH, General, w)
		if client != nil {
			defer client.Close()
		}
		if e != nil || client == nil || r.Outcome != credprotect.OutcomeVerified || got.secretBearing() != 1 {
			t.Fatalf("admission timer shortened started exchange: outcome=%s writes=%d err=%v", r.Outcome, got.secretBearing(), e)
		}
		if !errors.Is(w.CheckStart(context.Background()), credprotect.ErrAdmissionWindowExpired) {
			t.Fatal("control never expired admission")
		}
	})
}
