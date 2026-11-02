package ssh

import (
	"context"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
)

// @spec system-ssh-connectivity
// @ac AC-71
func TestMutationOriginConnector(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-71", func(t *testing.T) {
		for _, consumer := range []credprotect.ObservationConsumer{credprotect.ObservationKensaApply, credprotect.ObservationKensaRollback, credprotect.ObservationDiscovery} {
			t.Run(string(consumer), func(t *testing.T) {
				f, _, _, got := attemptProbe(t)
				ctx := context.Background()
				origin, e := f.store.CaptureObservation(ctx, credprotect.ObservationSelection{HostID: f.hostID, CredentialID: f.credID, Consumer: consumer})
				if e != nil {
					t.Fatal(e)
				}
				c, e := NewProtectedConnector(ctx, connectorDeps(f))
				if e != nil {
					t.Fatal(e)
				}
				budget, e := credprotect.NewMutationBudget(ctx, 5*time.Minute)
				if e != nil {
					t.Fatal(e)
				}
				defer budget.Close()
				client, report, e := c.ConnectMutation(ctx, MutationConnectRequest{Origin: origin, HandshakeTimeout: time.Second}, budget)
				if consumer == credprotect.ObservationDiscovery {
					if client != nil || e == nil {
						t.Fatal("read origin entered mutation")
					}
					got.mu.Lock()
					defer got.mu.Unlock()
					if got.connections != 0 {
						t.Fatal("invalid origin reached TCP")
					}
					return
				}
				if e != nil || client == nil || len(report.Attempts) != 1 {
					t.Fatal(e, report)
				}
				defer client.Close()
				if client.budget == nil {
					t.Fatal("mutation lost cumulative recording budget")
				}
				w, e := client.budget.Window()
				if e != nil {
					t.Fatal(e)
				}
				work, cancel, e := w.WorkContext(budget.WorkContext())
				if e != nil {
					t.Fatal(e)
				}
				defer cancel()
				end, ok := work.Deadline()
				if !ok || !end.Equal(budget.Bounds().Work) {
					t.Fatal("command inherited pre-entry window or lost reserve", end, budget.Bounds())
				}
			})
		}
	})
}
