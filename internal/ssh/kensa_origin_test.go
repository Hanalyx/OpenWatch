package ssh

import (
	"context"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
)

// @spec system-ssh-connectivity
// @ac AC-68
func TestKensaInventoryOriginConnector(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-68", func(t *testing.T) {
		for _, consumer := range []credprotect.ObservationConsumer{credprotect.ObservationKensaScan, credprotect.ObservationKensaPreview} {
			t.Run(string(consumer), func(t *testing.T) {
				for _, mode := range []string{"control", "stale", "liveness", "foreign"} {
					t.Run(mode, func(t *testing.T) {
						f, _, _, got := attemptProbe(t)
						ctx := context.Background()
						store := f.store
						if mode == "foreign" {
							store = credprotect.New(f.pool)
						}
						origin, e := store.CaptureObservation(ctx, credprotect.ObservationSelection{HostID: f.hostID, CredentialID: f.credID, Consumer: consumer})
						if e != nil {
							t.Fatal(e)
						}
						if mode == "stale" {
							if _, e = f.pool.Exec(ctx, `UPDATE hosts SET username='changed' WHERE id=$1`, f.hostID); e != nil {
								t.Fatal(e)
							}
						}
						connector, e := NewProtectedConnector(ctx, connectorDeps(f))
						if e != nil {
							t.Fatal(e)
						}
						b, e := credprotect.NewReadBudget(ctx, time.Minute)
						if e != nil {
							t.Fatal(e)
						}
						defer b.Close()
						use := General
						if mode == "liveness" {
							use = Liveness
						}
						client, report, e := connector.ConnectInventory(ctx, InventoryConnectRequest{Origin: origin, Use: use, HandshakeTimeout: time.Second}, b)
						if client != nil {
							defer client.Close()
						}
						if mode == "control" {
							if e != nil || client == nil || len(report.Attempts) != 1 || !report.Attempts[0].Result.Settled.Released {
								t.Fatal("Kensa captured-account control refused", e)
							}
						} else {
							if e == nil || client != nil {
								t.Fatal("invalid origin or purpose connected", e)
							}
							got.mu.Lock()
							connections := got.connections
							got.mu.Unlock()
							if connections != 0 {
								t.Fatal("invalid origin reached TCP", connections)
							}
						}
					})
				}
			})
		}
	})
}
