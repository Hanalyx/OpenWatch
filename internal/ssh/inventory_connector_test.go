package ssh

import (
	"context"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
)

// @spec system-ssh-connectivity
// @ac AC-66
func TestInventoryOriginConnector(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-66", func(t *testing.T) {
		for _, changed := range []bool{false, true} {
			t.Run(map[bool]string{false: "control", true: "edited_after_capture"}[changed], func(t *testing.T) {
				f, _, _, got := attemptProbe(t)
				ctx := context.Background()
				origin, err := f.store.CaptureObservation(ctx, credprotect.ObservationSelection{HostID: f.hostID, CredentialID: f.credID, Consumer: credprotect.ObservationDiscovery})
				if err != nil {
					t.Fatal(err)
				}
				if changed {
					if _, err = f.pool.Exec(ctx, `UPDATE hosts SET username='changed' WHERE id=$1`, f.hostID); err != nil {
						t.Fatal(err)
					}
				}
				connector, err := NewProtectedConnector(ctx, connectorDeps(f))
				if err != nil {
					t.Fatal(err)
				}
				budget, err := credprotect.NewReadBudget(ctx, time.Minute)
				if err != nil {
					t.Fatal(err)
				}
				defer budget.Close()
				client, report, err := connector.ConnectInventory(ctx, InventoryConnectRequest{Origin: origin, Use: General, HandshakeTimeout: time.Second}, budget)
				if changed {
					if err == nil || client != nil {
						t.Fatal("stale origin connected")
					}
					got.mu.Lock()
					n := got.connections
					got.mu.Unlock()
					if n != 0 {
						t.Fatal("stale origin started TCP")
					}
				} else {
					if err != nil || client == nil || len(report.Attempts) != 1 {
						t.Fatalf("control: %v", err)
					}
					_ = client.Close()
				}
			})
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-67
func TestOwnedRecordingBudgetCap(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-67", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		budget, err := credprotect.NewReadBudget(ctx, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		defer budget.Close()
		end, _ := ctx.Deadline()
		cancel()
		err = recordOwned(withRecordingBudget(ctx, budget), func(record context.Context) error {
			deadline, ok := record.Deadline()
			if !ok || deadline.After(end) || record.Err() != nil {
				t.Fatal("recording renewed or inherited cancel", record.Err())
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	})
}
