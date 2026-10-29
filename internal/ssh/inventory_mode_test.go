package ssh

import (
	"context"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
)

// @spec system-connection-profile
// @ac AC-17
func TestInventoryMissingProfileSelectsCached(t *testing.T) {
	t.Run("system-connection-profile/AC-17", func(t *testing.T) {
		f, _, _, _ := attemptProbe(t)
		connector, err := NewProtectedConnector(context.Background(), connectorDeps(f))
		if err != nil {
			t.Fatal(err)
		}
		budget, err := credprotect.NewReadBudget(context.Background(), time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		defer budget.Close()
		origin, err := f.store.CaptureObservation(context.Background(), credprotect.ObservationSelection{HostID: f.hostID, CredentialID: f.credID, Consumer: credprotect.ObservationCollector})
		if err != nil {
			t.Fatal(err)
		}
		client, _, err := connector.ConnectInventory(context.Background(), InventoryConnectRequest{Origin: origin, Use: General, HandshakeTimeout: time.Second}, budget)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		selection, limits, _, err := SelectInventoryCommand("collector", "shadow")
		if err != nil {
			t.Fatal(err)
		}
		window, err := budget.Window()
		if err != nil {
			t.Fatal(err)
		}
		var before int
		if err = f.pool.QueryRow(context.Background(), `SELECT count(*) FROM credprotect_submissions`).Scan(&before); err != nil {
			t.Fatal(err)
		}
		for _, allowed := range []bool{false, true} {
			mode, err := client.InventorySudoMode(context.Background(), selection, limits, window, allowed)
			if err != nil || mode != CommandCached {
				t.Fatal("missing exact profile selected password", err)
			}
		}
		var after int
		if err = f.pool.QueryRow(context.Background(), `SELECT count(*) FROM credprotect_submissions`).Scan(&after); err != nil {
			t.Fatal(err)
		}
		if after != before {
			t.Fatal("mode selection transmitted or reserved")
		}
	})
}
