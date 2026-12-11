package ssh

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
)

// @spec system-ssh-connectivity
// @ac AC-67
func TestInventoryContainerClosedReads(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-67", func(t *testing.T) {
		c := startSSHD(t)
		c.setPassword("P1")
		invocationContainerPolicy(c, "NOPASSWD: /usr/bin/cat /etc/shadow", "")
		f := newProtectedFixture(t, "ops")
		if _, _, err := f.stage(t, "127.0.0.1", c.port, activePassword("ops", "P1"), SecretKindPassword); err != nil {
			t.Fatal(err)
		}
		origin, err := f.store.CaptureObservation(context.Background(), credprotect.ObservationSelection{HostID: f.hostID, CredentialID: f.credID, Consumer: credprotect.ObservationCollector})
		if err != nil {
			t.Fatal(err)
		}
		budget, err := credprotect.NewReadBudget(context.Background(), time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		defer budget.Close()
		connector, err := NewProtectedConnector(context.Background(), connectorDeps(f))
		if err != nil {
			t.Fatal(err)
		}
		client, _, err := connector.ConnectInventory(context.Background(), InventoryConnectRequest{Origin: origin, Use: General, HandshakeTimeout: 5 * time.Second}, budget)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		window, err := budget.Window()
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{"effective-uid", "passwd", "groups", "kernel", "uptime", "mounts", "hash-passwd", "packages"} {
			selection, limits, sudo, e := SelectInventoryCommand("collector", id)
			if e != nil || sudo {
				t.Fatal(id, e)
			}
			result, e := client.RunPlain(context.Background(), selection, limits, window)
			if e != nil || !result.Complete || result.ExitStatus == nil || *result.ExitStatus != 0 || result.Execution != ExecutionEstablished {
				t.Fatal("supported fixture plain read failed", id, e)
			}
			if id == "effective-uid" && strings.TrimSpace(string(result.Stdout)) == "0" {
				t.Fatal("fixture is unexpectedly root")
			}
		}
		selection, limits, _, err := SelectInventoryCommand("collector", "shadow")
		if err != nil {
			t.Fatal(err)
		}
		allowed, err := client.RunSudo(context.Background(), selection, CommandCached, limits, window)
		if err != nil || allowed.Command.Execution != ExecutionEstablished || allowed.Command.PasswordSent || allowed.Command.Attempt.Reserved {
			t.Fatal("cached read failed or sent password", err)
		}
		invocationContainerPolicy(c, "NOPASSWD: /usr/bin/true", "")
		refused, err := client.RunSudo(context.Background(), selection, CommandCached, limits, window)
		if !errors.Is(err, ErrExecutionNotEstablished) || refused.Command.Execution == ExecutionEstablished || refused.Command.PasswordSent || refused.Command.Attempt.Reserved {
			t.Fatal("denied cached read became a fact", err)
		}
		if c.failures() != 0 {
			t.Fatal("cached reads added PAM failures")
		}
	})
}
