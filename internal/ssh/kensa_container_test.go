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
// @ac AC-69
func TestKensaContainerReviewedReads(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-69", func(t *testing.T) {
		c := startSSHD(t)
		c.setPassword("P1")
		invocationContainerPolicy(c, "NOPASSWD: /bin/sh", "")
		f := newProtectedFixture(t, "ops")
		if _, _, e := f.stage(t, "127.0.0.1", c.port, activePassword("ops", "P1"), SecretKindPassword); e != nil {
			t.Fatal(e)
		}
		origin, e := f.store.CaptureObservation(context.Background(), credprotect.ObservationSelection{HostID: f.hostID, CredentialID: f.credID, Consumer: credprotect.ObservationKensaScan})
		if e != nil {
			t.Fatal(e)
		}
		connector, e := NewProtectedConnector(context.Background(), connectorDeps(f))
		if e != nil {
			t.Fatal(e)
		}
		b, e := credprotect.NewReadBudget(context.Background(), time.Minute)
		if e != nil {
			t.Fatal(e)
		}
		defer b.Close()
		client, _, e := connector.ConnectInventory(context.Background(), InventoryConnectRequest{Origin: origin, Use: General, HandshakeTimeout: 5 * time.Second}, b)
		if e != nil {
			t.Fatal(e)
		}
		defer client.Close()
		w, e := b.Window()
		if e != nil {
			t.Fatal(e)
		}
		state := compiledKensaReads()
		if state.err != nil {
			t.Fatal(state.err)
		}
		seen := map[string]bool{}
		negative := 0
		for _, command := range state.commands {
			// Identical scripts share execution semantics across their bound occurrences.
			if seen[command.input] {
				continue
			}
			seen[command.input] = true
			selection, limits, e := KensaReadSelection(command.intent, state.variant, []byte(command.input))
			if e != nil {
				t.Fatal(e)
			}
			r, e := client.RunSudo(context.Background(), selection, CommandCached, limits, w)
			if e != nil || !r.Command.Complete || r.Command.ExitStatus == nil || r.Command.Execution != ExecutionEstablished || r.Command.PasswordSent || r.Command.Attempt.Reserved {
				t.Fatalf("reviewed shell %s: %+v %v", command.id, r.Command, e)
			}
			if *r.Command.ExitStatus != 0 {
				negative++
			}
		}
		if len(seen) < 100 || negative == 0 {
			t.Fatal("missing real command/negative coverage", len(seen), negative)
		}
		// Exercise the present-file capture branch as well as the absent branch.
		c.exec("/bin/sh", "-c", "mkdir -p /etc/sysctl.d && printf '%s' 'fixture prestate' > /etc/sysctl.d/99-kensa_net.ipv4.ip_forward.conf")
		input := "if [ -e '/etc/sysctl.d/99-kensa_net.ipv4.ip_forward.conf' ]; then base64 '/etc/sysctl.d/99-kensa_net.ipv4.ip_forward.conf'; else printf '%s' '__KENSA_ABSENT__'; fi"
		selection, limits, e := KensaReadSelection(KensaReadIntent{Kind: KensaPreview, RuleID: "sysctl-net-ipv4-ip-forward"}, state.variant, []byte(input))
		if e != nil {
			t.Fatal(e)
		}
		r, e := client.RunSudo(context.Background(), selection, CommandCached, limits, w)
		if e != nil || r.Command.ExitStatus == nil || *r.Command.ExitStatus != 0 || strings.TrimSpace(string(r.Command.Stdout)) != "Zml4dHVyZSBwcmVzdGF0ZQ==" {
			t.Fatal("capture present branch", e)
		}
		invocationContainerPolicy(c, "NOPASSWD: /usr/bin/true", "")
		denied, e := client.RunSudo(context.Background(), selection, CommandCached, limits, w)
		if !errors.Is(e, ErrExecutionNotEstablished) || denied.Command.Execution == ExecutionEstablished || denied.Command.PasswordSent || denied.Command.Attempt.Reserved {
			t.Fatal("shell denial became negative observation", e)
		}
		if c.failures() != 0 {
			t.Fatal("cached read added PAM failures")
		}
		t.Logf("distinct reviewed scripts=%d established negative exits=%d", len(seen), negative)
	})
}

// @spec system-ssh-connectivity
// @ac AC-69
func TestKensaContainerRootReads(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-69", func(t *testing.T) {
		c := startSSHD(t, "-o", "PermitRootLogin=yes")
		c.exec("/bin/sh", "-c", "printf '%s\\n' 'root:P1' | chpasswd")
		f := newProtectedFixture(t, "root")
		if _, _, e := f.stage(t, "127.0.0.1", c.port, activePassword("root", "P1"), SecretKindPassword); e != nil {
			t.Fatal(e)
		}
		origin, e := f.store.CaptureObservation(context.Background(), credprotect.ObservationSelection{HostID: f.hostID, CredentialID: f.credID, Consumer: credprotect.ObservationKensaScan})
		if e != nil {
			t.Fatal(e)
		}
		connector, e := NewProtectedConnector(context.Background(), connectorDeps(f))
		if e != nil {
			t.Fatal(e)
		}
		b, e := credprotect.NewReadBudget(context.Background(), time.Minute)
		if e != nil {
			t.Fatal(e)
		}
		defer b.Close()
		client, _, e := connector.ConnectInventory(context.Background(), InventoryConnectRequest{Origin: origin, Use: General, HandshakeTimeout: 5 * time.Second}, b)
		if e != nil {
			t.Fatal(e)
		}
		defer client.Close()
		w, e := b.Window()
		if e != nil {
			t.Fatal(e)
		}
		identity, limits, e := KensaIdentitySelection()
		if e != nil {
			t.Fatal(e)
		}
		uid, e := client.RunPlain(context.Background(), identity, limits, w)
		if e != nil || !uid.Complete || uid.ExitStatus == nil || *uid.ExitStatus != 0 || strings.TrimSpace(string(uid.Stdout)) != "0" {
			t.Fatal("root proof failed", e)
		}
		state := compiledKensaReads()
		seen := map[string]bool{}
		negative := 0
		for _, command := range state.commands {
			if seen[command.input] {
				continue
			}
			seen[command.input] = true
			intent := command.intent
			intent.Root = true
			selection, limits, e := KensaReadSelection(intent, state.variant, []byte(command.input))
			if e != nil {
				t.Fatal(e)
			}
			r, e := client.RunPlain(context.Background(), selection, limits, w)
			if e != nil || !r.Complete || r.ExitStatus == nil || r.Execution != ExecutionEstablished {
				t.Fatalf("root read %s: %+v %v", command.id, r, e)
			}
			if *r.ExitStatus != 0 {
				negative++
			}
		}
		if len(seen) < 100 || negative == 0 {
			t.Fatal("missing root script/negative coverage", len(seen), negative)
		}
		t.Logf("distinct root scripts=%d established negative exits=%d", len(seen), negative)
	})
}

// @spec system-ssh-connectivity
// @ac AC-68
func TestKensaContainerSharedStalePassword(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-68", func(t *testing.T) {
		c := startSSHD(t)
		c.setPassword("P1")
		f := newProtectedFixture(t, "ops")
		if _, _, err := f.stage(t, "127.0.0.1", c.port, activePassword("ops", "P1"), SecretKindPassword); err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		connector, err := NewProtectedConnector(ctx, connectorDeps(f))
		if err != nil {
			t.Fatal(err)
		}
		consumers := []credprotect.ObservationConsumer{credprotect.ObservationKensaScan, credprotect.ObservationKensaPreview, credprotect.ObservationCollector, credprotect.ObservationDiscovery, credprotect.ObservationScheduled}
		origins := make([]credprotect.ObservationOrigin, len(consumers))
		for i, consumer := range consumers {
			origins[i], err = f.store.CaptureObservation(ctx, credprotect.ObservationSelection{HostID: f.hostID, CredentialID: f.credID, Consumer: consumer})
			if err != nil {
				t.Fatal(err)
			}
		}
		connect := func(i int) error {
			b, err := credprotect.NewReadBudget(ctx, time.Minute)
			if err != nil {
				return err
			}
			defer b.Close()
			use := General
			if consumers[i] == credprotect.ObservationScheduled {
				use = Liveness
			}
			client, _, err := connector.ConnectInventory(ctx, InventoryConnectRequest{Origin: origins[i], Use: use, HandshakeTimeout: 5 * time.Second}, b)
			if client != nil {
				_ = client.Close()
			}
			return err
		}
		if err = connect(0); err != nil || c.failures() != 0 {
			t.Fatal("Kensa login control failed", err)
		}
		c.setPassword("P2")
		start := make(chan struct{})
		results := make(chan error, len(consumers))
		for i := range consumers {
			go func() { <-start; results <- connect(i) }()
		}
		close(start)
		for range consumers {
			if err = <-results; err == nil {
				t.Error("stale consumer login succeeded")
			}
		}
		if n := c.failures(); n != 1 {
			t.Fatalf("shared Kensa/inventory PAM failures=%d, want 1", n)
		}
		for i := range consumers {
			if err = connect(i); !errors.Is(err, credprotect.ErrBlocked) {
				t.Errorf("later %s login: %v, want blocked", consumers[i], err)
			}
		}
		if n := c.failures(); n != 1 || f.mode(t, "P1") != credprotect.ModeBlocked {
			t.Fatalf("later reads changed PAM tally or restriction: %d", n)
		}
	})
}
