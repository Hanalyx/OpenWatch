//go:build openwatch_adapter_fixture

package acceptance

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"net"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	cp "github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/Hanalyx/openwatch/internal/knownhosts"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	"github.com/google/uuid"
	cryptossh "golang.org/x/crypto/ssh"
)

// @spec system-ssh-connectivity
// @ac AC-69
func TestKensaKeyAndStaleSudoPAM(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-69", func(t *testing.T) {
		c := startKensaSSHD(t)
		c.exec("dnf", "-y", "-q", "install", "procps-ng")
		c.setPassword("account-test-password")
		c.exec("sh", "-c", "printf '%s\\n' 'Defaults:ops passwd_tries=1,timestamp_type=global' 'ops ALL=(root) PASSWD: ALL' > /etc/sudoers.d/openwatch-test && chmod 440 /etc/sudoers.d/openwatch-test && visudo -cf /etc/sudoers.d/openwatch-test")
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := cryptossh.NewSignerFromKey(key)
		if err != nil {
			t.Fatal(err)
		}
		block, err := cryptossh.MarshalPrivateKey(key, "kensa-pam-fixture")
		if err != nil {
			t.Fatal(err)
		}
		c.exec("mkdir", "-p", "/home/ops/.ssh")
		c.exec("sh", "-c", "printf '%s\\n' \"$1\" > /home/ops/.ssh/authorized_keys", "sh", strings.TrimSpace(string(cryptossh.MarshalAuthorizedKey(signer.PublicKey()))))
		c.exec("chown", "-R", "ops:ops", "/home/ops/.ssh")
		c.exec("chmod", "700", "/home/ops/.ssh")
		c.exec("chmod", "600", "/home/ops/.ssh/authorized_keys")
		f := cp.NewKensaKeyTransportFixture(t, "127.0.0.1", c.port, string(pem.EncodeToMemory(block)))
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if _, err = f.Pool.Exec(ctx, `UPDATE credentials SET is_default=true WHERE id=$1`, f.Account.CredentialID()); err != nil {
			t.Fatal(err)
		}
		hostKey, _, _, _, err := cryptossh.ParseAuthorizedKey([]byte(c.exec("cat", "/etc/ssh/ssh_host_ed25519_key.pub")))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := cryptossh.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(c.port)), &cryptossh.ClientConfig{User: "ops", Auth: []cryptossh.AuthMethod{cryptossh.PublicKeys(signer)}, HostKeyCallback: cryptossh.FixedHostKey(hostKey), HostKeyAlgorithms: []string{hostKey.Type()}, Timeout: 5 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = raw.Close() }()
		session, err := owssh.NewSudoSession(ctx, raw, f.Account, owssh.SudoSessionDependencies{Protection: f.Store, Owner: f.Owner, Profiles: owssh.NewStoredSudoProfiles(f.Store)})
		if err != nil {
			t.Fatal(err)
		}
		const variant = "kensa-read/v1:c613b70ff4deace37016c464802346158898215f072d7e2300b45844e77340ef"
		const rule = "sysctl-net-ipv4-ip-forward"
		inputs := []string{"sysctl -n 'net.ipv4.ip_forward'", "if [ -e '/etc/sysctl.d/99-kensa_net.ipv4.ip_forward.conf' ]; then base64 '/etc/sysctl.d/99-kensa_net.ipv4.ip_forward.conf'; else printf '%s' '__KENSA_ABSENT__'; fi"}
		for _, input := range inputs {
			selection, limits, e := owssh.KensaReadSelection(owssh.KensaReadIntent{Kind: owssh.KensaPreview, RuleID: rule}, variant, []byte(input))
			if e != nil {
				t.Fatal(e)
			}
			invocation, e := session.ResolveCommand(ctx, selection, owssh.CommandPassword, limits)
			if e != nil {
				t.Fatal(e)
			}
			descriptor, e := owssh.DescribeSudoInvocation(invocation)
			if e != nil {
				t.Fatal(e)
			}
			f.Issue(descriptor)
			verification, e := session.ResolveVerification(ctx, limits)
			if e != nil {
				t.Fatal(e)
			}
			descriptor, e = owssh.DescribeSudoVerification(verification)
			if e != nil {
				t.Fatal(e)
			}
			f.Issue(descriptor)
		}
		module, err := exec.CommandContext(ctx, "go", "list", "-m", "-f", "{{.Dir}}", "github.com/Hanalyx/kensa").Output()
		if err != nil {
			t.Fatal(err)
		}
		process := f.ObservationProcess(f.Pool)
		deps := kensa.ReadDependencies{Process: process, Store: process.Observations(), KnownHosts: knownhosts.NewStore(f.Pool), HostKeyMode: owssh.ModeTOFU, Policy: inventoryPasswordPolicy(true), RulesDir: filepath.Join(strings.TrimSpace(string(module)), "rules")}
		reads, err := kensa.NewReadCoordinator(deps)
		if err != nil {
			t.Fatal(err)
		}
		_, plan, err := kensa.NewProductionReadFuncs(deps)
		if err != nil {
			t.Fatal(err)
		}
		run := func() (kensa.ReadDiagnostics, error) {
			budget, e := cp.NewReadBudget(ctx, time.Minute)
			if e != nil {
				return kensa.ReadDiagnostics{}, e
			}
			defer budget.Close()
			op, e := reads.BeginWithBudget(ctx, kensa.ReadRequest{ID: uuid.New(), HostID: f.Account.HostID(), Kind: kensa.PreviewRead, RuleID: rule}, budget)
			if op == nil {
				return kensa.ReadDiagnostics{}, e
			}
			defer op.Close()
			if e == nil {
				_, _, e = plan(ctx, op)
			}
			d, finished := op.Finish()
			if e == nil {
				e = finished
			}
			return d, e
		}
		d, err := run()
		if err != nil || d.PasswordWrites < 1 || c.failures() != 0 {
			t.Fatalf("key plus fresh sudo control: writes=%d err=%v", d.PasswordWrites, err)
		}
		for _, login := range d.Login {
			if login.Method != "publickey" {
				t.Fatal("control used SSH password instead of key")
			}
		}
		c.setPassword("rotated-kensa-fixture-password")
		d, err = run()
		if err == nil || d.PasswordWrites != 1 || c.failures() != 1 {
			t.Fatalf("stale sudo bound: writes=%d failures=%d err=%v", d.PasswordWrites, c.failures(), err)
		}
		for range 3 {
			d, err = run()
			if err == nil || d.PasswordWrites != 0 || c.failures() != 1 {
				t.Fatalf("later preview retried stale sudo: writes=%d failures=%d err=%v", d.PasswordWrites, c.failures(), err)
			}
		}
		var held int
		if err = f.Pool.QueryRow(ctx, `SELECT count(*) FROM credprotect_submissions WHERE slot_held OR outcome_at IS NULL`).Scan(&held); err != nil || held != 0 {
			t.Fatal("unsettled Kensa submissions", held, err)
		}
	})
}
