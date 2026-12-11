//go:build openwatch_adapter_fixture

package protectedmutation

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	kensaapi "github.com/Hanalyx/kensa/api"
	pkgkensa "github.com/Hanalyx/kensa/pkg/kensa"
	"github.com/Hanalyx/openwatch/internal/mutationresult"
)

// signingHost answers the commands the etc-group-backup-permissions rule
// sends: stat renders the current mode, chmod and chown change it. It stands
// in for the protected transport so the test can read the envelope that the
// engine prepareNative composed actually signs.
type signingHost struct {
	mu                 sync.Mutex
	mode, owner, group string
}

func (h *signingHost) Connect(context.Context, kensaapi.HostConfig) (kensaapi.Transport, error) {
	return &signingTransport{h: h}, nil
}

type signingTransport struct{ h *signingHost }

var (
	signingStat  = regexp.MustCompile(`stat -c '([^']*)'`)
	signingChmod = regexp.MustCompile(`chmod '?([0-7]+)'?`)
	signingChown = regexp.MustCompile(`chown '?([a-z_]+):([a-z_]+)'?`)
)

func (t *signingTransport) Run(_ context.Context, cmd string) (*kensaapi.CommandResult, error) {
	h := t.h
	h.mu.Lock()
	defer h.mu.Unlock()
	if m := signingChmod.FindStringSubmatch(cmd); m != nil {
		h.mode = strings.TrimLeft(m[1], "0")
	}
	if m := signingChown.FindStringSubmatch(cmd); m != nil {
		h.owner, h.group = m[1], m[2]
	}
	switch {
	case strings.Contains(cmd, "os-release"):
		return &kensaapi.CommandResult{Stdout: "ID=\"rhel\"\nVERSION_ID=\"9.4\"\nPLATFORM_ID=\"platform:el9\"\n"}, nil
	case signingStat.MatchString(cmd):
		f := signingStat.FindStringSubmatch(cmd)[1]
		s := strings.NewReplacer("%a", h.mode, "%U", h.owner, "%u", "0", "%G", h.group, "%g", "0", "%n", "/etc/group-").Replace(f) + "\n"
		if strings.Contains(cmd, "ls -Z") {
			s += "?\n"
		}
		return &kensaapi.CommandResult{Stdout: s}, nil
	}
	return &kensaapi.CommandResult{}, nil
}

func (t *signingTransport) Put(context.Context, string, string, fs.FileMode) error { return nil }
func (t *signingTransport) Get(context.Context, string, string) error              { return nil }
func (t *signingTransport) ControlChannelSensitive() bool                          { return false }
func (t *signingTransport) Close() error                                           { return nil }

func signingRule(t *testing.T) *kensaapi.Rule {
	t.Helper()
	rules, e := pkgkensa.LoadRules(filepath.Join("..", "kensa", "testdata", "evidencekey"), nil, nil)
	if e != nil || len(rules) != 1 {
		t.Fatalf("load fixture rule: %v (%d rules)", e, len(rules))
	}
	return rules[0]
}

// signedKeyID runs the fixture rule once through svc and returns the
// signing_key_id of the evidence envelope Kensa signed.
func signedKeyID(t *testing.T, svc *pkgkensa.Service) string {
	t.Helper()
	res, e := svc.Remediate(context.Background(), kensaapi.HostConfig{Hostname: "fixture"}, []*kensaapi.Rule{signingRule(t)})
	if e != nil {
		t.Fatalf("remediate: %v", e)
	}
	if len(res.Transactions) != 1 || res.Transactions[0].Envelope == nil || res.Transactions[0].Envelope.SigningKeyID == "" {
		t.Fatalf("want one signed transaction, got %d transactions", len(res.Transactions))
	}
	return res.Transactions[0].Envelope.SigningKeyID
}

func writeSigningKey(t *testing.T) string {
	t.Helper()
	_, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	der, e := x509.MarshalPKCS8PrivateKey(priv)
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(t.TempDir(), "evidence.key")
	if e = os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); e != nil {
		t.Fatal(e)
	}
	return path
}

// keyIDOf composes Kensa directly with KENSA_SIGNING_KEY=path (empty: Kensa
// generates a key) and returns the key ID its engine signs with.
func keyIDOf(t *testing.T, path string) string {
	t.Helper()
	t.Setenv("KENSA_SIGNING_KEY", path)
	svc, e := pkgkensa.DefaultWithTransportFactory(context.Background(), filepath.Join(t.TempDir(), "direct.db"), &signingHost{mode: "600", owner: "root", group: "root"})
	os.Setenv("KENSA_SIGNING_KEY", "")
	if e != nil {
		t.Fatal(e)
	}
	defer svc.Close()
	return signedKeyID(t, svc)
}

// @spec system-kensa-evidence-key
// @ac AC-05
// C-03 on the protected path: the engine prepareNative composes for one
// operation signs with the key Signing.Compose loads and reports, never with a
// key Kensa generated because KENSA_SIGNING_KEY was empty at composition.
func TestProtectedComposeSignsWithReportedKey(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-05", func(t *testing.T) {
		keyFile := writeSigningKey(t)
		want := keyIDOf(t, keyFile)
		if generated := keyIDOf(t, ""); generated == want {
			t.Fatal("a generated key and the configured key have the same ID; the check cannot tell them apart")
		}
		t.Setenv("KENSA_SIGNING_KEY", "")

		f := newStoreFixture(t, true)
		c, op, _ := fixtureOperation(t, f)
		rule := signingRule(t)
		rule.ID = "mutation-fixture"
		c.state.selectVariant = func(*Operation) (*kensaapi.Rule, error) { return rule, nil }
		c.state.nativeFactory = func(*Operation) kensaapi.TransportFactory {
			return &signingHost{mode: "600", owner: "root", group: "root"}
		}
		composed := 0
		c.state.deps.Signing = Signing{KeyID: want, Compose: func(compose func() error) (string, error) {
			composed++
			os.Setenv("KENSA_SIGNING_KEY", keyFile)
			defer os.Setenv("KENSA_SIGNING_KEY", "")
			return want, compose()
		}}

		if e := prepareNative(op); e != nil {
			t.Fatalf("prepareNative: %v", e)
		}
		if op.state.service == nil {
			t.Fatal("prepareNative composed no engine")
		}
		if got := signedKeyID(t, op.state.service); got != want {
			t.Fatalf("the protected engine signed with key %s, want the reported key %s (composed inside Signing.Compose %d times)", got, want, composed)
		}
		if composed != 1 {
			t.Fatalf("Signing.Compose ran %d times for one operation, want 1", composed)
		}
		if v := os.Getenv("KENSA_SIGNING_KEY"); v != "" {
			t.Fatal("KENSA_SIGNING_KEY was left set after composition")
		}
	})
}

// @spec system-kensa-evidence-key
// @ac AC-05
// A composition whose loaded key is not the one this process reported at
// startup refuses with evidence_key_changed and keeps no engine, so nothing
// signs with a key the operator was not told about. A composition failure is
// classified, and Kensa's text never becomes the recorded message.
func TestProtectedComposeRefusesChangedKey(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-05", func(t *testing.T) {
		keyFile := writeSigningKey(t)
		reported := keyIDOf(t, keyFile)
		t.Setenv("KENSA_SIGNING_KEY", "")
		f := newStoreFixture(t, true)
		c, op, _ := fixtureOperation(t, f)
		rule := signingRule(t)
		rule.ID = "mutation-fixture"
		c.state.selectVariant = func(*Operation) (*kensaapi.Rule, error) { return rule, nil }
		c.state.nativeFactory = func(*Operation) kensaapi.TransportFactory {
			return &signingHost{mode: "600", owner: "root", group: "root"}
		}
		c.state.deps.Signing = Signing{KeyID: reported, Compose: func(compose func() error) (string, error) {
			os.Setenv("KENSA_SIGNING_KEY", keyFile)
			defer os.Setenv("KENSA_SIGNING_KEY", "")
			return "a-different-key", compose()
		}}
		e := prepareNative(op)
		var refused *mutationresult.Refusal
		if !errors.As(e, &refused) || refused.Code != mutationresult.RefusalEvidenceKeyChanged || refused.Message != mutationresult.RefusalEvidenceKeyChangedMessage {
			t.Fatalf("prepareNative = %v, want the evidence_key_changed refusal", e)
		}
		if op.state.service != nil {
			t.Fatal("an engine composed with a changed key was kept")
		}
		if reason := failureReason(e); reason != "unavailable" {
			t.Fatalf("closed reason %q, want unavailable", reason)
		}

		for _, c := range []struct {
			err  error
			code string
		}{
			{errors.New("kensa: open store: open /var/lib/kensa/x.db: permission denied"), mutationresult.RefusalKensaStoreUnavailable},
			{errors.New("kensa: compose: no scanner"), mutationresult.RefusalEngineUnavailable},
			{fmt.Errorf("wrapped: %w", errors.New("kensa: open store: x")), mutationresult.RefusalEngineUnavailable},
		} {
			r := mutationresult.CompositionRefusal(c.err)
			if r.Code != c.code || !r.Valid() || strings.Contains(r.Message, "permission denied") || strings.Contains(r.Message, "kensa:") {
				t.Fatalf("CompositionRefusal(%q) = %+v, want %s with a fixed message", c.err, r, c.code)
			}
		}
	})
}
