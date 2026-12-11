// @spec system-kensa-evidence-key

package kensa

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"

	kensaapi "github.com/Hanalyx/kensa/api"
	pkgkensa "github.com/Hanalyx/kensa/pkg/kensa"
)

// scriptedHost answers the commands the etc-group-backup-permissions rule
// sends: stat renders the current mode, chmod and chown change it.
type scriptedHost struct {
	mu                 sync.Mutex
	mode, owner, group string
}

func (h *scriptedHost) Connect(context.Context, kensaapi.HostConfig) (kensaapi.Transport, error) {
	return &scriptedTransport{h: h}, nil
}

type scriptedTransport struct{ h *scriptedHost }

var (
	scriptStat  = regexp.MustCompile(`stat -c '([^']*)'`)
	scriptChmod = regexp.MustCompile(`chmod '?([0-7]+)'?`)
	scriptChown = regexp.MustCompile(`chown '?([a-z_]+):([a-z_]+)'?`)
)

func (t *scriptedTransport) Run(_ context.Context, cmd string) (*kensaapi.CommandResult, error) {
	h := t.h
	h.mu.Lock()
	defer h.mu.Unlock()
	if m := scriptChmod.FindStringSubmatch(cmd); m != nil {
		h.mode = strings.TrimLeft(m[1], "0")
	}
	if m := scriptChown.FindStringSubmatch(cmd); m != nil {
		h.owner, h.group = m[1], m[2]
	}
	switch {
	case strings.Contains(cmd, "os-release"):
		return &kensaapi.CommandResult{Stdout: "ID=\"rhel\"\nVERSION_ID=\"9.4\"\nPLATFORM_ID=\"platform:el9\"\n"}, nil
	case scriptStat.MatchString(cmd):
		f := scriptStat.FindStringSubmatch(cmd)[1]
		s := strings.NewReplacer("%a", h.mode, "%U", h.owner, "%u", "0", "%G", h.group, "%g", "0", "%n", "/etc/group-").Replace(f) + "\n"
		if strings.Contains(cmd, "ls -Z") {
			s += "?\n"
		}
		return &kensaapi.CommandResult{Stdout: s}, nil
	}
	return &kensaapi.CommandResult{}, nil
}

func (t *scriptedTransport) Put(context.Context, string, string, fs.FileMode) error { return nil }
func (t *scriptedTransport) Get(context.Context, string, string) error              { return nil }
func (t *scriptedTransport) ControlChannelSensitive() bool                          { return false }
func (t *scriptedTransport) Close() error                                           { return nil }

// signOne runs the fixture rule once through svc and returns the
// signing_key_id of the evidence envelope Kensa signed.
func signOne(t *testing.T, svc *pkgkensa.Service) string {
	t.Helper()
	rules, err := pkgkensa.LoadRules(filepath.Join("testdata", "evidencekey"), nil, nil)
	if err != nil || len(rules) != 1 {
		t.Fatalf("load fixture rule: %v (%d rules)", err, len(rules))
	}
	res, err := svc.Remediate(context.Background(), kensaapi.HostConfig{Hostname: "fixture"}, rules)
	if err != nil {
		t.Fatalf("remediate: %v", err)
	}
	if len(res.Transactions) != 1 || res.Transactions[0].Envelope == nil {
		t.Fatalf("want one signed transaction, got %d transactions", len(res.Transactions))
	}
	return res.Transactions[0].Envelope.SigningKeyID
}

// composeForTest calls ComposeWithEvidenceKey; kept in one place so the
// call matches the function's signature.
func composeForTest(configured, pubDir string, compose func() error) (EvidenceKey, error) {
	return ComposeWithEvidenceKey(configured, pubDir, compose)
}

// @ac AC-05
// Whatever happens to the key file while Kensa loads its key, the key ID
// OpenWatch reports is the one the signer uses, and the operator's
// KENSA_SIGNING_KEY is as it was before.
func TestComposeWithEvidenceKey_SignerIsTheReportedKey(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-05", func(t *testing.T) {
		cases := []struct {
			name     string
			rotate   bool // K2 renamed over the active file before Kensa loads it
			restore  bool // K1 renamed back after Kensa loaded it
			operator bool // the active file is named by KENSA_SIGNING_KEY
		}{
			{"rotated_before_load", true, false, false},
			{"rotated_then_restored", true, true, false},
			{"operator_key_rotated_then_restored", true, true, true},
			{"control_no_rotation", false, false, false},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				dir := t.TempDir()
				pubDir := filepath.Join(dir, "public")
				k1 := newTestKey(t, dir, "k1.key")
				k2 := newTestKey(t, dir, "k2.key")
				k1.keep(t, pubDir)
				k2.keep(t, pubDir)
				active := filepath.Join(dir, "active.key")
				b1, _ := os.ReadFile(k1.path)
				if err := os.WriteFile(active, b1, 0o600); err != nil {
					t.Fatal(err)
				}
				configured, before := active, ""
				if c.operator {
					configured, before = filepath.Join(dir, "unused.key"), active
				}
				t.Setenv(KensaSigningKeyEnv, before)

				host := &scriptedHost{mode: "600", owner: "root", group: "root"}
				var svc *pkgkensa.Service
				var loadedFrom string
				key, err := composeForTest(configured, pubDir, func() error {
					if c.rotate {
						if err := os.Rename(k2.path, active); err != nil {
							t.Fatal(err)
						}
					}
					loadedFrom = os.Getenv(KensaSigningKeyEnv)
					s, err := pkgkensa.DefaultWithTransportFactory(context.Background(), filepath.Join(dir, "store.db"), host)
					svc = s
					if c.restore {
						k1copy := filepath.Join(dir, "k1-again.key")
						if err := os.WriteFile(k1copy, b1, 0o600); err != nil {
							t.Fatal(err)
						}
						if err := os.Rename(k1copy, active); err != nil {
							t.Fatal(err)
						}
					}
					return err
				})
				if err != nil {
					t.Fatalf("compose: %v", err)
				}
				defer svc.Close()
				signed := signOne(t, svc)
				if signed != key.KeyID {
					t.Errorf("reported key ID %s, but the service signs with %s", key.KeyID, signed)
				}
				if key.KeyID != k1.id {
					t.Errorf("reported key ID %s, want the key that was checked, %s", key.KeyID, k1.id)
				}
				if got := os.Getenv(KensaSigningKeyEnv); got != before {
					t.Errorf("KENSA_SIGNING_KEY after composition = %q, want %q", got, before)
				}
				if loadedFrom != active && loadedFrom != "" {
					if _, err := os.Stat(loadedFrom); err == nil {
						t.Errorf("the copy Kensa loaded from, %s, is still on disk", loadedFrom)
					}
				}
			})
		}
	})
}

// @ac AC-05
// KENSA_SIGNING_KEY is process-wide, so compositions never overlap: while one
// runs, the variable holds what that composition set, and no other
// composition is inside its compose function.
func TestComposeHelpersDoNotOverlap(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-05", func(t *testing.T) {
		t.Setenv(KensaSigningKeyEnv, "")
		dir := t.TempDir()
		pubDir := filepath.Join(dir, "public")
		k := newTestKey(t, dir, "active.key")
		k.keep(t, pubDir)
		var mu sync.Mutex
		inside, overlap, drift := 0, 0, 0
		hold := func(want func(string) bool) func() error {
			return func() error {
				mu.Lock()
				inside++
				if inside > 1 {
					overlap++
				}
				mu.Unlock()
				for range 50 {
					if !want(os.Getenv(KensaSigningKeyEnv)) {
						mu.Lock()
						drift++
						mu.Unlock()
					}
					runtime.Gosched()
				}
				mu.Lock()
				inside--
				mu.Unlock()
				return nil
			}
		}
		var wg sync.WaitGroup
		for i := range 16 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if i%2 == 0 {
					if e := ComposeWithoutSigningKey(hold(func(v string) bool { return v == "" })); e != nil {
						t.Error(e)
					}
					return
				}
				if _, e := ComposeWithEvidenceKey(k.path, pubDir, hold(func(v string) bool { return v != "" })); e != nil {
					t.Error(e)
				}
			}()
		}
		wg.Wait()
		if overlap != 0 || drift != 0 {
			t.Fatalf("compositions overlapped %d times and saw another's KENSA_SIGNING_KEY %d times", overlap, drift)
		}
		if got := os.Getenv(KensaSigningKeyEnv); got != "" {
			t.Fatalf("KENSA_SIGNING_KEY = %q afterwards, want the earlier empty value", got)
		}
	})
}
