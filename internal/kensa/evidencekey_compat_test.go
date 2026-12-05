// @spec system-kensa-evidence-key

package kensa

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	kensaapi "github.com/Hanalyx/kensa/api"
	pkgkensa "github.com/Hanalyx/kensa/pkg/kensa"
)

// keyFileVariant is a canonical key file with bytes added around its block.
type keyFileVariant struct {
	name, before, after string
	usable              bool // what C-02 promises, and what Kensa must agree with
}

var keyFileVariants = []keyFileVariant{
	{"canonical", "", "", true},
	{"blank_line_before", "\n", "", true},
	{"crlf_blank_line_before", "\r\n", "", true},
	{"whitespace_lines_around", "\n \t\r\n", "\n\n ", true},
	{"trailing_spaces", "", "  \n", true},
	{"space_before_begin", " ", "", false},
	{"tab_before_begin", "\t", "", false},
	{"space_after_blank_line", "\n ", "", false},
	{"cr_before_begin", "\r", "", false},
}

func (v keyFileVariant) apply(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(v.before+string(data)+v.after), mode); err != nil {
		t.Fatal(err)
	}
}

var releasedCLI struct {
	sync.Mutex
	bin string
}

// releasedKensaCLI returns the released kensa CLI: KENSA_VERIFY_BIN, or
// cmd/kensa built once from the pinned module in a throwaway module, so the
// repository's go.sum is not touched (C-09).
func releasedKensaCLI(t *testing.T) string {
	t.Helper()
	if b := os.Getenv("KENSA_VERIFY_BIN"); b != "" {
		return b
	}
	releasedCLI.Lock()
	defer releasedCLI.Unlock()
	if releasedCLI.bin != "" {
		return releasedCLI.bin
	}
	ver, err := exec.Command("go", "list", "-m", "-f", "{{.Version}}", "github.com/Hanalyx/kensa").Output()
	if err != nil {
		t.Fatalf("pinned kensa version: %v", err)
	}
	dir, err := os.MkdirTemp("", "ow106-kensa-cli-")
	if err != nil {
		t.Fatal(err)
	}
	mod := "module kensacli\n\ngo 1.25\n\nrequire github.com/Hanalyx/kensa " + strings.TrimSpace(string(ver)) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(mod), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "build", "-mod=mod", "-o", filepath.Join(dir, "kensa"), "github.com/Hanalyx/kensa/cmd/kensa")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build kensa %s: %v\n%s", ver, err, out)
	}
	releasedCLI.bin = filepath.Join(dir, "kensa")
	return releasedCLI.bin
}

// fixtureRulesDir is the fixture rule directory, made absolute when the
// package loads, before any test changes the working directory.
var fixtureRulesDir = func() string {
	d, err := filepath.Abs(filepath.Join("testdata", "evidencekey"))
	if err != nil {
		panic(err)
	}
	return d
}()

// signRecord composes Kensa with the key file through OpenWatch, runs the
// fixture rule once and returns the signed envelope as JSON.
func signRecord(t *testing.T, dir, keyFile, pubDir string) []byte {
	t.Helper()
	host := &scriptedHost{mode: "600", owner: "root", group: "root"}
	var svc *pkgkensa.Service
	if _, err := ComposeWithEvidenceKey(keyFile, pubDir, func() error {
		s, err := pkgkensa.DefaultWithTransportFactory(context.Background(), filepath.Join(dir, "store.db"), host)
		svc = s
		return err
	}); err != nil {
		t.Fatalf("compose with %s: %v", filepath.Base(keyFile), err)
	}
	defer func() { _ = svc.Close() }()
	rules, err := pkgkensa.LoadRules(fixtureRulesDir, nil, nil)
	if err != nil || len(rules) != 1 {
		t.Fatalf("load fixture rule: %v (%d rules)", err, len(rules))
	}
	res, err := svc.Remediate(context.Background(), kensaapi.HostConfig{Hostname: "fixture"}, rules)
	if err != nil || len(res.Transactions) != 1 || res.Transactions[0].Envelope == nil {
		t.Fatalf("want one signed transaction: %v", err)
	}
	b, err := json.Marshal(res.Transactions[0].Envelope)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// verifyRecord runs the released kensa verify on record with trust as its
// trust directory and returns its exit code and output.
func verifyRecord(t *testing.T, cli string, record []byte, trust string) (int, string) {
	t.Helper()
	f := filepath.Join(t.TempDir(), "evidence.json")
	if err := os.WriteFile(f, record, 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(cli, "verify", f, "--trust-dir", trust, "--format", "json")
	out, _ := cmd.CombinedOutput()
	if cmd.ProcessState == nil {
		t.Fatal("kensa verify did not start")
	}
	return cmd.ProcessState.ExitCode(), string(out)
}

// @ac AC-27
// OpenWatch accepts a key file exactly when Kensa's reader for it does:
// Kensa's signer for the private key, and the released kensa verify for
// the kept public key. Each file gets the same bytes added around its
// block; whitespace lines are fine, a space, tab or CR right before the
// BEGIN line is not.
func TestEvidenceKey_AcceptedFilesAreReadByKensa(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-27", func(t *testing.T) {
		t.Setenv(KensaSigningKeyEnv, "")
		cli := releasedKensaCLI(t)

		t.Run("private_key", func(t *testing.T) {
			for _, v := range keyFileVariants {
				t.Run(v.name, func(t *testing.T) {
					dir := t.TempDir()
					k := newTestKey(t, dir, "k.key")
					pubDir := filepath.Join(dir, "public")
					k.keep(t, pubDir)
					v.apply(t, k.path, 0o600)
					_, err := ResolveEvidenceKey(os.Getenv, k.path, pubDir)
					if accepted := err == nil; accepted != v.usable {
						t.Fatalf("OpenWatch accepted=%v (%v), want %v", accepted, err, v.usable)
					}
					if v.usable {
						// Kensa signs with it and the record verifies.
						rec := signRecord(t, dir, k.path, pubDir)
						if code, out := verifyRecord(t, cli, rec, pubDir); code != 0 || !strings.Contains(out, `"valid":true`) {
							t.Errorf("kensa verify exit %d: %s", code, out)
						}
						return
					}
					wantRefusal(t, err, EvidenceKeyInvalid, "")
					// Kensa's own loader refuses the same bytes.
					t.Setenv(KensaSigningKeyEnv, k.path)
					svc, err := pkgkensa.DefaultWithTransportFactory(context.Background(), filepath.Join(dir, "direct.db"), &scriptedHost{})
					if err == nil {
						_ = svc.Close()
						t.Error("Kensa composed a signer from a file OpenWatch refused; the two readers disagree")
					}
				})
			}
		})

		t.Run("kept_public_key", func(t *testing.T) {
			dir := t.TempDir()
			k := newTestKey(t, dir, "k.key")
			canonical := filepath.Join(dir, "public")
			k.keep(t, canonical)
			rec := signRecord(t, dir, k.path, canonical)
			for _, v := range keyFileVariants {
				t.Run(v.name, func(t *testing.T) {
					trust := filepath.Join(dir, v.name)
					v.apply(t, k.keep(t, trust), 0o644)
					_, err := ResolveEvidenceKey(os.Getenv, k.path, trust)
					if accepted := err == nil; accepted != v.usable {
						t.Fatalf("OpenWatch accepted=%v (%v), want %v", accepted, err, v.usable)
					}
					if !v.usable {
						wantRefusal(t, err, EvidencePublicKeyInvalid, "")
					}
					code, out := verifyRecord(t, cli, rec, trust)
					if verified := code == 0 && strings.Contains(out, `"valid":true`); verified != v.usable {
						t.Errorf("kensa verify with this public file: exit %d, verified=%v, want %v: %s", code, verified, v.usable, out)
					}
				})
			}
		})
	})
}

// @ac AC-29
// Through a symlinked directory and "..", OpenWatch selects, reports and
// signs with the key the kernel opens, and looks up its kept public key the
// same way. Both keys are valid and both public keys kept, so verification
// alone would pass with either; the signing key ID tells them apart.
func TestEvidenceKey_SymlinkedDirectorySignsWithConfiguredKey(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-29", func(t *testing.T) {
		t.Setenv(KensaSigningKeyEnv, "")
		dir := t.TempDir()
		for _, d := range []string{"real/sub", "a"} {
			if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink(filepath.Join(dir, "real", "sub"), filepath.Join(dir, "a", "link")); err != nil {
			t.Fatal(err)
		}
		want := newTestKey(t, filepath.Join(dir, "real"), "k.key")
		want.keep(t, filepath.Join(dir, "real", "pub"))
		other := newTestKey(t, filepath.Join(dir, "a"), "k.key")
		other.keep(t, filepath.Join(dir, "a", "pub"))
		cli := releasedKensaCLI(t)

		for _, c := range []struct{ name, key, pub string }{
			{"absolute", dir + "/a/link/../k.key", dir + "/a/link/../pub"},
			{"relative", "a/link/../k.key", "a/link/../pub"},
		} {
			t.Run(c.name, func(t *testing.T) {
				t.Chdir(dir)
				key, err := ResolveEvidenceKey(os.Getenv, c.key, c.pub)
				if err != nil {
					t.Fatalf("resolve: %v", err)
				}
				if key.KeyID != want.id || key.Path != dir+"/a/link/../k.key" || key.RetainedPublicKey != dir+"/a/link/../pub/"+want.id+".pub" {
					t.Errorf("resolved key %s at %s, public %s; want %s (the other key is %s)", key.KeyID, key.Path, key.RetainedPublicKey, want.id, other.id)
				}
				rec := signRecord(t, t.TempDir(), c.key, c.pub)
				var env struct {
					SigningKeyID string `json:"signing_key_id"`
				}
				if err := json.Unmarshal(rec, &env); err != nil {
					t.Fatal(err)
				}
				if env.SigningKeyID != want.id {
					t.Errorf("Kensa signed with %s, want the configured key %s (the other key is %s)", env.SigningKeyID, want.id, other.id)
				}
				if code, out := verifyRecord(t, cli, rec, filepath.Join(dir, "real", "pub")); code != 0 || !strings.Contains(out, `"valid":true`) {
					t.Errorf("kensa verify with the configured key's public file: exit %d: %s", code, out)
				}
			})
		}
	})
}
