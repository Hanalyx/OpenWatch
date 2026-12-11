package ssh

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// @spec system-kensa-executor
// @ac AC-24
func TestInvocationSourceLock(t *testing.T) {
	t.Run("system-kensa-executor/AC-24", func(t *testing.T) {
		l, err := compiledSources()
		if err != nil {
			t.Fatal(err)
		}
		if len(l.Sources) != 2 {
			t.Fatal("missing source roots")
		}
		goMod, err := os.ReadFile("../../go.mod")
		if err != nil {
			t.Fatal(err)
		}
		goSum, err := os.ReadFile("../../go.sum")
		if err != nil {
			t.Fatal(err)
		}
		cache, err := exec.Command("go", "env", "GOMODCACHE").Output()
		if err != nil {
			t.Fatal(err)
		}
		for _, source := range l.Sources {
			root := "../.."
			if source.Kind == "kensa" {
				root = filepath.Join(strings.TrimSpace(string(cache)), "github.com", "!hanalyx", "kensa@"+source.Version)
				if !strings.Contains(string(goMod), "github.com/Hanalyx/kensa "+source.Version+"\n") {
					t.Fatal("engine requirement drift")
				}
				if !strings.Contains(string(goSum), "github.com/Hanalyx/kensa "+source.Version+" h1:"+source.ModuleH1+"\n") {
					t.Fatal("module checksum changed")
				}
			}
			files := make(map[string]bool)
			if err := checkInvocationSource(root, source); err != nil {
				t.Fatal(err)
			}
			for _, f := range source.Files {
				files[f.Path] = true
			}
			if source.Kind == "openwatch" {
				// Mutation entry, recovery and terminal recording share this pin.
				for _, path := range []string{
					"internal/protectedmutation/operation.go", "internal/protectedmutation/store.go",
					"internal/protectedmutation/catalog.go", "internal/credprotect/mutation_budget.go",
					"internal/credprotect/database_owner.go", "internal/mutationjob/payload.go",
					"internal/ssh/mutation_connector.go", "internal/kensa/mutation_protected.go",
					"internal/worker/mutation_worker.go", "internal/server/remediation_handlers.go",
					"internal/db/migrations/0078_mutation_ownership.sql",
					"internal/db/migrations/0079_mutation_refusal.sql",
					"internal/remediation/rollback_target.go",
				} {
					if !files[path] {
						t.Fatal("missing pinned mutation authority", path)
					}
				}
				// The scan authority boundary shares this pin too.
				for _, path := range missingScanAuthority(files) {
					t.Fatal("missing pinned scan authority", path)
				}
				// The generated lock carries the pins, so it is never one of its
				// own inputs.
				if files["internal/ssh/sudo_sources.json"] {
					t.Fatal("source lock lists itself as an input")
				}
			}
			if source.Kind == "kensa" {
				count := 0
				err := filepath.WalkDir(filepath.Join(root, "rules"), func(path string, d os.DirEntry, err error) error {
					if err != nil {
						return err
					}
					if !d.IsDir() && strings.HasSuffix(path, ".yml") {
						rel, err := filepath.Rel(root, path)
						if err != nil {
							return err
						}
						if !files[filepath.ToSlash(rel)] {
							t.Fatal("untracked corpus file")
						}
						count++
					}
					return nil
				})
				if err != nil {
					t.Fatal(err)
				}
				if count != 779 {
					t.Fatal("incomplete pinned corpus")
				}
				renderers := []string{"api/kensa.go", "internal/detect/detect.go", "internal/detect/osinfo.go", "internal/check/check.go", "internal/handlers/sysctlset/sysctlset.go", "internal/shellcapture/shellcapture.go", "pkg/kensa/rules.go", "internal/varsub/embedded.go", "internal/varsub/embedded/defaults.yml"}
				for _, path := range renderers {
					if !files[path] {
						t.Fatal("missing pinned read renderer", path)
					}
				}
				// Include handlers and the complete engine path, not only reads.
				engineFiles := 0
				for _, dir := range []string{"api", "internal", "pkg"} {
					err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d os.DirEntry, err error) error {
						if err != nil {
							return err
						}
						if !d.IsDir() && strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go") {
							rel, err := filepath.Rel(root, path)
							if err != nil {
								return err
							}
							if !files[filepath.ToSlash(rel)] {
								t.Fatal("missing pinned engine source", rel)
							}
							engineFiles++
						}
						return nil
					})
					if err != nil {
						t.Fatal(err)
					}
				}
				for _, path := range []string{"internal/varsub/embedded/defaults.yml", "internal/coverage/embedded/nist_800_171_r2.json"} {
					if !files[path] {
						t.Fatal("missing pinned engine data", path)
					}
				}
				if len(files) != count+engineFiles+2 {
					t.Fatal("unexpected pinned source set")
				}

			}
			got, err := sourcePin(source)
			if err != nil || got != source.Pin {
				t.Fatal("noncanonical source lock")
			}
		}
		// A changed artifact cannot generate its own newly approved pin.
		bad := l
		bad.Sources = append([]pinnedSource(nil), l.Sources...)
		bad.Sources[0].Files = append([]sourceArtifact(nil), l.Sources[0].Files...)
		bad.Sources[0].Files[0].SHA256 = strings.Repeat("0", 64)
		if _, err := validateCatalog(bad, nil); err == nil {
			t.Fatal("changed inputs silently repinned")
		}
	})
}

// verifyInvocationSource is the source gate shared by the lock and its
// negative controls. It binds every listed input by the SHA-256 of its exact
// candidate bytes. The openwatch commit is a label and is not looked up: review
// provenance lives in the pull request and the tracker, and a squash merge
// leaves no such commit on main (system-kensa-executor C-17).
func verifyInvocationSource(root string, source pinnedSource) error {
	for _, f := range source.Files {
		raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(f.Path)))
		if err != nil {
			return err
		}
		h := sha256.Sum256(raw)
		if hex.EncodeToString(h[:]) != f.SHA256 {
			return fmt.Errorf("source drift: %s", f.Path)
		}
	}
	return nil
}

// checkInvocationSource is verifyInvocationSource plus the pin: the stored pin
// must be the one the listed digests produce.
func checkInvocationSource(root string, source pinnedSource) error {
	if err := verifyInvocationSource(root, source); err != nil {
		return err
	}
	pin, err := sourcePin(source)
	if err != nil {
		return err
	}
	if pin != source.Pin {
		return fmt.Errorf("source pin does not match its inputs")
	}
	return nil
}

// @spec system-kensa-executor
// @ac AC-40
func TestInvocationSourceContentBinding(t *testing.T) {
	t.Run("system-kensa-executor/AC-40", func(t *testing.T) {
		root := t.TempDir()
		files := map[string][]byte{"cmd/a.go": []byte("package a\n"), "cmd/b.go": []byte("package b\n")}
		var artifacts []sourceArtifact
		for path, raw := range files {
			full := filepath.Join(root, filepath.FromSlash(path))
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(raw)
			artifacts = append(artifacts, sourceArtifact{Path: path, SHA256: hex.EncodeToString(sum[:])})
		}
		// No git repository and a commit label that names no object: the
		// binding is the content alone.
		source := pinnedSource{Kind: "openwatch", Commit: strings.Repeat("0", 40), Files: artifacts}
		pin, err := sourcePin(source)
		if err != nil {
			t.Fatal(err)
		}
		source.Pin = pin
		if err := checkInvocationSource(root, source); err != nil {
			t.Fatal("content-bound control refused", err)
		}

		t.Run("changed-byte", func(t *testing.T) {
			path := filepath.Join(root, "cmd", "a.go")
			if err := os.WriteFile(path, []byte("package A\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = os.WriteFile(path, files["cmd/a.go"], 0o600) }()
			if checkInvocationSource(root, source) == nil {
				t.Error("accepted a bound file with one changed byte")
			}
		})
		t.Run("file-removed-from-lock", func(t *testing.T) {
			bad := source
			bad.Files = source.Files[:1]
			if checkInvocationSource(root, bad) == nil {
				t.Error("accepted a lock missing one bound file under the old pin")
			}
		})
		t.Run("forged-pin", func(t *testing.T) {
			bad := source
			bad.Pin = "openwatch:" + strings.Repeat("0", 40) + ":commands-sha256:" + strings.Repeat("a", 64)
			if checkInvocationSource(root, bad) == nil {
				t.Error("accepted a forged pin over correct file digests")
			}
		})
		t.Run("missing-file", func(t *testing.T) {
			bad := source
			bad.Files = append(append([]sourceArtifact(nil), source.Files...), sourceArtifact{Path: "cmd/absent.go", SHA256: strings.Repeat("0", 64)})
			if checkInvocationSource(root, bad) == nil {
				t.Error("accepted a bound file that does not exist")
			}
		})
	})
}

// scanAuthorityFiles are the scan authority boundary: the only grant of scan
// admission, the command that runs outside the catalog, and its only caller.
var scanAuthorityFiles = []string{"internal/ssh/scan_read.go", "internal/ssh/inventory_connector.go", "internal/kensa/read_command.go"}

// missingScanAuthority returns the scan authority files the lock does not bind.
func missingScanAuthority(files map[string]bool) []string {
	var missing []string
	for _, path := range scanAuthorityFiles {
		if !files[path] {
			missing = append(missing, path)
		}
	}
	return missing
}

// @spec system-kensa-executor
// @ac AC-24
// The OpenWatch source must bind each scan authority file. The list here is
// written out separately, so dropping a file from scanAuthorityFiles fails.
func TestInvocationSourceLockRequiresScanAuthority(t *testing.T) {
	t.Run("system-kensa-executor/AC-24", func(t *testing.T) {
		l, err := compiledSources()
		if err != nil {
			t.Fatal(err)
		}
		files := map[string]bool{}
		for _, source := range l.Sources {
			if source.Kind == "openwatch" {
				for _, f := range source.Files {
					files[f.Path] = true
				}
			}
		}
		if missing := missingScanAuthority(files); len(missing) != 0 {
			t.Fatal("the real lock lacks scan authority files", missing)
		}
		for _, path := range []string{"internal/ssh/scan_read.go", "internal/ssh/inventory_connector.go", "internal/kensa/read_command.go"} {
			if !files[path] {
				t.Fatal("the real lock does not bind", path)
			}
			without := map[string]bool{}
			for f := range files {
				if f != path {
					without[f] = true
				}
			}
			if missing := missingScanAuthority(without); len(missing) != 1 || missing[0] != path {
				t.Errorf("a lock without %s reports missing %v", path, missing)
			}
		}
	})
}
