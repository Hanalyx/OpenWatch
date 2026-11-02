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
			if err := verifyInvocationSource(root, source); err != nil {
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
					"internal/db/migrations/0077_mutation_ownership.sql",
				} {
					if !files[path] {
						t.Fatal("missing pinned mutation authority", path)
					}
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

// verifyInvocationSource is the source gate shared by the lock and its negative controls.
func verifyInvocationSource(root string, source pinnedSource) error {
	if source.Kind == "openwatch" {
		decoded, err := hex.DecodeString(source.Commit)
		if err != nil || len(decoded) != 20 {
			return fmt.Errorf("invalid full source commit")
		}
		c := exec.Command("git", "--no-replace-objects", "cat-file", "-t", source.Commit)
		c.Dir = root
		kind, err := c.Output()
		if err != nil || string(kind) != "commit\n" {
			return fmt.Errorf("source commit unavailable: %s", source.Commit)
		}
	}
	for _, f := range source.Files {
		raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(f.Path)))
		if err != nil {
			return err
		}
		h := sha256.Sum256(raw)
		if hex.EncodeToString(h[:]) != f.SHA256 {
			return fmt.Errorf("source drift: %s", f.Path)
		}
		if source.Kind == "openwatch" {
			c := exec.Command("git", "--no-replace-objects", "cat-file", "blob", source.Commit+":"+f.Path)
			c.Dir = root
			committed, err := c.Output()
			if err != nil {
				return fmt.Errorf("source blob unavailable: %s", f.Path)
			}
			sum := sha256.Sum256(committed)
			if hex.EncodeToString(sum[:]) != f.SHA256 {
				return fmt.Errorf("source commit drift: %s", f.Path)
			}
		}
	}
	return nil
}

// @spec system-kensa-executor
// @ac AC-24
func TestInvocationSourceCommitBinding(t *testing.T) {
	t.Run("system-kensa-executor/AC-24", func(t *testing.T) {
		repository := "../.."
		git := func(args ...string) []byte {
			t.Helper()
			c := exec.Command("git", args...)
			c.Dir = repository
			b, e := c.Output()
			if e != nil {
				t.Fatal(e)
			}
			return b
		}
		commit := strings.TrimSpace(string(git("rev-parse", "HEAD")))
		gitDir := strings.TrimSpace(string(git("rev-parse", "--absolute-git-dir")))
		root := t.TempDir()
		// Read existing objects through a temporary work tree. This creates no
		// commit and does not depend on the candidate remaining uncommitted.
		if err := os.WriteFile(filepath.Join(root, ".git"), []byte("gitdir: "+gitDir+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		path := "go.mod"
		raw := git("show", commit+":"+path)
		if err := os.WriteFile(filepath.Join(root, path), raw, 0600); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		source := pinnedSource{Kind: "openwatch", Commit: commit, Files: []sourceArtifact{{Path: path, SHA256: hex.EncodeToString(sum[:])}}}
		var err error
		if err = verifyInvocationSource(root, source); err != nil {
			t.Fatal("exact commit/working-tree control", err)
		}
		for _, c := range []string{strings.Repeat("0", 40), "not-a-commit"} {
			t.Run("missing-commit-"+c[:4], func(t *testing.T) {
				bad := source
				bad.Commit = c
				if verifyInvocationSource(root, bad) == nil {
					t.Error("accepted source bytes without their claimed commit")
				}
			})
		}
		t.Run("working-tree-rehash-is-not-provenance", func(t *testing.T) {
			bad := source
			// Rehashing edited bytes cannot attribute them to the old commit.
			changed := append(append([]byte{}, raw...), []byte("\n// edited source\n")...)
			if err := os.WriteFile(filepath.Join(root, path), changed, 0600); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := os.WriteFile(filepath.Join(root, path), raw, 0600); err != nil {
					t.Fatal(err)
				}
			}()
			h := sha256.Sum256(changed)
			bad.Files = []sourceArtifact{{Path: path, SHA256: hex.EncodeToString(h[:])}}

			if verifyInvocationSource(root, bad) == nil {
				t.Error("accepted rehashed working-tree bytes under the wrong source commit")
			}
		})
		t.Run("working-tree-mismatch", func(t *testing.T) {
			bad := source
			bad.Files = []sourceArtifact{{Path: path, SHA256: strings.Repeat("0", 64)}}
			if verifyInvocationSource(root, bad) == nil {
				t.Error("accepted changed working-tree bytes")
			}
		})
	})
}
