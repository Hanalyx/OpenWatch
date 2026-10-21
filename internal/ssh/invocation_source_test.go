package ssh

import (
	"crypto/sha256"
	"encoding/hex"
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
			for _, f := range source.Files {
				raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(f.Path)))
				if err != nil {
					t.Fatal(err)
				}
				h := sha256.Sum256(raw)
				if hex.EncodeToString(h[:]) != f.SHA256 {
					t.Fatalf("source drift: %s", f.Path)
				}
				files[f.Path] = true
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
				if count != 779 || len(files) != count {
					t.Fatal("incomplete pinned corpus")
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
