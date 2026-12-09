// @spec release-ci-gates

package packaging_test

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/openwatch/internal/specfixture"
)

// copyTreePart copies one file or directory from the repository into dst.
func copyTreePart(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		return os.WriteFile(target, raw, info.Mode().Perm())
	})
	if err != nil {
		t.Fatalf("copy %s: %v", src, err)
	}
}

// runRegistryStage runs the copied gate's one stage in the copy. The gate
// finds its repository from its own path, so the copy is the tree it checks.
func runRegistryStage(t *testing.T, root, gate, stage string) (int, string) {
	t.Helper()
	cmd := exec.Command("python3", "-S", filepath.Join(root, gate), "--only", stage)
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), string(out)
	}
	if err != nil {
		t.Fatalf("run %s: %v", gate, err)
	}
	return 0, string(out)
}

// registerIn lists id first in the named domain's specs: block of the copy.
func registerIn(t *testing.T, manifest, domain, id string) {
	t.Helper()
	raw, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatalf("read copy's manifest: %v", err)
	}
	text := string(raw)
	head := "\n    " + domain + ":\n"
	i := strings.Index(text, head)
	if i < 0 {
		t.Fatalf("the copy's specter.yaml has no domain %q", domain)
	}
	const key = "        specs:\n"
	j := strings.Index(text[i:], key)
	if j < 0 {
		t.Fatalf("domain %q has no specs: list", domain)
	}
	at := i + j + len(key)
	text = text[:at] + "            - " + id + "\n" + text[at:]
	if err := os.WriteFile(manifest, []byte(text), 0o644); err != nil {
		t.Fatalf("write copy's manifest: %v", err)
	}
}

// @ac AC-209
// AC-209: the registry stage passes the copied tree as it is, fails a spec
// file planted without a registry entry and names its id and path, passes
// once the id is listed, and fails a listed id that has no file, naming it.
// Every change is made in a copy; the real tree is never written.
func TestCIGates_SpecterGateMatchesRegistryToSpecFiles(t *testing.T) {
	t.Run("release-ci-gates/AC-209", func(t *testing.T) {
		haveTool(t, "python3")
		dir := appDir(t)
		all := specfixture.Load(t, filepath.Join(dir, "specs/release/ci-gates.spec.yaml"), "release-ci-gates")
		ac := specfixture.Get(t, all, "AC-209")
		in := specfixture.InputsOf(t, ac)
		exp := specfixture.ExpectedOf(t, ac)

		gate := in.Str("gate")
		stage := in.Str("stage")
		unreg := in.Map("unregistered_spec")
		specID := unreg.Str("id")
		specPath := unreg.Str("path")
		unreg.AllConsumed()
		domain := in.Str("register_in_domain")
		dangling := in.Str("dangling_id")

		realPlanted := filepath.Join(dir, specPath)
		if _, err := os.Stat(realPlanted); err == nil {
			t.Fatalf("%s exists in the real tree; the fixture must name a file that does not", specPath)
		}

		// fresh builds a new copy of the parts the fixture names.
		fresh := func() string {
			root := t.TempDir()
			for _, part := range in.StrList("copied") {
				copyTreePart(t, filepath.Join(dir, part), filepath.Join(root, part))
			}
			return root
		}
		plant := func(root string) {
			f := filepath.Join(root, specPath)
			if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
				t.Fatal(err)
			}
			body := "spec:\n  id: " + specID + "\n  version: \"1.0.0\"\n"
			if err := os.WriteFile(f, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		want := func(name, result string, code int, out string) {
			t.Helper()
			switch result {
			case "pass":
				if code != 0 {
					t.Errorf("%s: want pass, exit %d\n%s", name, code, out)
				}
			case "fail":
				if code == 0 {
					t.Errorf("%s: want fail, the gate passed\n%s", name, out)
				}
			default:
				t.Fatalf("%s: unknown result %q in the fixture", name, result)
			}
		}

		// The copy as it is.
		root := fresh()
		code, out := runRegistryStage(t, root, gate, stage)
		want("copy_as_is", exp.Str("copy_as_is"), code, out)

		// An unregistered spec planted in the copy.
		plant(root)
		code, out = runRegistryStage(t, root, gate, stage)
		unregExp := exp.Map("with_unregistered_spec")
		want("with_unregistered_spec", unregExp.Str("result"), code, out)
		for _, name := range unregExp.StrList("output_names") {
			if !strings.Contains(out, name) {
				t.Errorf("with_unregistered_spec: the output does not name %q:\n%s", name, out)
			}
		}
		unregExp.AllConsumed()

		// The same copy once the id is listed.
		registerIn(t, filepath.Join(root, "specter.yaml"), domain, specID)
		code, out = runRegistryStage(t, root, gate, stage)
		want("after_registering", exp.Str("after_registering"), code, out)

		// A listed id with no file, in a new copy.
		root = fresh()
		registerIn(t, filepath.Join(root, "specter.yaml"), domain, dangling)
		code, out = runRegistryStage(t, root, gate, stage)
		dangExp := exp.Map("with_dangling_id")
		want("with_dangling_id", dangExp.Str("result"), code, out)
		for _, name := range dangExp.StrList("output_names") {
			if !strings.Contains(out, name) {
				t.Errorf("with_dangling_id: the output does not name %q:\n%s", name, out)
			}
		}
		dangExp.AllConsumed()

		// Nothing was written into the real tree.
		_, err := os.Stat(realPlanted)
		written := err == nil
		if wantWritten := exp.Bool("real_tree_written"); written != wantWritten {
			t.Errorf("real tree written = %v, want %v (%s)", written, wantWritten, specPath)
		}

		in.AllConsumed()
		exp.AllConsumed()
	})
}
