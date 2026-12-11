// @spec release-ci-gates
//
// Most of credprotect's tests, and every test in its acceptance package, build
// only with -tags=openwatch_adapter_fixture. CI and strict choose packages with
// an untagged `go list ./...` and then run go test over that list with the tag.
// These guards fail if a tagged test package could drop out of that list, or
// if either credprotect test package compiles to no tests.

package packaging_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// fixtureTag is the build tag CI and strict pass to go test.
const fixtureTag = "openwatch_adapter_fixture"

func goList(t *testing.T, dir string, env []string, args ...string) map[string]bool {
	t.Helper()
	cmd := exec.Command("go", append([]string{"list"}, args...)...)
	cmd.Dir = dir
	cmd.Env = env
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list %v in %s: %v", args, dir, err)
	}
	set := map[string]bool{}
	for _, p := range strings.Fields(string(out)) {
		set[p] = true
	}
	return set
}

// untaggedGaps returns the packages a tagged `go list ./...` finds that the
// untagged list CI and strict use does not.
func untaggedGaps(t *testing.T, dir string, env []string) []string {
	t.Helper()
	tagged := goList(t, dir, env, "-tags="+fixtureTag, "./...")
	untagged := goList(t, dir, env, "./...")
	var gaps []string
	for p := range tagged {
		if !untagged[p] {
			gaps = append(gaps, p)
		}
	}
	sort.Strings(gaps)
	return gaps
}

// @ac AC-04
func TestCIGates_FixtureTaggedCredprotectTestsCompile(t *testing.T) {
	t.Run("release-ci-gates/AC-04", func(t *testing.T) {
		t.Run("every tagged package is in the untagged package list", func(t *testing.T) {
			if gaps := untaggedGaps(t, "../..", os.Environ()); len(gaps) > 0 {
				t.Fatalf("packages CI and strict would never test (tag-only, missing from untagged go list ./...): %v", gaps)
			}
		})

		t.Run("the check finds a tag-only package", func(t *testing.T) {
			// Negative control in a scratch module, so the check above cannot
			// pass because it never looks.
			dir := t.TempDir()
			write := func(name, body string) {
				p := filepath.Join(dir, name)
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			write("go.mod", "module example.test/tagcheck\n\ngo 1.21\n")
			write("root.go", "package tagcheck\n")
			write("tagonly/x_test.go", "//go:build "+fixtureTag+"\n\npackage tagonly\n")
			var env []string
			for _, kv := range os.Environ() {
				switch kv[:strings.IndexByte(kv+"=", '=')] {
				case "GOFLAGS", "GOWORK", "GOPROXY":
					continue
				}
				env = append(env, kv)
			}
			env = append(env, "GOFLAGS=-mod=mod", "GOWORK=off", "GOPROXY=off")
			gaps := untaggedGaps(t, dir, env)
			if len(gaps) != 1 || gaps[0] != "example.test/tagcheck/tagonly" {
				t.Fatalf("scratch tag-only package not reported: %v", gaps)
			}
		})

		// Each package must list tests with the tag, including one named
		// database test, so a partly lost tag also fails.
		packages := map[string]string{
			"./internal/credprotect/":            "TestLifecycleSweepHiddenOwner",
			"./internal/credprotect/acceptance/": "TestRealWriterAdmissionOrders",
		}
		for pkg, want := range packages {
			listed := listTests(t, pkg)
			if len(listed) == 0 || !listed[want] {
				t.Fatalf("%s lists %d tests with the fixture tag, want more than 0 including %s", pkg, len(listed), want)
			}
			t.Logf("%s: %d tests", pkg, len(listed))
		}

		// The CI-shaped command lists every real-writer test the acceptance
		// sources declare.
		listed := listTests(t, "./internal/credprotect/acceptance/")
		files, err := filepath.Glob("../../internal/credprotect/acceptance/*_test.go")
		if err != nil {
			t.Fatal(err)
		}
		declared := regexp.MustCompile(`(?m)^func (TestReal\w*)\(`)
		realTests := 0
		for _, f := range files {
			src, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range declared.FindAllStringSubmatch(string(src), -1) {
				realTests++
				if !listed[m[1]] {
					t.Errorf("%s is declared in %s but not listed with the fixture tag", m[1], filepath.Base(f))
				}
			}
		}
		if realTests == 0 {
			t.Fatal("no TestReal* tests declared in the acceptance package")
		}
		t.Logf("acceptance: %d TestReal* tests listed", realTests)
	})
}

// listTests runs the CI-shaped `go test -tags=<fixture tag> -list .` for pkg.
func listTests(t *testing.T, pkg string) map[string]bool {
	t.Helper()
	cmd := exec.Command("go", "test", "-tags="+fixtureTag, "-count=1", "-list", ".", pkg)
	cmd.Dir = "../.."
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go test -list %s: %v\n%s", pkg, err, out)
	}
	set := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, "Test") {
			set[line] = true
		}
	}
	return set
}
