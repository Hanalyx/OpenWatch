// @spec release-ci-gates
//
// The documentation path's stream check (AC-30, AC-110 to AC-112):
// scripts/check-doc-stream.py, the skip messages it permits, and where the
// job behind the required check runs it. The checker is run directly on
// go test -json fixtures, so each criterion asserts the exit status and the
// diagnostic itself.

package packaging_test

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const (
	docPkg   = "github.com/Hanalyx/openwatch/packaging/tests"
	docBuild = "set OPENWATCH_PACKAGING_BUILD=1 to run native package build tests (full make rpm/deb)"
)

// docEvent is one go test -json line.
func docEvent(action, test, output string, extra map[string]any) string {
	e := map[string]any{"Action": action, "Package": docPkg}
	if test != "" {
		e["Test"] = test
	}
	if output != "" {
		e["Output"] = output
	}
	for k, v := range extra {
		e[k] = v
	}
	b, _ := json.Marshal(e)
	return string(b)
}

func docPassed(test string) []string {
	return []string{docEvent("run", test, "", nil), docEvent("output", test, "--- PASS: "+test+" (0.01s)\n", nil),
		docEvent("pass", test, "", nil)}
}

// docSkipped is what go test -json writes for a test that calls t.Skip(message).
func docSkipped(test, message string) []string {
	return []string{docEvent("run", test, "", nil), docEvent("output", test, "=== RUN   "+test+"\n", nil),
		docEvent("output", test, "    package_test.go:42: "+message+"\n", nil),
		docEvent("output", test, "--- SKIP: "+test+" (0.00s)\n", nil), docEvent("skip", test, "", nil)}
}

func docPackage(action string) string { return docEvent(action, "", "", nil) }

func join(parts ...[]string) []string {
	var out []string
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// runDocStreamCheck writes a stream and runs the checker on it. raw, when
// not nil, is written as is; missing leaves no file.
func runDocStreamCheck(t *testing.T, lines []string, raw *string, missing bool) (int, string) {
	t.Helper()
	haveTool(t, "python3")
	path := filepath.Join(t.TempDir(), "go-test-docs.json")
	if !missing {
		body := strings.Join(lines, "\n") + "\n"
		if raw != nil {
			body = *raw
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, err := exec.Command("python3", "-S", filepath.Join(appDir(t), "scripts", "check-doc-stream.py"),
		"--stream", path).CombinedOutput()
	if err == nil {
		return 0, string(out)
	}
	exit, ok := err.(*exec.ExitError)
	if !ok {
		t.Fatalf("run check-doc-stream.py: %v", err)
	}
	return exit.ExitCode(), string(out)
}

// @ac AC-30
// AC-30: a documentation stream with a passing package result, a passing
// test and only permitted skips passes, and the summary labels it partial
// and counts each permitted reason. Each permitted reason is accepted on its
// own, and a permitted message logged by a test that passed is not a skip.
func TestCIGates_DocumentationStreamPassesAPartialRun(t *testing.T) {
	t.Run("release-ci-gates/AC-30", func(t *testing.T) {
		exit, out := runDocStreamCheck(t, join(docPassed("TestA"), docSkipped("TestB", docBuild), []string{docPackage("pass")}), nil, false)
		if exit != 0 {
			t.Fatalf("clean partial run: exit %d, want 0\n%s", exit, out)
		}
		for _, want := range []string{
			"documentation path, PARTIAL validation of " + docPkg + ": 1 passed, 0 failed, 1 not run",
			"not run (1): " + docBuild,
		} {
			if !strings.Contains(out, want) {
				t.Errorf("clean partial run: output lacks %q:\n%s", want, out)
			}
		}
		for _, msg := range permittedSkips(t) {
			if exit, out := runDocStreamCheck(t, join(docPassed("TestA"), docSkipped("TestS", msg), []string{docPackage("pass")}), nil, false); exit != 0 {
				t.Errorf("permitted reason %q: exit %d, want 0\n%s", msg, exit, out)
			}
		}
		lines := []string{docEvent("run", "TestA", "", nil), docEvent("output", "TestA", "    package_test.go:10: "+docBuild+"\n", nil),
			docEvent("pass", "TestA", "", nil), docPackage("pass")}
		exit, out = runDocStreamCheck(t, lines, nil, false)
		if exit != 0 || !strings.Contains(out, "1 passed, 0 failed, 0 not run") {
			t.Errorf("a passing test that logs a permitted message: exit %d, want 0 with \"1 passed, 0 failed, 0 not run\"\n%s", exit, out)
		}
	})
}

// @ac AC-110
// AC-110: every way the documentation stream can be lost, broken or carry a
// result the path does not accept fails the check with exit 1, and the
// diagnostic names the problem.
func TestCIGates_DocumentationStreamFailsEachDefect(t *testing.T) {
	t.Run("release-ci-gates/AC-110", func(t *testing.T) {
		good := join(docPassed("TestA"), docSkipped("TestB", docBuild), []string{docPackage("pass")})
		str := func(s string) *string { return &s }
		build := docPkg + " [" + docPkg + ".test]"
		for _, c := range []struct {
			name, want string
			lines      []string
			raw        *string
			missing    bool
		}{
			{"missing", "is missing", nil, nil, true},
			{"empty", "is empty", nil, str("\n\n"), false},
			{"not JSON", "is not JSON", nil, str(good[0] + "\n{\"Action\":\"pa\n"), false},
			{"not an object", "not a JSON object", nil, str("[1]\n"), false},
			{"no package result", "want exactly one package result, got 0", docPassed("TestA"), nil, false},
			{"two package results", "want exactly one package result, got 2", append(append([]string{}, good...), docPackage("pass")), nil, false},
			{"package failed", "ended 'fail', want pass", join(docPassed("TestA"), []string{docPackage("fail")}), nil, false},
			{"another package", "this path tests only " + docPkg,
				join(docPassed("TestA"), []string{`{"Action":"pass","Package":"example.com/other"}`}), nil, false},
			{"build failure", "build failure reported", []string{
				`{"ImportPath":"` + build + `","Action":"build-fail"}`,
				docEvent("fail", "", "", map[string]any{"FailedBuild": build})}, nil, false},
			{"failed test", "test failed: TestC", join(good[:len(good)-1], []string{docEvent("fail", "TestC", "", nil), docPackage("pass")}), nil, false},
			{"no passing test", "no test passed", join(docSkipped("TestB", docBuild), []string{docPackage("pass")}), nil, false},
			{"skip without a message", "TestS: (no skip message)", join(docPassed("TestA"), []string{
				docEvent("run", "TestS", "", nil), docEvent("output", "TestS", "--- SKIP: TestS (0.00s)\n", nil),
				docEvent("skip", "TestS", "", nil), docPackage("pass")}), nil, false},
			{"skip for a missing database", "does not permit: TestS: set OPENWATCH_TEST_DSN to run FIPS runtime test",
				join(docPassed("TestA"), docSkipped("TestS", "set OPENWATCH_TEST_DSN to run FIPS runtime test"), []string{docPackage("pass")}), nil, false},
			{"skip for a missing tool", "does not permit: TestS: git not available",
				join(docPassed("TestA"), docSkipped("TestS", "git not available"), []string{docPackage("pass")}), nil, false},
			{"permitted message with more text", "does not permit: TestS: " + docBuild + " (and more)",
				join(docPassed("TestA"), docSkipped("TestS", docBuild+" (and more)"), []string{docPackage("pass")}), nil, false},
			{"permitted message not the last line", "does not permit: TestS: git not available", join(docPassed("TestA"), []string{
				docEvent("run", "TestS", "", nil),
				docEvent("output", "TestS", "    package_test.go:10: "+docBuild+"\n", nil),
				docEvent("output", "TestS", "    package_test.go:11: git not available\n", nil),
				docEvent("skip", "TestS", "", nil), docPackage("pass")}), nil, false},
			{"permitted message in another test's output", "TestS: (no skip message)", join(
				[]string{docEvent("output", "TestA", "    package_test.go:10: "+docBuild+"\n", nil)}, docPassed("TestA"),
				[]string{docEvent("run", "TestS", "", nil), docEvent("output", "TestS", "--- SKIP: TestS (0.00s)\n", nil),
					docEvent("skip", "TestS", "", nil), docPackage("pass")}), nil, false},
		} {
			exit, out := runDocStreamCheck(t, c.lines, c.raw, c.missing)
			if exit != 1 {
				t.Errorf("%s: exit %d, want 1\n%s", c.name, exit, out)
				continue
			}
			if !strings.Contains(out, c.want) {
				t.Errorf("%s: output does not say %q:\n%s", c.name, c.want, out)
			}
		}
	})
}

// skipLiterals returns every string literal passed as the first argument of
// a Skip or Skipf call in the Go files of packaging/tests. Comments do not
// count, because the files are parsed.
func skipLiterals(t *testing.T) map[string]bool {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(appDir(t), "packaging", "tests", "*_test.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no test files in packaging/tests: %v", err)
	}
	out := map[string]bool{}
	fset := token.NewFileSet()
	for _, f := range files {
		file, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", f, err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || (sel.Sel.Name != "Skip" && sel.Sel.Name != "Skipf") {
				return true
			}
			if lit, ok := call.Args[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
				if s, err := strconv.Unquote(lit.Value); err == nil {
					out[s] = true
				}
			}
			return true
		})
	}
	return out
}

// @ac AC-111
// AC-111: the checker permits at least the native-build opt-in, and every
// message it permits is the literal argument of a t.Skip call in
// packaging/tests, so an entry cannot outlive the skip it permits.
func TestCIGates_PermittedSkipsAreSkipLiterals(t *testing.T) {
	t.Run("release-ci-gates/AC-111", func(t *testing.T) {
		msgs := permittedSkips(t)
		if !contains(msgs, docBuild) {
			t.Errorf("check-doc-stream.py PERMITTED = %q, want it to include the native build opt-in %q", msgs, docBuild)
		}
		literals := skipLiterals(t)
		for _, m := range msgs {
			if !literals[m] {
				t.Errorf("permitted skip %q is not the literal argument of a t.Skip call in packaging/tests", m)
			}
		}
	})
}

// @ac AC-112
// AC-112: on the documentation path the job behind the required check
// fetches go-ci-docs-results by exact name into /tmp, then checks the stream
// the documentation job wrote, then runs the partial ingest over that same
// stream. The check sets no continue-on-error and discards no failure.
func TestCIGates_DocumentationStreamIsCheckedBeforeThePartialIngest(t *testing.T) {
	t.Run("release-ci-gates/AC-112", func(t *testing.T) {
		gates := gatesJob(t, readGoCI(t))
		fetch, check, ingest := -1, -1, -1
		for i, s := range gates.Steps {
			if s.If != docsGate {
				continue
			}
			code := codeLines(s.Run)
			switch {
			case strings.HasPrefix(s.Uses, "actions/download-artifact@") && s.With["name"] == "go-ci-docs-results":
				fetch = i
				if s.With["path"] != "/tmp" || s.With["pattern"] != "" {
					t.Errorf("the documentation results are fetched with path %q pattern %q, want /tmp and no pattern", s.With["path"], s.With["pattern"])
				}
			case len(code) == 1 && strings.Join(strings.Fields(code[0]), " ") == "python3 -S scripts/check-doc-stream.py --stream /tmp/"+docsStream:
				check = i
				if s.Continue != nil {
					t.Errorf("step %q sets continue-on-error", s.Name)
				}
			case strings.Contains(strings.Join(code, "\n"), "specter ingest --go-test /tmp/"+docsStream):
				ingest = i
			}
		}
		if fetch < 0 || check < 0 || ingest < 0 {
			t.Fatalf("on the documentation path: fetch at %d, check at %d, partial ingest at %d; all three must exist", fetch, check, ingest)
		}
		if !(fetch < check && check < ingest) {
			t.Errorf("order: fetch %d, check %d, partial ingest %d; want fetch, then check, then ingest", fetch, check, ingest)
		}
	})
}
