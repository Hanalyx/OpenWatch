// @spec release-ci-gates
//
// Behavioral tests for the Makefile gate targets (AC-01 to AC-06 and AC-55 to
// AC-58). Each test runs the tracked Makefile with `make` in a private copy
// outside the repository (C-13) and reads what the caller sees: the exit
// status, the output and the commands the recipe ran.
//
// Two kinds of run:
//
//   - A stand-in run puts recording stand-ins for go, golangci-lint and
//     govulncheck first on a PATH that holds nothing else but a few system
//     tools. It proves which commands a target runs, in which order, and
//     that a failing command reaches the caller.
//   - A real run (AC-55) uses the real `go vet` against a small module with
//     a planted finding. It proves the target fails on a real finding.

package packaging_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// gateStandIn records its own invocation, then exits 0 unless the invocation
// equals $STUB_FAIL. `golangci-lint version` prints $STUB_LINT_VERSION, which
// the lint recipe compares with the Makefile's pin. `go install` plants a
// govulncheck stand-in, which is what the real install does to PATH.
const gateStandIn = `#!/bin/sh
name=${0##*/}
line="$name $*"
printf '%s\n' "$line" >> "$STUB_LOG"
printf '%s\n' "$PWD" >> "$STUB_LOG.cwd"
if [ "$line" = "golangci-lint version" ]; then
  echo "golangci-lint has version $STUB_LINT_VERSION"
  exit 0
fi
if [ "$name" = go ] && [ "$1" = install ]; then
  cp "$0" "${0%/*}/govulncheck"
  exit 0
fi
if [ "$line" = "$STUB_FAIL" ]; then
  exit "${STUB_FAIL_CODE:-1}"
fi
exit 0
`

// makeSandbox is a private copy that holds the tracked Makefile and the one
// tracked input the gate prerequisites read (api/openapi.yaml).
type makeSandbox struct {
	t    *testing.T
	dir  string // working directory; the Makefile lives here
	bin  string // stand-ins, first on PATH
	sys  string // links to the system tools the recipes call
	log  string // one line per stand-in invocation
	make string // absolute path of the real make
}

func newMakeSandbox(t *testing.T) *makeSandbox {
	t.Helper()
	root := appDir(t)
	base := t.TempDir()
	// t.TempDir can sit under a symlink. The stand-ins record $PWD, so
	// compare against the resolved path.
	base, err := filepath.EvalSymlinks(base)
	if err != nil {
		t.Fatalf("resolve temp dir: %v", err)
	}
	sb := &makeSandbox{
		t:   t,
		dir: filepath.Join(base, "work"),
		bin: filepath.Join(base, "bin"),
		sys: filepath.Join(base, "sys"),
		log: filepath.Join(base, "stub.log"),
	}
	if rel, err := filepath.Rel(root, sb.dir); err == nil && !strings.HasPrefix(rel, "..") {
		t.Fatalf("sandbox %s is inside the repository %s", sb.dir, root)
	}
	// internal/server is where the vet, lint, vuln and test-race prerequisites
	// write their two generated files. It is a tracked directory in the repo.
	for _, d := range []string{sb.bin, sb.sys, filepath.Join(sb.dir, "api"), filepath.Join(sb.dir, "internal", "server")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	for _, rel := range []string{"Makefile", "api/openapi.yaml"} {
		raw, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		if err := os.WriteFile(filepath.Join(sb.dir, rel), raw, 0o644); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	sb.make, err = exec.LookPath("make")
	if err != nil {
		t.Fatalf("make is required to test the Makefile's gate targets: %v", err)
	}
	// The recipes and the Makefile's own $(shell ...) lines call these.
	for _, tool := range []string{"cp", "mkdir", "grep", "head", "cat", "date"} {
		p, err := exec.LookPath(tool)
		if err != nil {
			t.Fatalf("system tool %s: %v", tool, err)
		}
		if err := os.Symlink(p, filepath.Join(sb.sys, tool)); err != nil {
			t.Fatalf("link %s: %v", tool, err)
		}
	}
	return sb
}

// standIn puts a recording stand-in for each named tool on the sandbox PATH.
func (sb *makeSandbox) standIn(names ...string) {
	sb.t.Helper()
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(sb.bin, n), []byte(gateStandIn), 0o755); err != nil {
			sb.t.Fatalf("write stand-in %s: %v", n, err)
		}
	}
}

// linkSystem adds links to more real system tools on the sandbox PATH, for a
// recipe that calls them.
func (sb *makeSandbox) linkSystem(names ...string) {
	sb.t.Helper()
	for _, n := range names {
		p, err := exec.LookPath(n)
		if err != nil {
			sb.t.Fatalf("system tool %s: %v", n, err)
		}
		if err := os.Symlink(p, filepath.Join(sb.sys, n)); err != nil {
			sb.t.Fatalf("link %s: %v", n, err)
		}
	}
}

// pinnedLintVersion reads GOLANGCI_VERSION from the sandbox Makefile.
func (sb *makeSandbox) pinnedLintVersion() string {
	sb.t.Helper()
	raw, err := os.ReadFile(filepath.Join(sb.dir, "Makefile"))
	if err != nil {
		sb.t.Fatalf("read Makefile: %v", err)
	}
	m := regexp.MustCompile(`(?m)^GOLANGCI_VERSION\s*:=\s*(\S+)\s*$`).FindSubmatch(raw)
	if m == nil {
		sb.t.Fatal("Makefile has no GOLANGCI_VERSION := line")
	}
	return string(m[1])
}

type makeResult struct {
	exit   int
	stdout string
	stderr string
}

// run executes `make <target>` on the hermetic stand-in PATH. fail names the
// one stand-in invocation that exits non-zero ("" for none).
func (sb *makeSandbox) run(target, fail string, failCode int) makeResult {
	sb.t.Helper()
	env := []string{
		"PATH=" + sb.bin + string(os.PathListSeparator) + sb.sys,
		"HOME=" + filepath.Dir(sb.dir),
		"STUB_LOG=" + sb.log,
		"STUB_LINT_VERSION=" + sb.pinnedLintVersion(),
		"STUB_FAIL=" + fail,
		"STUB_FAIL_CODE=" + strconv.Itoa(failCode),
	}
	return sb.exec(target, env)
}

// exec runs make with exactly env. The caller's MAKEFLAGS and MAKELEVEL never
// reach it, so a test started by `make test-race` behaves like one started by
// `go test`.
func (sb *makeSandbox) exec(target string, env []string) makeResult {
	sb.t.Helper()
	cmd := exec.Command(sb.make, target)
	cmd.Dir = sb.dir
	cmd.Env = env
	var out, errb strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	res := makeResult{stdout: out.String(), stderr: errb.String()}
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee):
		res.exit = ee.ExitCode()
	default:
		sb.t.Fatalf("make %s did not run: %v", target, err)
	}
	return res
}

// ran returns the recorded stand-in invocations in order. The lint recipe's
// version probe is setup for its pin check, so it is left out unless asked.
func (sb *makeSandbox) ran(withProbe bool) []string {
	sb.t.Helper()
	raw, err := os.ReadFile(sb.log)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		sb.t.Fatalf("read stand-in log: %v", err)
	}
	var got []string
	for _, l := range strings.Split(strings.TrimRight(string(raw), "\n"), "\n") {
		if l == "golangci-lint version" && !withProbe {
			continue
		}
		got = append(got, l)
	}
	return got
}

// cwds returns the distinct working directories the stand-ins ran in.
func (sb *makeSandbox) cwds() []string {
	sb.t.Helper()
	raw, err := os.ReadFile(sb.log + ".cwd")
	if err != nil {
		sb.t.Fatalf("read stand-in cwd log: %v", err)
	}
	seen := map[string]bool{}
	var got []string
	for _, l := range strings.Split(strings.TrimRight(string(raw), "\n"), "\n") {
		if !seen[l] {
			seen[l] = true
			got = append(got, l)
		}
	}
	return got
}

func (sb *makeSandbox) reset() {
	sb.t.Helper()
	for _, p := range []string{sb.log, sb.log + ".cwd", filepath.Join(sb.bin, "govulncheck")} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			sb.t.Fatalf("reset %s: %v", p, err)
		}
	}
}

func sameLines(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

// The four gate commands in the order `make check` runs them.
var gateCommands = []string{
	"go vet ./...",
	"golangci-lint run",
	"govulncheck ./...",
	"go test -tags=openwatch_adapter_fixture -race -p 1 ./...",
}

// makeFailure is the status GNU make returns to its caller when a recipe
// line fails.
const makeFailure = 2

// @ac AC-01
// AC-01: `make vet` runs `go vet ./...` at the module root and exits 0.
func TestCIGates_VetTarget(t *testing.T) {
	t.Run("release-ci-gates/AC-01", func(t *testing.T) {
		sb := newMakeSandbox(t)
		sb.standIn("go")
		res := sb.run("vet", "", 0)
		if res.exit != 0 {
			t.Fatalf("make vet exit = %d, want 0\nstdout:\n%s\nstderr:\n%s", res.exit, res.stdout, res.stderr)
		}
		if got, want := sb.ran(true), []string{"go vet ./..."}; !sameLines(got, want) {
			t.Errorf("make vet ran %q, want %q", got, want)
		}
		if got := sb.cwds(); len(got) != 1 || got[0] != sb.dir {
			t.Errorf("go vet ran in %q, want only the module root %q", got, sb.dir)
		}
	})
}

// @ac AC-55
// AC-55: `make vet` fails when the real `go vet` reports a finding in a
// nested package.
func TestCIGates_VetTargetFailsOnAFinding(t *testing.T) {
	t.Run("release-ci-gates/AC-55", func(t *testing.T) {
		if _, err := exec.LookPath("go"); err != nil {
			t.Fatalf("the real go tool is required: %v", err)
		}
		sb := newMakeSandbox(t)
		write := func(rel, body string) {
			t.Helper()
			p := filepath.Join(sb.dir, rel)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatalf("mkdir for %s: %v", rel, err)
			}
			if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
				t.Fatalf("write %s: %v", rel, err)
			}
		}
		write("go.mod", "module example.test/vetfixture\n\ngo 1.21\n")
		write("main.go", "package main\n\nimport \"fmt\"\n\nfunc main() { fmt.Println(\"ok\") }\n")
		write("nested/deep/ok.go", "package deep\n\n// Name returns a fixed name.\nfunc Name() string { return \"deep\" }\n")

		// The real toolchain, offline, with the caller's build cache. The
		// make variables of an outer `make` are dropped.
		var env []string
		for _, kv := range os.Environ() {
			k := kv[:strings.IndexByte(kv+"=", '=')]
			switch k {
			case "MAKEFLAGS", "MFLAGS", "MAKELEVEL", "MAKEOVERRIDES", "GOFLAGS", "GOWORK", "GOPROXY", "GOTOOLCHAIN":
				continue
			}
			env = append(env, kv)
		}
		env = append(env, "GOFLAGS=-mod=mod", "GOWORK=off", "GOPROXY=off", "GOTOOLCHAIN=local")

		// Control: the same module with no finding passes. Without it a
		// broken toolchain would look like a detected finding.
		clean := sb.exec("vet", env)
		if clean.exit != 0 {
			t.Fatalf("control: make vet on the clean module exit = %d, want 0\nstdout:\n%s\nstderr:\n%s",
				clean.exit, clean.stdout, clean.stderr)
		}

		// A Printf verb that does not fit its argument: a vet finding that
		// compiles. It sits two directories down, so only `./...` reaches it.
		write("nested/deep/bad.go",
			"package deep\n\nimport \"fmt\"\n\n// Bad formats a string with an integer verb.\nfunc Bad() string { return fmt.Sprintf(\"%d\", \"text\") }\n")
		res := sb.exec("vet", env)
		if res.exit != makeFailure {
			t.Fatalf("make vet with a finding exit = %d, want %d\nstdout:\n%s\nstderr:\n%s",
				res.exit, makeFailure, res.stdout, res.stderr)
		}
		all := res.stdout + res.stderr
		if !strings.Contains(all, "nested/deep/bad.go") {
			t.Errorf("output does not name the file with the finding (nested/deep/bad.go):\n%s", all)
		}
		if !strings.Contains(all, "%d") || !strings.Contains(all, "string") {
			t.Errorf("output does not carry go vet's printf diagnostic:\n%s", all)
		}
	})
}

// @ac AC-02
// AC-02: `make lint` runs `golangci-lint run`, and the tracked lint config
// enables the required linters.
func TestCIGates_LintTargetAndLinters(t *testing.T) {
	t.Run("release-ci-gates/AC-02", func(t *testing.T) {
		sb := newMakeSandbox(t)
		sb.standIn("go", "golangci-lint")
		res := sb.run("lint", "", 0)
		if res.exit != 0 {
			t.Fatalf("make lint exit = %d, want 0\nstdout:\n%s\nstderr:\n%s", res.exit, res.stdout, res.stderr)
		}
		if got, want := sb.ran(false), []string{"golangci-lint run"}; !sameLines(got, want) {
			t.Errorf("make lint ran %q, want %q", got, want)
		}
		if got := sb.cwds(); len(got) != 1 || got[0] != sb.dir {
			t.Errorf("golangci-lint ran in %q, want only the module root %q", got, sb.dir)
		}

		// The config governs which linters `golangci-lint run` applies. It
		// is parsed, so a linter named only in a comment does not count.
		var cfg struct {
			Linters struct {
				DisableAll bool     `yaml:"disable-all"`
				Enable     []string `yaml:"enable"`
			} `yaml:"linters"`
		}
		if err := yaml.Unmarshal([]byte(readAppFile(t, ".golangci.yml")), &cfg); err != nil {
			t.Fatalf("parse .golangci.yml: %v", err)
		}
		enabled := map[string]bool{}
		for _, l := range cfg.Linters.Enable {
			enabled[l] = true
		}
		for _, l := range []string{
			"staticcheck", "gosec", "govet", "errcheck",
			"unused", "ineffassign", "revive", "forbidigo",
		} {
			if !enabled[l] {
				t.Errorf(".golangci.yml linters.enable lacks %q", l)
			}
		}
	})
}

// @ac AC-03
// AC-03: with govulncheck absent, `make vuln` installs it and then runs it.
func TestCIGates_VulnTarget(t *testing.T) {
	t.Run("release-ci-gates/AC-03", func(t *testing.T) {
		sb := newMakeSandbox(t)
		sb.standIn("go") // no govulncheck on PATH
		if _, err := os.Stat(filepath.Join(sb.bin, "govulncheck")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("precondition: govulncheck must be absent, stat err = %v", err)
		}
		res := sb.run("vuln", "", 0)
		if res.exit != 0 {
			t.Fatalf("make vuln exit = %d, want 0\nstdout:\n%s\nstderr:\n%s", res.exit, res.stdout, res.stderr)
		}
		want := []string{
			"go install golang.org/x/vuln/cmd/govulncheck@latest",
			"govulncheck ./...",
		}
		if got := sb.ran(true); !sameLines(got, want) {
			t.Errorf("make vuln ran %q, want %q", got, want)
		}
	})
}

// @ac AC-56
// AC-56: `make vuln` fails when govulncheck reports a finding.
func TestCIGates_VulnTargetFailsOnAFinding(t *testing.T) {
	t.Run("release-ci-gates/AC-56", func(t *testing.T) {
		sb := newMakeSandbox(t)
		sb.standIn("go", "govulncheck")
		// govulncheck exits 3 when it finds a reachable vulnerability.
		res := sb.run("vuln", "govulncheck ./...", 3)
		if res.exit != makeFailure {
			t.Fatalf("make vuln exit = %d, want %d\nstdout:\n%s\nstderr:\n%s",
				res.exit, makeFailure, res.stdout, res.stderr)
		}
		if got, want := sb.ran(true), []string{"govulncheck ./..."}; !sameLines(got, want) {
			t.Errorf("make vuln ran %q, want %q (an installed govulncheck is not reinstalled)", got, want)
		}
	})
}

// @ac AC-04
// AC-04: `make test-race` runs the suite with the race detector.
func TestCIGates_TestRaceTarget(t *testing.T) {
	t.Run("release-ci-gates/AC-04", func(t *testing.T) {
		sb := newMakeSandbox(t)
		sb.standIn("go")
		res := sb.run("test-race", "", 0)
		if res.exit != 0 {
			t.Fatalf("make test-race exit = %d, want 0\nstdout:\n%s\nstderr:\n%s", res.exit, res.stdout, res.stderr)
		}
		if got, want := sb.ran(true), []string{"go test -tags=openwatch_adapter_fixture -race -p 1 ./..."}; !sameLines(got, want) {
			t.Errorf("make test-race ran %q, want %q", got, want)
		}
	})
}

// @ac AC-57
// AC-57: `make test-race` fails when the race-detector run fails.
func TestCIGates_TestRaceTargetFailsWhenTheRunFails(t *testing.T) {
	t.Run("release-ci-gates/AC-57", func(t *testing.T) {
		sb := newMakeSandbox(t)
		sb.standIn("go")
		// go test exits 1 for a failed test and for a detected data race.
		res := sb.run("test-race", "go test -tags=openwatch_adapter_fixture -race -p 1 ./...", 1)
		if res.exit != makeFailure {
			t.Fatalf("make test-race exit = %d, want %d\nstdout:\n%s\nstderr:\n%s",
				res.exit, makeFailure, res.stdout, res.stderr)
		}
		// The failure must come from the gate command. A prerequisite that
		// fails first also exits 2, and would pass a status-only check.
		if got, want := sb.ran(true), []string{"go test -tags=openwatch_adapter_fixture -race -p 1 ./..."}; !sameLines(got, want) {
			t.Errorf("make test-race ran %q, want %q", got, want)
		}
	})
}

// @ac AC-05
// AC-05: `make check` runs vet, lint, vuln and test-race in that order.
func TestCIGates_CheckChainsAllGates(t *testing.T) {
	t.Run("release-ci-gates/AC-05", func(t *testing.T) {
		sb := newMakeSandbox(t)
		sb.standIn("go", "golangci-lint", "govulncheck")
		res := sb.run("check", "", 0)
		if res.exit != 0 {
			t.Fatalf("make check exit = %d, want 0\nstdout:\n%s\nstderr:\n%s", res.exit, res.stdout, res.stderr)
		}
		if got := sb.ran(false); !sameLines(got, gateCommands) {
			t.Errorf("make check ran %q, want %q", got, gateCommands)
		}
		lines := strings.Split(strings.TrimRight(res.stdout, "\n"), "\n")
		if last := lines[len(lines)-1]; last != "make check: all gates passed" {
			t.Errorf("last line of make check = %q, want %q", last, "make check: all gates passed")
		}
	})
}

// @ac AC-58
// AC-58: the first failing gate ends `make check`; no later gate runs.
func TestCIGates_CheckStopsAtTheFirstFailure(t *testing.T) {
	t.Run("release-ci-gates/AC-58", func(t *testing.T) {
		sb := newMakeSandbox(t)
		// Every position is driven. The criterion's own example is the
		// second gate, lint.
		for i, failing := range gateCommands {
			sb.reset()
			sb.standIn("go", "golangci-lint", "govulncheck")
			res := sb.run("check", failing, 1)
			if res.exit != makeFailure {
				t.Errorf("%q failing: make check exit = %d, want %d", failing, res.exit, makeFailure)
			}
			if got, want := sb.ran(false), gateCommands[:i+1]; !sameLines(got, want) {
				t.Errorf("%q failing: make check ran %q, want %q", failing, got, want)
			}
			if strings.Contains(res.stdout, "all gates passed") {
				t.Errorf("%q failing: make check still printed that all gates passed", failing)
			}
		}
	})
}

// @ac AC-06
// AC-06: `make help` lists every gate target with a description.
func TestCIGates_HelpListsGates(t *testing.T) {
	t.Run("release-ci-gates/AC-06", func(t *testing.T) {
		sb := newMakeSandbox(t)
		res := sb.run("help", "", 0)
		if res.exit != 0 {
			t.Fatalf("make help exit = %d, want 0\nstderr:\n%s", res.exit, res.stderr)
		}
		for _, g := range []string{"vet", "lint", "vuln", "test-race", "check"} {
			// Two spaces, the target name, then at least one word of
			// description on the same line.
			line := regexp.MustCompile(`(?m)^  ` + regexp.QuoteMeta(g) + ` +\S.*$`)
			if !line.MatchString(res.stdout) {
				t.Errorf("make help prints no line for gate %q with a description:\n%s", g, res.stdout)
			}
		}
		if got := sb.ran(true); len(got) != 0 {
			t.Errorf("make help ran gate commands %q, want none", got)
		}
	})
}
