// @spec release-ci-gates
//
// The Go CI test jobs and the required check that reads them (AC-09, AC-61 to
// AC-66), and the strict local runner's verdicts (AC-37, AC-67 to AC-72).
//
// The two hosted go test steps are executed, not read. Each step's script
// comes out of go-ci.yml and runs under the shell GitHub uses for it, with a
// recording stand-in for `go`. The scripts write to fixed paths under /tmp,
// and the hosted job that runs this test writes its own results to those
// same paths. So every "/tmp/" in a script is pointed at a private folder
// before the script runs. Nothing else in the script is changed.

package packaging_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const (
	othersStepName = "go test (race + json), every package except internal/server"
	serverStepName = "go test (race + json), internal/server"
	serverPackage  = "github.com/Hanalyx/openwatch/internal/server"
)

// goStandIn stands in for `go` inside a hosted test step. It records each
// call, answers the two `go list` forms the steps use, and ends `go test`
// with the status the case asks for after writing one line of output.
const goStandIn = `#!/bin/sh
printf '%s\n' "$*" >> "$STUB_LOG"
if [ "$1" = list ] && [ "$2" = -m ]; then
  echo "$STUB_KENSA"
  exit 0
fi
if [ "$1" = list ]; then
  cat "$STUB_PACKAGES"
  exit 0
fi
if [ "$1" = test ]; then
  printf '%s|%s\n' "${OPENWATCH_PACKAGING_BUILD-unset}" "${OPENWATCH_TEST_DSN-unset}" >> "$STUB_LOG.env"
  echo '{"Action":"start","Package":"stand-in"}'
  exit "${STUB_TEST_EXIT:-0}"
fi
exit 0
`

// reportStandIn stands in for scripts/go-test-report.sh.
const reportStandIn = `#!/bin/sh
printf '%s\n' "$*" >> "$STUB_REPORT"
`

type stepRun struct {
	exit    int
	out     string
	goCalls []string // one line per `go` call: its arguments
	reports []string // one line per report call: its arguments
	testEnv []string // per `go test` call: OPENWATCH_PACKAGING_BUILD|OPENWATCH_TEST_DSN, "unset" if absent
	tmp     string   // the folder that stands in for /tmp
}

func (r stepRun) file(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(r.tmp, name))
	if err != nil {
		return ""
	}
	return string(raw)
}

func linesOf(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
}

// hostedStep returns the named step of a job in go-ci.yml.
func hostedStep(t *testing.T, wf shapeWorkflow, job, name string) shapeStep {
	t.Helper()
	for _, s := range wf.Jobs[job].Steps {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("job %s has no step named %q", job, name)
	return shapeStep{}
}

// runHostedTestStep runs one hosted go test step. packages is what
// `go list ./...` prints; testExit is how `go test` ends.
func runHostedTestStep(t *testing.T, script string, packages []string, testExit string) stepRun {
	t.Helper()
	return runHostedTestStepWith(t, script, packages, testExit, nil)
}

// runHostedTestStepWith is runHostedTestStep with extra environment, as a
// job-level env block would set it.
func runHostedTestStepWith(t *testing.T, script string, packages []string, testExit string, extra []string) stepRun {
	t.Helper()
	haveTool(t, "bash")
	dir := t.TempDir()
	if strings.HasPrefix(dir, appDir(t)+string(filepath.Separator)) {
		t.Fatalf("the sandbox %s is inside the repository", dir)
	}
	bin, tmp := filepath.Join(dir, "bin"), filepath.Join(dir, "tmp")
	for _, d := range []string{bin, tmp, filepath.Join(dir, "scripts")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path, body string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(bin, "go"), goStandIn, 0o755)
	write(filepath.Join(dir, "scripts", "go-test-report.sh"), reportStandIn, 0o755)
	pkgs := filepath.Join(dir, "packages")
	write(pkgs, strings.Join(packages, "\n")+"\n", 0o644)
	log, report := filepath.Join(dir, "go.log"), filepath.Join(dir, "report.log")

	if !strings.Contains(script, "/tmp/") {
		t.Fatal("the step no longer writes under /tmp/; this harness would run it unchanged")
	}
	// Both test jobs set `shell: bash`, which GitHub runs with these flags.
	cmd := exec.Command("bash", "--noprofile", "--norc", "-eo", "pipefail", "-c",
		strings.ReplaceAll(script, "/tmp/", tmp+"/"))
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"STUB_LOG="+log, "STUB_REPORT="+report, "STUB_PACKAGES="+pkgs,
		"STUB_KENSA="+filepath.Join(dir, "kensa"), "STUB_TEST_EXIT="+testExit)
	cmd.Env = append(cmd.Env, extra...)
	out, err := cmd.CombinedOutput()
	res := stepRun{out: string(out), tmp: tmp}
	if err != nil {
		exit, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("run the step: %v\n%s", err, out)
		}
		res.exit = exit.ExitCode()
	}
	res.goCalls = linesOf(t, log)
	res.reports = linesOf(t, report)
	res.testEnv = linesOf(t, log+".env")
	return res
}

// The package list the stand-in `go list ./...` prints.
var hostedPackages = []string{
	"github.com/Hanalyx/openwatch/cmd/openwatch",
	serverPackage,
	"github.com/Hanalyx/openwatch/packaging/tests",
}

const (
	kensaListCall  = "list -m -f {{.Dir}} github.com/Hanalyx/kensa"
	othersTestCall = "test -tags=openwatch_adapter_fixture -race -json -timeout 900s -p 4 " +
		"github.com/Hanalyx/openwatch/cmd/openwatch github.com/Hanalyx/openwatch/packaging/tests"
	serverTestCall = "test -tags=openwatch_adapter_fixture -race -json -timeout 1800s ./internal/server/"
	standInOutput  = `{"Action":"start","Package":"stand-in"}` + "\n"
)

// @ac AC-09
// AC-09: vet, lint, vuln and the Specter gate each run as a step of their
// own, in that order, before the race tests. The required check's job then
// ingests the results and runs specter sync.
func TestCIGates_GatesRunAsSeparateStepsInOrder(t *testing.T) {
	t.Run("release-ci-gates/AC-09", func(t *testing.T) {
		wf := readGoCIShape(t)
		order := func(job string, want []string) {
			t.Helper()
			var got []string
			for _, s := range wf.Jobs[job].Steps {
				code := codeLines(s.Run)
				if len(code) == 1 && contains(want, strings.TrimSpace(code[0])) {
					got = append(got, strings.TrimSpace(code[0]))
				}
				if s.Name == othersStepName {
					got = append(got, s.Name)
				}
			}
			if !sameLines(got, want) {
				t.Errorf("job %s runs, as steps of their own and in this order:\n  got  %q\n  want %q", job, got, want)
			}
		}
		order("checks", []string{"make vet", "make lint", "make vuln",
			"python3 -S scripts/specter-gate.py", othersStepName})
		order("gates", []string{
			"specter ingest --go-test /tmp/go-test.json --go-test /tmp/go-test-server.json --junit /tmp/vitest-junit.xml",
			"specter sync --tests '**/*'",
		})
	})
}

// @ac AC-61
// AC-61: when the tests pass, each hosted go test step exits 0, runs go test
// under the race detector with JSON output and its own time limit, and
// leaves its result stream. Between them the two steps test every package
// once: internal/server alone in one job, every other package in the other.
func TestCIGates_HostedTestStepsPass(t *testing.T) {
	t.Run("release-ci-gates/AC-61", func(t *testing.T) {
		wf := readGoCIShape(t)

		others := runHostedTestStep(t, hostedStep(t, wf, "checks", othersStepName).Run, hostedPackages, "0")
		if others.exit != 0 {
			t.Errorf("checks step: exit %d, want 0\n%s", others.exit, others.out)
		}
		if want := []string{kensaListCall, "list ./...", othersTestCall}; !sameLines(others.goCalls, want) {
			t.Errorf("checks step: go calls\n  got  %q\n  want %q", others.goCalls, want)
		}
		if got := others.file(t, "go-test.json"); got != standInOutput {
			t.Errorf("checks step: go-test.json = %q, want the output of go test", got)
		}
		if got, want := others.file(t, "go-packages.txt"), strings.Join(hostedPackages, "\n")+"\n"; got != want {
			t.Errorf("checks step: go-packages.txt = %q, want every package: %q", got, want)
		}
		if len(others.reports) != 0 {
			t.Errorf("checks step: the failure report ran on a passing run: %q", others.reports)
		}

		server := runHostedTestStep(t, hostedStep(t, wf, "server-tests", serverStepName).Run, hostedPackages, "0")
		if server.exit != 0 {
			t.Errorf("server-tests step: exit %d, want 0\n%s", server.exit, server.out)
		}
		if want := []string{kensaListCall, serverTestCall}; !sameLines(server.goCalls, want) {
			t.Errorf("server-tests step: go calls\n  got  %q\n  want %q", server.goCalls, want)
		}
		if got := server.file(t, "go-test-server.json"); got != standInOutput {
			t.Errorf("server-tests step: go-test-server.json = %q, want the output of go test", got)
		}
		if len(server.reports) != 0 {
			t.Errorf("server-tests step: the failure report ran on a passing run: %q", server.reports)
		}
	})
}

// @ac AC-62
// AC-62: when go test fails, the step fails, and so its job does. The result
// stream is still written, for the upload and for Specter, and the failure
// report runs once on that stream.
func TestCIGates_HostedTestStepsFailWhenTheTestsFail(t *testing.T) {
	t.Run("release-ci-gates/AC-62", func(t *testing.T) {
		wf := readGoCIShape(t)
		for _, c := range []struct {
			job, step, stream, label, testCall string
		}{
			{"checks", othersStepName, "go-test.json", "every package except internal/server", othersTestCall},
			{"server-tests", serverStepName, "go-test-server.json", "internal/server", serverTestCall},
		} {
			// 1 is a test failure. 2 is a build failure. Both must fail the step.
			for _, testExit := range []string{"1", "2"} {
				r := runHostedTestStep(t, hostedStep(t, wf, c.job, c.step).Run, hostedPackages, testExit)
				if r.exit != 1 {
					t.Errorf("%s step, go test exit %s: step exit %d, want 1\n%s", c.job, testExit, r.exit, r.out)
				}
				if !contains(r.goCalls, c.testCall) {
					t.Errorf("%s step, go test exit %s: go test did not run, so the failure is not the one under test: %q",
						c.job, testExit, r.goCalls)
				}
				if got := r.file(t, c.stream); got != standInOutput {
					t.Errorf("%s step, go test exit %s: %s = %q, want the output of the failed run", c.job, testExit, c.stream, got)
				}
				want := []string{c.label + " " + filepath.Join(r.tmp, c.stream)}
				if !sameLines(r.reports, want) {
					t.Errorf("%s step, go test exit %s: failure report calls\n  got  %q\n  want %q", c.job, testExit, r.reports, want)
				}
			}
		}
	})
}

// @ac AC-63
// AC-63: the checks step refuses to test anything when internal/server is
// not exactly one of the listed packages. Otherwise a renamed package would
// be tested in neither job.
func TestCIGates_HostedSplitMustClose(t *testing.T) {
	t.Run("release-ci-gates/AC-63", func(t *testing.T) {
		wf := readGoCIShape(t)
		renamed := []string{
			"github.com/Hanalyx/openwatch/cmd/openwatch",
			"github.com/Hanalyx/openwatch/internal/httpserver",
			"github.com/Hanalyx/openwatch/packaging/tests",
		}
		r := runHostedTestStep(t, hostedStep(t, wf, "checks", othersStepName).Run, renamed, "0")
		if r.exit != 1 {
			t.Errorf("exit %d, want 1\n%s", r.exit, r.out)
		}
		if want := []string{kensaListCall, "list ./..."}; !sameLines(r.goCalls, want) {
			t.Errorf("go calls\n  got  %q\n  want %q (no go test)", r.goCalls, want)
		}
		if !strings.Contains(r.out, "::error::package split does not close") {
			t.Errorf("the step did not say why it stopped:\n%s", r.out)
		}
	})
}

// @ac AC-64
// AC-64: each test job keeps its result stream on every outcome, the required
// check's job fetches both, and every job in that chain has a time limit of
// its own. These are settings GitHub applies, so the test reads them from the
// parsed workflow.
func TestCIGates_ResultStreamsReachTheRequiredCheck(t *testing.T) {
	t.Run("release-ci-gates/AC-64", func(t *testing.T) {
		wf := readGoCIShape(t)
		for _, id := range []string{"checks", "server-tests", "gates"} {
			if wf.Jobs[id].Timeout <= 0 {
				t.Errorf("job %s has no timeout-minutes; the platform default is 360", id)
			}
		}
		uploads := map[string][]string{
			"checks":       {"go-ci-checks-results", "/tmp/go-test.json", "/tmp/vitest-junit.xml", "/tmp/go-packages.txt"},
			"server-tests": {"go-ci-server-results", "/tmp/go-test-server.json"},
		}
		for _, id := range sortedKeys(uploads) {
			want := uploads[id]
			var up *shapeStep
			for i, s := range wf.Jobs[id].Steps {
				if strings.HasPrefix(s.Uses, "actions/upload-artifact@") {
					up = &wf.Jobs[id].Steps[i]
				}
			}
			if up == nil {
				t.Errorf("job %s uploads nothing", id)
				continue
			}
			if up.If != "always()" {
				t.Errorf("job %s: the upload runs under if %q, want always(); a failed run would lose its results", id, up.If)
			}
			if up.With["name"] != want[0] {
				t.Errorf("job %s: artifact name = %q, want %q", id, up.With["name"], want[0])
			}
			if got := strings.Fields(up.With["path"]); !sameLines(got, want[1:]) {
				t.Errorf("job %s: uploaded paths = %q, want %q", id, got, want[1:])
			}
			if up.With["if-no-files-found"] != "error" {
				t.Errorf("job %s: if-no-files-found = %q, want error", id, up.With["if-no-files-found"])
			}
		}
		var fetched []string
		for _, s := range wf.Jobs["gates"].Steps {
			if strings.HasPrefix(s.Uses, "actions/download-artifact@") && s.If == fullGate {
				if s.With["path"] != "/tmp" {
					t.Errorf("gates fetches %q into %q, want /tmp", s.With["name"], s.With["path"])
				}
				fetched = append(fetched, s.With["name"])
			}
		}
		if want := []string{"go-ci-checks-results", "go-ci-server-results"}; !sameLines(fetched, want) {
			t.Errorf("artifacts the gates job fetches on the full path = %q, want %q", fetched, want)
		}
	})
}

// verdictCase is one set of job results handed to the required check.
type verdictCase struct {
	changes, gov, checks, server, docs string
}

// runVerdict executes the required check's verdict step and returns its exit
// status.
func runVerdict(t *testing.T, c verdictCase) (int, string) {
	t.Helper()
	haveTool(t, "bash")
	gates := gatesJob(t, readGoCI(t))
	var script string
	for _, s := range gates.Steps {
		if s.Env["CHECKS"] != "" || s.Env["SERVER"] != "" {
			script = s.Run
		}
	}
	if script == "" {
		t.Fatalf("%q has no step that reads the test jobs' results", requiredCheck)
	}
	cmd := exec.Command("bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script)
	cmd.Env = append(os.Environ(), "CHANGES="+c.changes, "GO="+c.gov, "CHECKS="+c.checks,
		"SERVER="+c.server, "DOCS="+c.docs)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return 0, string(out)
	}
	exit, ok := err.(*exec.ExitError)
	if !ok {
		t.Fatalf("run the verdict step: %v\n%s", err, out)
	}
	return exit.ExitCode(), string(out)
}

// @ac AC-65
// AC-65: the required check passes for the two results a change is allowed
// to have: the full path with both test jobs succeeded, or the documentation
// path with its job succeeded.
func TestCIGates_RequiredCheckPasses(t *testing.T) {
	t.Run("release-ci-gates/AC-65", func(t *testing.T) {
		for _, c := range []verdictCase{
			{"success", "true", "success", "success", "skipped"},
			{"success", "false", "skipped", "skipped", "success"},
		} {
			if exit, out := runVerdict(t, c); exit != 0 {
				t.Errorf("%+v: the verdict step exited %d, want 0\n%s", c, exit, out)
			}
		}
	})
}

// @ac AC-66
// AC-66: the required check fails for every other combination of results.
// GitHub counts a job skipped by a failed dependency as passing, so the
// check reads each result itself.
func TestCIGates_RequiredCheckFails(t *testing.T) {
	t.Run("release-ci-gates/AC-66", func(t *testing.T) {
		for _, c := range []verdictCase{
			{"success", "true", "failure", "success", "skipped"},
			{"success", "true", "success", "failure", "skipped"},
			{"success", "true", "cancelled", "success", "skipped"},
			{"success", "true", "success", "cancelled", "skipped"},
			{"success", "true", "skipped", "success", "skipped"},
			{"success", "true", "success", "skipped", "skipped"},
			{"success", "true", "success", "success", "success"},
			{"success", "true", "success", "success", "failure"},
			{"success", "false", "success", "skipped", "success"},
			{"success", "false", "skipped", "failure", "success"},
			{"success", "false", "success", "success", "success"},
			{"success", "false", "failure", "failure", "success"},
			{"success", "false", "skipped", "skipped", "failure"},
			{"success", "false", "skipped", "skipped", "cancelled"},
			{"success", "false", "skipped", "skipped", "skipped"},
			{"success", "false", "skipped", "skipped", ""},
			{"failure", "", "skipped", "skipped", "skipped"},
			{"failure", "false", "skipped", "skipped", "success"},
			{"cancelled", "true", "success", "success", "skipped"},
			{"success", "", "skipped", "skipped", "skipped"},
			{"success", "maybe", "success", "success", "skipped"},
			// A missing or unknown path verdict with the documentation
			// path's results. No case covered this until v1.40.0: reading
			// such a verdict as "documentation" passed every other case.
			{"success", "", "skipped", "skipped", "success"},
			{"success", "maybe", "skipped", "skipped", "success"},
		} {
			if exit, out := runVerdict(t, c); exit != 1 {
				t.Errorf("%+v: the verdict step exited %d, want 1\n%s", c, exit, out)
			}
		}
	})
}

// strictVerdictCases runs the named cases of scripts/test_ci_strict.py, which
// drive scripts/ci-strict.py with a fake machine. A case that is missing,
// skipped or failing fails the criterion.
func strictVerdictCases(t *testing.T, class string, names ...string) {
	t.Helper()
	for _, name := range names {
		if !strictCase(t, class, name) {
			t.Errorf("%s.%s did not pass", class, name)
		}
	}
}

// strictExitCode checks the number behind one of the runner's exit names.
// The runner's own cases compare against the names, so they all still pass
// when a number changes. Callers of the script read the number.
func strictExitCode(t *testing.T, name string, want int) {
	t.Helper()
	haveTool(t, "python3")
	const read = `import importlib.util, sys
spec = importlib.util.spec_from_file_location("cs", "scripts/ci-strict.py")
cs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cs)
print(getattr(cs, sys.argv[1]))`
	cmd := exec.Command("python3", "-S", "-c", read, name)
	cmd.Dir = appDir(t)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("read %s from scripts/ci-strict.py: %v\n%s", name, err, out)
	}
	if got := strings.TrimSpace(string(out)); got != strconv.Itoa(want) {
		t.Errorf("scripts/ci-strict.py %s = %s, want %d", name, got, want)
	}
}

// @ac AC-37
// AC-37: a complete run exits 0, and the only tests it may leave unrun are
// the ones hosted CI skips too, each named by a t.Skip literal in the tests.
func TestCIGates_StrictLocalCIComplete(t *testing.T) {
	t.Run("release-ci-gates/AC-37", func(t *testing.T) {
		strictExitCode(t, "EXIT_COMPLETE", 0)
		strictVerdictCases(t, "Verdicts", "test_a_complete_run_exits_0_and_only_hosted_skips_are_allowed")
		strictVerdictCases(t, "Wiring", "test_hosted_skips_are_still_literals_in_the_tests")
	})
}

// @ac AC-67
// AC-67: a failed gate or a failed test exits 1, also when go test itself
// exited 0. Coverage is not evaluated over the results of a failed test run.
func TestCIGates_StrictLocalCIFailed(t *testing.T) {
	t.Run("release-ci-gates/AC-67", func(t *testing.T) {
		strictExitCode(t, "EXIT_FAILED", 1)
		strictVerdictCases(t, "Verdicts",
			"test_a_failing_gate_or_test_exits_1",
			"test_a_failed_test_in_the_stream_fails_even_if_go_test_exited_0",
			"test_coverage_is_not_evaluated_over_incomplete_tests")
	})
}

// @ac AC-68
// AC-68: a missing prerequisite that was not accepted exits 3 before any
// gate runs, and every missing prerequisite is reported at once.
func TestCIGates_StrictLocalCIStopsAtPreflight(t *testing.T) {
	t.Run("release-ci-gates/AC-68", func(t *testing.T) {
		strictExitCode(t, "EXIT_INCOMPLETE", 3)
		strictVerdictCases(t, "Verdicts",
			"test_unaccepted_missing_prerequisites_stop_before_any_work",
			"test_a_container_runtime_is_a_prerequisite",
			"test_node_modules_drift_ignores_only_absent_optional_packages")
	})
}

// @ac AC-69
// AC-69: a run in which something required did not run exits 3, never 0: a
// test skipped for a reason hosted CI does not share, or a gap accepted by
// name.
func TestCIGates_StrictLocalCIIncomplete(t *testing.T) {
	t.Run("release-ci-gates/AC-69", func(t *testing.T) {
		strictExitCode(t, "EXIT_INCOMPLETE", 3)
		strictVerdictCases(t, "Verdicts",
			"test_a_skip_hosted_ci_does_not_make_is_incomplete",
			"test_an_accepted_gap_still_exits_3_and_is_recorded")
	})
}

// @ac AC-70
// AC-70: the local Go tests run hosted CI's split one part after the other:
// internal/server alone, then every other package with -p 1. Both parts pass
// -tags=openwatch_adapter_fixture without GOFLAGS, route to their own stream
// and propagate a failed part (scripts/test_adapter_ci.py). Hosted CI sets
// the test opt-ins on the step that runs every package but internal/server,
// packaging/tests/evidencekey among them; its internal/server job sets none,
// and no internal/server file reads them, so the local runner setting them
// for both parts runs the same tests.
func TestCIGates_StrictLocalCIRunsTheSplitInTurn(t *testing.T) {
	t.Run("release-ci-gates/AC-70", func(t *testing.T) {
		strictVerdictCases(t, "Verdicts", "test_local_go_tests_run_one_phase_at_a_time_with_p_1")
		cmd := exec.Command("python3", "-S", filepath.Join("scripts", "test_adapter_ci.py"))
		cmd.Dir = appDir(t)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("adapter CI selection, routing and accounting: %v\n%s", err, out)
		}

		optIns := []string{"OPENWATCH_PACKAGING_BUILD", "OPENWATCH_SSH_CONTAINER_TESTS", "OPENWATCH_CONTAINER_TESTS"}
		w := readWorkflow(t, "go-ci.yml")
		step := func(job, name string) ghStep {
			t.Helper()
			for _, s := range w.Jobs[job].Steps {
				if s.Name == name {
					return s
				}
			}
			t.Fatalf("go-ci.yml job %s has no step %q", job, name)
			return ghStep{}
		}
		others := step("checks", "go test (race + json), every package except internal/server")
		for _, o := range optIns {
			if others.Env[o] != "1" {
				t.Errorf("hosted step for every package but internal/server: %s = %q, want \"1\"", o, others.Env[o])
			}
		}
		server := step("server-tests", "go test (race + json), internal/server")
		for _, o := range optIns {
			if _, set := server.Env[o]; set {
				t.Errorf("hosted internal/server step sets %s; AC-70 says only the other step does", o)
			}
			if _, set := w.Jobs["server-tests"].Env[o]; set {
				t.Errorf("hosted internal/server job sets %s; AC-70 says only the other step does", o)
			}
		}
		files, err := filepath.Glob(filepath.Join(appDir(t), "internal", "server", "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("list internal/server: %v", err)
		}
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			for _, o := range optIns {
				if strings.Contains(string(b), o) {
					t.Errorf("%s reads %s; the local runner sets it for internal/server but hosted CI does not", filepath.Base(f), o)
				}
			}
		}
	})
}

// @ac AC-71
// AC-71: the output of a complete run does not claim that a push is safe,
// and neither does the text of the script or the Makefile. The guides are
// AC-135.
func TestCIGates_StrictLocalCINeverSaysSafeToPush(t *testing.T) {
	t.Run("release-ci-gates/AC-71", func(t *testing.T) {
		strictVerdictCases(t, "Verdicts", "test_the_output_never_claims_safe_to_push")
	})
}

// @ac AC-72
// AC-72: a name given to --allow-not-run that is no gate and no prerequisite
// is refused with exit 4. A typo cannot accept a gap by accident.
func TestCIGates_StrictLocalCIRefusesUnknownGapNames(t *testing.T) {
	t.Run("release-ci-gates/AC-72", func(t *testing.T) {
		strictExitCode(t, "EXIT_REFUSED", 4)
		strictVerdictCases(t, "Wiring", "test_unknown_allow_names_are_refused")
	})
}
