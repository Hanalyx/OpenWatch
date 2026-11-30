// @spec release-ci-gates

package packaging_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The documentation path of Go CI (release-ci-gates C-18, CP bugs/OW-086):
// a change outside the Go-relevant pattern runs packaging/tests, the tests
// that read documents, instead of skipping every test.

func readGoCI(t *testing.T) ciWorkflow {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(appDir(t), ".github/workflows/go-ci.yml"))
	if err != nil {
		t.Fatalf("read go-ci.yml: %v", err)
	}
	var wf ciWorkflow
	if err := yaml.Unmarshal(raw, &wf); err != nil {
		t.Fatalf("parse go-ci.yml: %v", err)
	}
	return wf
}

func gatesJob(t *testing.T, wf ciWorkflow) ciJob {
	t.Helper()
	for _, j := range wf.Jobs {
		if j.Name == requiredCheck {
			return j
		}
	}
	t.Fatalf("no job is named %q", requiredCheck)
	return ciJob{}
}

const docsGate = "needs.changes.outputs.go == 'false'"
const fullGate = "needs.changes.outputs.go == 'true'"

// pathCase is one change set handed to the "Detect Go-relevant changes" step.
type pathCase struct {
	name   string
	event  string
	change func(string)
	base   func(base, head string) string // overrides the base
	stubs  map[string]string              // command name -> script, put first on PATH
}

// detectionScript returns the run script of the changes job's paths step.
func detectionScript(t *testing.T) string {
	t.Helper()
	for _, s := range readGoCI(t).Jobs["changes"].Steps {
		if s.ID == "paths" {
			return s.Run
		}
	}
	t.Fatal("the changes job has no paths step")
	return ""
}

func pathGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func pathWrite(t *testing.T, dir, name, body string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func pathEdit(t *testing.T, names ...string) func(string) {
	return func(dir string) {
		for _, n := range names {
			pathWrite(t, dir, n, "changed "+n+"\n")
		}
	}
}

func pathMove(t *testing.T, from, to string) func(string) {
	return func(dir string) { pathGit(t, dir, "mv", from, to) }
}

func pathRemove(t *testing.T, name string) func(string) {
	return func(dir string) { pathGit(t, dir, "rm", "-q", name) }
}

// runPathCase builds a repository with a base commit and the case's change,
// runs the detection script under the given bash flags, and returns the
// lines it wrote to GITHUB_OUTPUT. A failing step is reported.
func runPathCase(t *testing.T, script string, shell []string, c pathCase) []string {
	t.Helper()
	dir := t.TempDir()
	pathGit(t, dir, "init", "-q")
	for _, f := range []string{"internal/x/x.go", "docs/guides/A.md", "README.md",
		".github/workflows/other.yml", "release/gates.toml"} {
		pathWrite(t, dir, f, "base "+f+"\n")
	}
	pathGit(t, dir, "add", "-A")
	pathGit(t, dir, "commit", "-q", "-m", "base")
	base := pathGit(t, dir, "rev-parse", "HEAD")
	if c.change != nil {
		c.change(dir)
		pathGit(t, dir, "add", "-A")
		pathGit(t, dir, "commit", "-q", "--allow-empty", "-m", "change")
	}
	head := pathGit(t, dir, "rev-parse", "HEAD")
	if c.base != nil {
		base = c.base(base, head)
	}
	out := filepath.Join(t.TempDir(), "github_output")
	if err := os.WriteFile(out, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", append(shell, "-c", script)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GITHUB_OUTPUT="+out, "EVENT="+c.event,
		"PR_BASE="+base, "PR_HEAD="+head, "PUSH_BEFORE="+base, "PUSH_AFTER="+head)
	if len(c.stubs) != 0 {
		bin := t.TempDir()
		for name, body := range c.stubs {
			if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		cmd.Env = append(cmd.Env, "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	}
	if log, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("%s (bash %v): the step failed instead of selecting a path: %v\n%s", c.name, shell, err, log)
		return nil
	}
	got, _ := os.ReadFile(out)
	return strings.Fields(string(got))
}

// GitHub runs an unconfigured step with `bash -e`, and a `shell: bash` step
// with `-eo pipefail`. The verdict must not depend on which.
var detectionShells = [][]string{{"-e"}, {"--noprofile", "--norc", "-eo", "pipefail"}}

func requireVerdict(t *testing.T, want string, cases []pathCase) {
	t.Helper()
	haveTool(t, "git")
	haveTool(t, "bash")
	script := detectionScript(t)
	for _, shell := range detectionShells {
		for _, c := range cases {
			if got := runPathCase(t, script, shell, c); len(got) != 1 || got[0] != want {
				t.Errorf("%s (bash %v): GITHUB_OUTPUT lines = %q, want exactly %s", c.name, shell, got, want)
			}
		}
	}
}

// @ac AC-28
// AC-28: path selection fails closed and sees every side of a change. Each
// named case writes exactly one line, go=true, under both shells GitHub uses.
// The match reads no pipe.
func TestCIGates_PathSelectionFailsClosed(t *testing.T) {
	t.Run("release-ci-gates/AC-28", func(t *testing.T) {
		if regexp.MustCompile(`\|\s*grep`).MatchString(detectionScript(t)) {
			t.Error("the paths step pipes into grep; under -o pipefail a SIGPIPE in the writer turns a match into a failure")
		}
		const zero = "0000000000000000000000000000000000000000"
		requireVerdict(t, "go=true", []pathCase{
			{"code change", "pull_request", pathEdit(t, "internal/x/x.go"), nil, nil},
			{"mixed code and documentation", "pull_request", pathEdit(t, "README.md", "internal/x/x.go"), nil, nil},
			{"deleted code file", "pull_request", pathRemove(t, "internal/x/x.go"), nil, nil},
			{"code file renamed into docs/", "pull_request", pathMove(t, "internal/x/x.go", "docs/x.go"), nil, nil},
			{"documentation renamed into a code path", "pull_request", pathMove(t, "docs/guides/A.md", "internal/x/A.md"), nil, nil},
			{"workflow change", "pull_request", pathEdit(t, ".github/workflows/other.yml"), nil, nil},
			{".github/scripts change", "push", pathEdit(t, ".github/scripts/install.sh"), nil, nil},
			{"release/gates.toml change", "pull_request", pathEdit(t, "release/gates.toml"), nil, nil},
			{"pull request listing no paths", "pull_request", nil, nil, nil},
			{"push listing no paths", "push", nil, nil, nil},
			{"all-zero push base", "push", pathEdit(t, "README.md"), func(string, string) string { return zero }, nil},
			{"base that does not exist", "pull_request", pathEdit(t, "README.md"),
				func(string, string) string { return "1234567890abcdef1234567890abcdef12345678" }, nil},
			{"unknown event", "workflow_dispatch", pathEdit(t, "README.md"), nil, nil},
			// A diff that fails after listing a documentation path. The
			// listed path alone would select the documentation path; the
			// failure must win.
			{"git diff fails after listing a path", "pull_request", pathEdit(t, "README.md"), nil,
				map[string]string{"git": "#!/bin/sh\necho README.md\nexit 1\n"}},
			// grep exits 2 when the match itself fails, as for a broken
			// pattern. That is neither a match nor a non-match.
			{"the path match fails", "pull_request", pathEdit(t, "README.md"), nil,
				map[string]string{"grep": "#!/bin/sh\nexit 2\n"}},
		})
	})
}

// @ac AC-108
// AC-108: a change to documentation alone selects the documentation path:
// exactly one line, go=false, for a pull request and for a push, under both
// shells.
func TestCIGates_DocumentationOnlyChangeSelectsTheDocumentationPath(t *testing.T) {
	t.Run("release-ci-gates/AC-108", func(t *testing.T) {
		requireVerdict(t, "go=false", []pathCase{
			{"documentation-only pull request", "pull_request", pathEdit(t, "README.md", "docs/guides/A.md"), nil, nil},
			{"documentation-only push", "push", pathEdit(t, "CHANGELOG.md"), nil, nil},
		})
	})
}

const (
	docsStepName = "go test (race + json), packaging/tests, documentation path"
	docsTestCall = "test -race -count=1 -json -timeout 900s ./packaging/tests/"
	docsStream   = "go-test-docs.json"
)

// docsJob returns the one job that runs packaging/tests on the documentation
// path, and its id.
func docsJob(t *testing.T, wf ciWorkflow) (string, ciJob) {
	t.Helper()
	testRun := regexp.MustCompile(`(?m)^\s*go test\b.*\./packaging/tests/.*$`)
	var id string
	for jid, j := range wf.Jobs {
		if testRun.MatchString(j.script()) && j.If == docsGate {
			if id != "" {
				t.Fatalf("jobs %q and %q both run the documentation path's tests", id, jid)
			}
			id = jid
		}
	}
	if id == "" {
		t.Fatalf("no job gated on %q runs go test on ./packaging/tests/", docsGate)
	}
	return id, wf.Jobs[id]
}

// The environment a job-level env block could set, which the step must
// clear before go test runs.
var docsHostileEnv = []string{"OPENWATCH_PACKAGING_BUILD=1", "OPENWATCH_TEST_DSN=postgres://example.invalid/x_test"}

// @ac AC-29
// AC-29: the documentation job runs the whole packaging/tests package, with
// its prerequisites, without native builds or a database. Its test step is
// run with a recording stand-in for go: when the tests pass it exits 0, runs
// exactly one go test command on ./packaging/tests/ alone, with both opt-in
// variables cleared even when the environment sets them, and writes the
// stream the upload step keeps.
func TestCIGates_DocumentationJobRunsThePackagingPackage(t *testing.T) {
	t.Run("release-ci-gates/AC-29", func(t *testing.T) {
		wf := readGoCI(t)
		id, j := docsJob(t, wf)
		if !contains(j.needs(), "changes") {
			t.Errorf("job %q does not need changes", id)
		}
		if len(j.Services) != 0 {
			t.Errorf("job %q has services %v; the documentation path runs without a database", id, j.Services)
		}
		if j.Continue != nil {
			t.Errorf("job %q sets continue-on-error", id)
		}
		stage, test, upload := -1, -1, -1
		var script string
		for i, s := range j.Steps {
			if s.Continue != nil {
				t.Errorf("job %q step %q sets continue-on-error", id, s.Name)
			}
			switch {
			case strings.Join(codeLines(s.Run), "") == "make internal/server/openapi_embed.yaml internal/server/spa/index.html":
				stage = i
			case s.Name == docsStepName:
				test, script = i, s.Run
			case strings.HasPrefix(s.Uses, "actions/upload-artifact@"):
				upload = i
				if s.If != "always()" {
					t.Errorf("upload step %q runs under if %q, want always(); a failed run would lose its stream", s.Name, s.If)
				}
				if s.With["name"] != "go-ci-docs-results" || s.With["if-no-files-found"] != "error" {
					t.Errorf("upload step %q: name=%q if-no-files-found=%q, want go-ci-docs-results and error",
						s.Name, s.With["name"], s.With["if-no-files-found"])
				}
				if got := strings.TrimSpace(s.With["path"]); got != "/tmp/"+docsStream {
					t.Errorf("upload step %q keeps %q, want /tmp/%s, the stream the test writes", s.Name, got, docsStream)
				}
			}
		}
		if test < 0 {
			t.Fatalf("job %q has no step named %q", id, docsStepName)
		}
		if stage < 0 || stage > test {
			t.Errorf("the embedded files must be staged (step %d) before the test (step %d)", stage, test)
		}
		if upload < test {
			t.Errorf("the upload (step %d) must follow the test (step %d)", upload, test)
		}

		r := runHostedTestStepWith(t, script, hostedPackages, "0", docsHostileEnv)
		if r.exit != 0 {
			t.Errorf("exit %d, want 0\n%s", r.exit, r.out)
		}
		if want := []string{kensaListCall, docsTestCall}; !sameLines(r.goCalls, want) {
			t.Errorf("go calls\n  got  %q\n  want %q", r.goCalls, want)
		}
		if want := []string{"unset|unset"}; !sameLines(r.testEnv, want) {
			t.Errorf("OPENWATCH_PACKAGING_BUILD|OPENWATCH_TEST_DSN seen by go test = %q, want %q", r.testEnv, want)
		}
		if got := r.file(t, docsStream); got != standInOutput {
			t.Errorf("%s = %q, want the output of go test", docsStream, got)
		}
		if len(r.reports) != 0 {
			t.Errorf("the failure report ran on a passing run: %q", r.reports)
		}
	})
}

// @ac AC-109
// AC-109: when go test fails on the documentation path, its step exits 1,
// so the job fails. The stream of the failed run is still written for the
// upload, and the failure report runs once on it.
func TestCIGates_DocumentationJobFailsWhenTheTestsFail(t *testing.T) {
	t.Run("release-ci-gates/AC-109", func(t *testing.T) {
		_, j := docsJob(t, readGoCI(t))
		var script string
		for _, s := range j.Steps {
			if s.Name == docsStepName {
				script = s.Run
			}
		}
		if script == "" {
			t.Fatalf("no step named %q", docsStepName)
		}
		for _, testExit := range []string{"1", "2"} {
			r := runHostedTestStepWith(t, script, hostedPackages, testExit, docsHostileEnv)
			if r.exit != 1 {
				t.Errorf("go test exit %s: step exit %d, want 1\n%s", testExit, r.exit, r.out)
			}
			if !contains(r.goCalls, docsTestCall) {
				t.Errorf("go test exit %s: go test did not run, so the failure is not the one under test: %q", testExit, r.goCalls)
			}
			if got := r.file(t, docsStream); got != standInOutput {
				t.Errorf("go test exit %s: %s = %q, want the output of the failed run", testExit, docsStream, got)
			}
			want := []string{"packaging/tests (documentation path) " + filepath.Join(r.tmp, docsStream)}
			if !sameLines(r.reports, want) {
				t.Errorf("go test exit %s: failure report calls\n  got  %q\n  want %q", testExit, r.reports, want)
			}
		}
	})
}

// permittedSkips loads PERMITTED from scripts/check-doc-stream.py by running
// it, rather than restating it here.
func permittedSkips(t *testing.T) []string {
	t.Helper()
	code := `import importlib.util,json,sys
spec=importlib.util.spec_from_file_location("m", sys.argv[1]); m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
print(json.dumps(list(m.PERMITTED)))`
	out, err := exec.Command("python3", "-S", "-c", code, filepath.Join(appDir(t), "scripts", "check-doc-stream.py")).Output()
	if err != nil {
		t.Fatalf("load PERMITTED: %v", err)
	}
	var msgs []string
	if err := json.Unmarshal(out, &msgs); err != nil {
		t.Fatalf("PERMITTED: %v\n%s", err, out)
	}
	return msgs
}

// The stream check itself (AC-30, AC-110 to AC-112) is in
// ci_gates_doc_stream_test.go.

// Specter on the documentation path (AC-31, AC-113 to AC-116) is in
// ci_gates_specter_partial_test.go.

// pythonStepRun is one run of the job's Python test step in a scratch
// directory.
type pythonStepRun struct {
	exit  int
	out   string
	calls []string // arguments of each python3 call, in order
	dir   string
}

// pythonTestStep returns the one step of the job behind the required check
// that runs scripts/test_*.py.
func pythonTestStep(t *testing.T) ciStep {
	t.Helper()
	var found []ciStep
	for _, s := range gatesJob(t, readGoCI(t)).Steps {
		if strings.Contains(strings.Join(codeLines(s.Run), "\n"), "scripts/test_*.py") {
			found = append(found, s)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d steps of %q run scripts/test_*.py, want 1", len(found), requiredCheck)
	}
	return found[0]
}

// runPythonTestStep runs the step against a scripts/ folder holding the given
// files. A stand-in for python3, first on PATH, records each call and then
// runs the real interpreter.
func runPythonTestStep(t *testing.T, files map[string]string) pythonStepRun {
	t.Helper()
	haveTool(t, "bash")
	real, err := exec.LookPath("python3")
	if err != nil {
		t.Skipf("python3 not available: %v", err)
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	for _, d := range []string{bin, filepath.Join(dir, "scripts")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, "scripts", name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	log := filepath.Join(dir, "python3.log")
	stub := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"" + log + "\"\nexec \"" + real + "\" \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "python3"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", pythonTestStep(t).Run)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	r := pythonStepRun{out: string(out), calls: linesOf(t, log), dir: dir}
	if err != nil {
		exit, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("run the Python test step: %v", err)
		}
		r.exit = exit.ExitCode()
	}
	return r
}

// markScript writes a file named ran-<name> when it runs.
func markScript(name string) string {
	return "import pathlib\npathlib.Path('ran-" + name + "').write_text('x')\n"
}

// @ac AC-32
// AC-32: the job behind the required check runs every scripts/test_*.py,
// on both paths, in one step with no condition. Run against a folder with
// two test scripts and a helper, the step runs each test script once with
// `python3 -S`, does not run the helper, and exits 0. The scripts that test
// the two documentation-path checkers exist and match the glob.
func TestCIGates_EveryPythonTestScriptRuns(t *testing.T) {
	t.Run("release-ci-gates/AC-32", func(t *testing.T) {
		step := pythonTestStep(t)
		if step.If != "" {
			t.Errorf("the Python test step runs under if %q; it must run on both paths", step.If)
		}
		if step.Continue != nil {
			t.Error("the Python test step sets continue-on-error")
		}
		r := runPythonTestStep(t, map[string]string{"test_a.py": markScript("a"), "test_b.py": markScript("b"), "helper.py": "raise SystemExit(1)\n"})
		if r.exit != 0 {
			t.Errorf("exit %d, want 0\n%s", r.exit, r.out)
		}
		if want := []string{"-S scripts/test_a.py", "-S scripts/test_b.py"}; !sameLines(r.calls, want) {
			t.Errorf("python3 calls = %q, want %q", r.calls, want)
		}
		for _, m := range []string{"ran-a", "ran-b"} {
			if _, err := os.Stat(filepath.Join(r.dir, m)); err != nil {
				t.Errorf("%s was not written: %v", m, err)
			}
		}
		if !strings.Contains(r.out, "ran 2 Python test scripts") {
			t.Errorf("output lacks %q:\n%s", "ran 2 Python test scripts", r.out)
		}
		for _, name := range []string{"test_check_doc_stream.py", "test_check_specter_partial.py"} {
			if m, _ := filepath.Match("test_*.py", name); !m {
				t.Errorf("%s does not match the glob", name)
			}
			if _, err := os.Stat(filepath.Join(appDir(t), "scripts", name)); err != nil {
				t.Errorf("%s is missing: %v", name, err)
			}
		}
	})
}

// @ac AC-117
// AC-117: the Python test step fails with exit 1 when the glob finds no
// script, and when any script fails. A failing script is named, and every
// later script still runs before the step reports.
func TestCIGates_PythonTestStepFails(t *testing.T) {
	t.Run("release-ci-gates/AC-117", func(t *testing.T) {
		r := runPythonTestStep(t, nil)
		if r.exit != 1 || !strings.Contains(r.out, "::error::no scripts/test_*.py found") {
			t.Errorf("no scripts: exit %d, want 1 with \"no scripts/test_*.py found\"\n%s", r.exit, r.out)
		}
		r = runPythonTestStep(t, map[string]string{"test_a.py": "raise SystemExit(1)\n", "test_b.py": markScript("b")})
		if r.exit != 1 {
			t.Errorf("a failing script: exit %d, want 1\n%s", r.exit, r.out)
		}
		if !strings.Contains(r.out, "::error::scripts/test_a.py failed") {
			t.Errorf("a failing script: output does not name it:\n%s", r.out)
		}
		if want := []string{"-S scripts/test_a.py", "-S scripts/test_b.py"}; !sameLines(r.calls, want) {
			t.Errorf("a failing script: python3 calls = %q, want %q; every script must run", r.calls, want)
		}
		if _, err := os.Stat(filepath.Join(r.dir, "ran-b")); err != nil {
			t.Error("a failing script: the script after it did not run")
		}
	})
}
