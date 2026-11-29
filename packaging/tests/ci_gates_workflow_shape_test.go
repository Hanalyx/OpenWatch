// @spec release-ci-gates
//
// The shape of .github/workflows/go-ci.yml: its triggers, its database
// service and how a failing step reaches its job (AC-07, AC-08, AC-10, AC-59,
// AC-60). The workflow is parsed as YAML, so a comment or a second block
// elsewhere in the file cannot satisfy a check. AC-59 executes the
// workflow's own path-detection script.

package packaging_test

import (
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type shapeTrigger struct {
	Branches    []string  `yaml:"branches"`
	Paths       yaml.Node `yaml:"paths"`
	PathsIgnore yaml.Node `yaml:"paths-ignore"`
}

type shapeDefaults struct {
	Run struct {
		Shell string `yaml:"shell"`
	} `yaml:"run"`
}

type shapeService struct {
	Image string            `yaml:"image"`
	Env   map[string]string `yaml:"env"`
	Ports []string          `yaml:"ports"`
}

type shapeStep struct {
	ID       string            `yaml:"id"`
	Name     string            `yaml:"name"`
	If       string            `yaml:"if"`
	Uses     string            `yaml:"uses"`
	With     map[string]string `yaml:"with"`
	Run      string            `yaml:"run"`
	Shell    string            `yaml:"shell"`
	Env      map[string]string `yaml:"env"`
	Continue yaml.Node         `yaml:"continue-on-error"`
}

type shapeJob struct {
	Name     string                  `yaml:"name"`
	Timeout  int                     `yaml:"timeout-minutes"`
	Defaults shapeDefaults           `yaml:"defaults"`
	Env      map[string]string       `yaml:"env"`
	Services map[string]shapeService `yaml:"services"`
	Continue yaml.Node               `yaml:"continue-on-error"`
	Steps    []shapeStep             `yaml:"steps"`
}

type shapeWorkflow struct {
	On       map[string]shapeTrigger `yaml:"on"`
	Defaults shapeDefaults           `yaml:"defaults"`
	Jobs     map[string]shapeJob     `yaml:"jobs"`
}

func readGoCIShape(t *testing.T) shapeWorkflow {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(appDir(t), ".github/workflows/go-ci.yml"))
	if err != nil {
		t.Fatalf("read go-ci.yml: %v", err)
	}
	var wf shapeWorkflow
	if err := yaml.Unmarshal(raw, &wf); err != nil {
		t.Fatalf("parse go-ci.yml: %v", err)
	}
	if len(wf.Jobs) == 0 || len(wf.On) == 0 {
		t.Fatalf("go-ci.yml parsed to %d jobs and %d triggers; the checks below would pass on nothing", len(wf.Jobs), len(wf.On))
	}
	return wf
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// @ac AC-07
// AC-07: neither trigger carries a path filter. A filter there would stop
// the workflow before any job ran, and the required check would be missing
// on the pull request instead of reported.
func TestCIGates_TriggersCarryNoPathFilter(t *testing.T) {
	t.Run("release-ci-gates/AC-07", func(t *testing.T) {
		wf := readGoCIShape(t)
		for _, event := range []string{"push", "pull_request"} {
			trig, ok := wf.On[event]
			if !ok {
				t.Errorf("go-ci.yml has no %s trigger", event)
				continue
			}
			var filters []string
			if !trig.Paths.IsZero() {
				filters = append(filters, "paths")
			}
			if !trig.PathsIgnore.IsZero() {
				filters = append(filters, "paths-ignore")
			}
			if len(filters) != 0 {
				t.Errorf("the %s trigger has path filter keys %v, want none: a change the filter drops "+
					"gets no %q check at all", event, filters, requiredCheck)
			}
		}
	})
}

// codeRootPaths holds one path under every root the full pipeline covers
// (AC-59). A change to any one of them alone must select the full pipeline.
var codeRootPaths = []string{
	"cmd/openwatch/main.go",
	"internal/server/server.go",
	"api/openapi.yaml",
	"frontend/src/App.tsx",
	"specs/release/ci-gates.spec.yaml",
	"configs/openwatch.yaml",
	"audit/audit.go",
	"auth/auth.go",
	"license/license.go",
	"packaging/version.env",
	"scripts/ci-strict.py",
	"release/gates.toml",
	"go.mod",
	"go.sum",
	"Makefile",
	"specter.yaml",
	"sqlc.yaml",
	".golangci.yml",
	".specter-version",
	".doc-style-version",
	"THIRD-PARTY-NOTICES.md",
	".github/workflows/go-ci.yml",
	".github/scripts/install.sh",
	".github/actions/setup/action.yml",
}

// @ac AC-59
// AC-59: a pull request that changes one file under any code root selects
// the full pipeline. The workflow's own detection script runs against a real
// repository, once per root.
//
// The script fails closed: any error also yields go=true. So a broken
// harness would pass every case. Two documentation-only control runs must
// yield go=false first, one of them under a folder whose name contains a
// code root.
func TestCIGates_EveryCodeRootSelectsTheFullPipeline(t *testing.T) {
	t.Run("release-ci-gates/AC-59", func(t *testing.T) {
		haveTool(t, "git")
		haveTool(t, "bash")
		wf := readGoCIShape(t)
		var script string
		for _, s := range wf.Jobs["changes"].Steps {
			if s.ID == "paths" {
				script = s.Run
			}
		}
		if script == "" {
			t.Fatal("the changes job has no paths step")
		}

		dir := t.TempDir()
		git := func(args ...string) string {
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
		git("init", "-q")
		git("commit", "-q", "--allow-empty", "-m", "base")

		// verdict commits a change to one path and returns what the script
		// writes for a pull request holding only that commit.
		verdict := func(path string) string {
			t.Helper()
			base := git("rev-parse", "HEAD")
			p := filepath.Join(dir, path)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte("changed "+path+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			git("add", "-A")
			git("commit", "-q", "-m", "change "+path)
			head := git("rev-parse", "HEAD")
			out := filepath.Join(t.TempDir(), "github_output")
			if err := os.WriteFile(out, nil, 0o644); err != nil {
				t.Fatal(err)
			}
			// The changes job sets no shell, so GitHub runs it as `bash -e`.
			cmd := exec.Command("bash", "-e", "-c", script)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "GITHUB_OUTPUT="+out, "EVENT=pull_request",
				"PR_BASE="+base, "PR_HEAD="+head)
			if log, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%s: the detection step failed: %v\n%s", path, err, log)
			}
			got, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}
			return strings.TrimSpace(string(got))
		}

		for _, control := range []string{"docs/guides/A.md", "docs/internal/notes.md"} {
			if got := verdict(control); got != "go=false" {
				t.Fatalf("control: a change to %s alone gave %q, want go=false. The harness cannot "+
					"tell the two paths apart, so the cases below would prove nothing.", control, got)
			}
		}
		for _, path := range codeRootPaths {
			if got := verdict(path); got != "go=true" {
				t.Errorf("a change to %s alone gave %q, want go=true: this root has left the full pipeline", path, got)
			}
		}
	})
}

// @ac AC-08
// AC-08: each job that starts a PostgreSQL service hands the tests a DSN
// for that same service: its user, password, database and published port.
// A mismatch makes every database test fail at connect, or skip.
func TestCIGates_DatabaseServiceMatchesTheTestDSN(t *testing.T) {
	t.Run("release-ci-gates/AC-08", func(t *testing.T) {
		wf := readGoCIShape(t)
		var withService, withDSN []string
		for _, id := range sortedKeys(wf.Jobs) {
			job := wf.Jobs[id]
			if _, ok := job.Services["postgres"]; ok {
				withService = append(withService, id)
			}
			if _, ok := job.Env["OPENWATCH_TEST_DSN"]; ok {
				withDSN = append(withDSN, id)
			}
			for _, step := range job.Steps {
				if v, ok := step.Env["OPENWATCH_TEST_DSN"]; ok {
					t.Errorf("job %s step %q overrides OPENWATCH_TEST_DSN with %q; the job-level value is the one checked here", id, step.Name, v)
				}
			}
		}
		want := []string{"checks", "server-tests"}
		if !sameLines(withService, want) {
			t.Errorf("jobs with a postgres service = %v, want %v", withService, want)
		}
		if !sameLines(withDSN, want) {
			t.Errorf("jobs that set OPENWATCH_TEST_DSN = %v, want %v", withDSN, want)
		}

		for _, id := range withService {
			job := wf.Jobs[id]
			svc := job.Services["postgres"]
			if svc.Image != "postgres:16-alpine" {
				t.Errorf("job %s: service image = %q, want postgres:16-alpine", id, svc.Image)
			}
			raw, ok := job.Env["OPENWATCH_TEST_DSN"]
			if !ok {
				continue // reported above
			}
			dsn, err := url.Parse(raw)
			if err != nil {
				t.Errorf("job %s: OPENWATCH_TEST_DSN does not parse: %v", id, err)
				continue
			}
			if dsn.Scheme != "postgres" {
				t.Errorf("job %s: DSN scheme = %q, want postgres", id, dsn.Scheme)
			}
			if got := dsn.User.Username(); got != "openwatch" || got != svc.Env["POSTGRES_USER"] {
				t.Errorf("job %s: DSN user = %q, service POSTGRES_USER = %q, want both openwatch", id, got, svc.Env["POSTGRES_USER"])
			}
			pass, _ := dsn.User.Password()
			if pass == "" || pass != svc.Env["POSTGRES_PASSWORD"] {
				t.Errorf("job %s: the DSN password is empty or differs from the service's POSTGRES_PASSWORD", id)
			}
			db := strings.TrimPrefix(dsn.Path, "/")
			if db != "openwatch_go_test" || db != svc.Env["POSTGRES_DB"] {
				t.Errorf("job %s: DSN database = %q, service POSTGRES_DB = %q, want both openwatch_go_test", id, db, svc.Env["POSTGRES_DB"])
			}
			if dsn.Hostname() != "127.0.0.1" {
				t.Errorf("job %s: DSN host = %q, want 127.0.0.1 (the job runs on the runner, not in a container)", id, dsn.Hostname())
			}
			// "5432:5432" publishes the container's 5432 on the runner's 5432.
			if len(svc.Ports) != 1 || svc.Ports[0] != "5432:5432" {
				t.Errorf("job %s: service ports = %v, want [5432:5432]", id, svc.Ports)
			}
			if dsn.Port() != "5432" {
				t.Errorf("job %s: DSN port = %q, want 5432, the port the service publishes", id, dsn.Port())
			}
		}
	})
}

// @ac AC-10
// AC-10: the workflow runs for a push to main and for a pull request that
// targets main. Tag pushes are AC-33.
func TestCIGates_RunsOnPushAndPullRequestToMain(t *testing.T) {
	t.Run("release-ci-gates/AC-10", func(t *testing.T) {
		wf := readGoCIShape(t)
		for _, event := range []string{"push", "pull_request"} {
			trig, ok := wf.On[event]
			if !ok {
				t.Errorf("go-ci.yml has no %s trigger", event)
				continue
			}
			if !sameLines(trig.Branches, []string{"main"}) {
				t.Errorf("on.%s.branches = %v, want [main]", event, trig.Branches)
			}
		}
	})
}

// errexitOff matches a script line that turns errexit off.
var errexitOff = regexp.MustCompile(`(?m)^\s*set\s+(\+[a-zA-Z]*e[a-zA-Z]*|\+o\s+errexit)\b`)

// swallowed matches a command whose failure is discarded.
var swallowed = regexp.MustCompile(`(?m)\|\|\s*(true|:)\s*(;|$)`)

// statusCapture is the only accepted way to end a script that turned
// errexit off around a test run: capture the status on the line after the
// command, and make a test of that variable the script's last command.
var statusCapture = regexp.MustCompile(`^([A-Z][A-Z0-9_]*)=\$\?$`)

// @ac AC-60
// AC-60: no step can fail without failing its job. GitHub runs a step with
// no shell as `bash -e` and a `shell: bash` step as `bash -eo pipefail`, so
// errexit holds unless the workflow turns it off. This test pins every way
// the workflow could do that: another shell, continue-on-error, a swallowed
// command, and `set +e`. Four steps use `set +e` to keep their result file
// when the tests fail. Each must still hand the status on.
//
// What this does not show: that GitHub applies the shell defaults named
// above. That is GitHub's documented behavior and cannot run here.
func TestCIGates_NoStepHidesAFailure(t *testing.T) {
	t.Run("release-ci-gates/AC-60", func(t *testing.T) {
		wf := readGoCIShape(t)
		if s := wf.Defaults.Run.Shell; s != "" && s != "bash" {
			t.Errorf("workflow default shell = %q, want bash or unset", s)
		}

		const vitestStep = "checks / frontend vitest (junit) for specter ingest"
		wantOff := []string{ // sorted
			vitestStep,
			"checks / go test (race + json), every package except internal/server",
			"docs-tests / go test (race + json), packaging/tests, documentation path",
			"server-tests / go test (race + json), internal/server",
		}
		var gotOff []string
		runSteps := 0
		for _, id := range sortedKeys(wf.Jobs) {
			job := wf.Jobs[id]
			if !job.Continue.IsZero() {
				t.Errorf("job %s sets continue-on-error", id)
			}
			if s := job.Defaults.Run.Shell; s != "" && s != "bash" {
				t.Errorf("job %s default shell = %q, want bash or unset", id, s)
			}
			for _, step := range job.Steps {
				label := id + " / " + step.Name
				if !step.Continue.IsZero() {
					t.Errorf("step %q sets continue-on-error", label)
				}
				if step.Run == "" {
					continue
				}
				runSteps++
				if step.Shell != "" && step.Shell != "bash" {
					t.Errorf("step %q runs under shell %q, want bash or unset", label, step.Shell)
				}
				code := strings.Join(codeLines(step.Run), "\n")
				if m := swallowed.FindString(code); m != "" {
					t.Errorf("step %q discards a failure with %q", label, m)
				}
				if !errexitOff.MatchString(code) {
					continue
				}
				gotOff = append(gotOff, label)
				if label == vitestStep {
					continue // checked below, with the step that enforces it
				}
				// The status of the test run must be the status of the step.
				lines := codeLines(step.Run)
				last := strings.TrimSpace(lines[len(lines)-1])
				var captured string
				for i, line := range lines {
					if m := statusCapture.FindStringSubmatch(strings.TrimSpace(line)); m != nil && i > 0 &&
						strings.HasPrefix(strings.TrimSpace(lines[i-1]), "go test ") {
						captured = m[1]
					}
				}
				if captured == "" {
					t.Errorf("step %q turns errexit off but does not capture the status of its go test run on the next line", label)
				} else if want := `[ "$` + captured + `" -eq 0 ]`; last != want {
					t.Errorf("step %q ends with %q, want %q: the step must fail when its test run failed", label, last, want)
				}
			}
		}
		if runSteps < 20 {
			t.Fatalf("only %d run steps were read; the workflow has more, so the parse dropped some", runSteps)
		}
		sort.Strings(gotOff)
		if !sameLines(gotOff, wantOff) {
			t.Errorf("steps that turn errexit off:\n  got  %q\n  want %q\nA new one must hand its status on, and be named in AC-60.", gotOff, wantOff)
		}

		// The vitest step defers its failure so the JUnit file still reaches
		// Specter. A later step in the same job must fail on the recorded
		// status, and must treat a missing record as a failure.
		const statusFile = "/tmp/vitest-exit"
		record, enforce := -1, -1
		var enforceScript string
		for i, step := range wf.Jobs["checks"].Steps {
			code := strings.Join(codeLines(step.Run), "\n")
			switch {
			case strings.Contains(code, `echo "$EXIT" > `+statusFile):
				record = i
			case strings.Contains(code, statusFile):
				enforce, enforceScript = i, step.Run
			}
		}
		if record < 0 {
			t.Fatalf("the vitest step no longer records its exit status in %s", statusFile)
		}
		if enforce < 0 {
			t.Fatalf("no later step in the checks job reads %s", statusFile)
		}
		if enforce <= record {
			t.Errorf("the enforcing step (index %d) does not come after the vitest step (index %d)", enforce, record)
		}
		// Run the enforcing step's own script. Only the path of the status
		// file is changed, so the run cannot touch a real /tmp/vitest-exit.
		haveTool(t, "bash")
		for _, c := range []struct {
			name     string
			recorded string // "" means the file is missing
			want     int
		}{
			{"vitest passed", "0", 0},
			{"vitest failed", "1", 1},
			{"vitest failed with another status", "3", 3},
			{"no status was recorded", "", 1},
		} {
			file := filepath.Join(t.TempDir(), "vitest-exit")
			if c.recorded != "" {
				if err := os.WriteFile(file, []byte(c.recorded+"\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command("bash", "--noprofile", "--norc", "-eo", "pipefail", "-c",
				strings.ReplaceAll(enforceScript, statusFile, file))
			out, err := cmd.CombinedOutput()
			got := 0
			if err != nil {
				exit, ok := err.(*exec.ExitError)
				if !ok {
					t.Fatalf("%s: %v", c.name, err)
				}
				got = exit.ExitCode()
			}
			if got != c.want {
				t.Errorf("%s: the enforcing step exited %d, want %d\n%s", c.name, got, c.want, out)
			}
		}
	})
}
