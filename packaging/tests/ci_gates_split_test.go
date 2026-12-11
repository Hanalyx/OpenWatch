// @spec release-ci-gates

package packaging_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The parts of a GitHub Actions workflow this criterion reads. The YAML is
// parsed, not grepped, so a key that moves to another job is seen as moved.
type ciWorkflow struct {
	Jobs map[string]ciJob `yaml:"jobs"`
}

type ciJob struct {
	Name     string            `yaml:"name"`
	Needs    yaml.Node         `yaml:"needs"`
	If       string            `yaml:"if"`
	Outputs  map[string]string `yaml:"outputs"`
	Services map[string]any    `yaml:"services"`
	Continue any               `yaml:"continue-on-error"`
	Steps    []ciStep          `yaml:"steps"`
}

type ciStep struct {
	ID       string            `yaml:"id"`
	Name     string            `yaml:"name"`
	If       string            `yaml:"if"`
	Run      string            `yaml:"run"`
	Env      map[string]string `yaml:"env"`
	Uses     string            `yaml:"uses"`
	With     map[string]string `yaml:"with"`
	Continue any               `yaml:"continue-on-error"`
}

func (j ciJob) needs() []string {
	switch j.Needs.Kind {
	case yaml.ScalarNode:
		return []string{j.Needs.Value}
	case yaml.SequenceNode:
		var out []string
		for _, n := range j.Needs.Content {
			out = append(out, n.Value)
		}
		return out
	}
	return nil
}

func (j ciJob) script() string {
	var b strings.Builder
	for _, s := range j.Steps {
		b.WriteString(s.Run)
		b.WriteString("\n")
	}
	return b.String()
}

const requiredCheck = "Quality + security gates"

// @ac AC-25
// AC-25: internal/server's race tests run in their own job, at the same time
// as every other package's, and the required check is an aggregate that
// cannot pass while either test job failed, was canceled, or was skipped on
// a Go change.
func TestCIGates_ServerTestsRunInParallelBehindAnAggregateCheck(t *testing.T) {
	t.Run("release-ci-gates/AC-25", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(appDir(t), ".github/workflows/go-ci.yml"))
		if err != nil {
			t.Fatalf("read go-ci.yml: %v", err)
		}
		var wf ciWorkflow
		if err := yaml.Unmarshal(raw, &wf); err != nil {
			t.Fatalf("parse go-ci.yml: %v", err)
		}

		// Exactly one job carries the required check's name.
		gatesID := ""
		for id, j := range wf.Jobs {
			if j.Name == requiredCheck {
				if gatesID != "" {
					t.Fatalf("jobs %q and %q are both named %q", gatesID, id, requiredCheck)
				}
				gatesID = id
			}
		}
		if gatesID == "" {
			t.Fatalf("no job is named %q; branch protection requires that check", requiredCheck)
		}
		gates := wf.Jobs[gatesID]

		// Path detection happens once, in a job whose output the others read.
		changes, ok := wf.Jobs["changes"]
		if !ok {
			t.Fatal("no `changes` job computes the Go-relevant path verdict")
		}
		if changes.Outputs["go"] != "${{ steps.paths.outputs.go }}" {
			t.Errorf("changes job output go = %q, want it bound to the paths step", changes.Outputs["go"])
		}
		hasPaths := false
		for _, s := range changes.Steps {
			if s.ID == "paths" {
				hasPaths = true
			}
		}
		if !hasPaths {
			t.Error("changes job has no step with id: paths")
		}

		// The two test jobs: both depend on the verdict, both have their own
		// database, and together they test every package exactly once.
		goGate := "needs.changes.outputs.go == 'true'"
		serverRun := regexp.MustCompile(`go test -tags=openwatch_adapter_fixture -race -json -timeout \d+s \./internal/server/`)
		var serverJob, othersJob string
		for id, j := range wf.Jobs {
			sc := j.script()
			if serverRun.MatchString(sc) {
				if serverJob != "" {
					t.Errorf("internal/server is tested in both %q and %q", serverJob, id)
				}
				serverJob = id
			}
			if strings.Contains(sc, "grep -v '^github.com/Hanalyx/openwatch/internal/server$'") {
				if othersJob != "" {
					t.Errorf("the every-other-package run appears in both %q and %q", othersJob, id)
				}
				othersJob = id
			}
		}
		if serverJob == "" || othersJob == "" {
			t.Fatalf("test jobs not found: internal/server in %q, every other package in %q", serverJob, othersJob)
		}
		if serverJob == othersJob {
			t.Fatalf("internal/server and every other package both run in job %q; they must run in parallel jobs", serverJob)
		}
		for _, id := range []string{serverJob, othersJob} {
			j := wf.Jobs[id]
			if j.If != goGate {
				t.Errorf("job %q runs under if %q, want %q", id, j.If, goGate)
			}
			if !contains(j.needs(), "changes") {
				t.Errorf("job %q does not need changes", id)
			}
			if _, ok := j.Services["postgres"]; !ok {
				t.Errorf("job %q has no postgres service of its own", id)
			}
			if j.Continue != nil {
				t.Errorf("job %q sets continue-on-error; a failure must reach the required check", id)
			}
			for _, s := range j.Steps {
				if s.Continue != nil {
					t.Errorf("job %q step %q sets continue-on-error; a failing step would leave the job green", id, s.Name)
				}
			}
			if contains(j.needs(), serverJob) || contains(j.needs(), othersJob) {
				t.Errorf("job %q needs the other test job, so the two cannot run in parallel", id)
			}
		}
		if strings.Contains(wf.Jobs[serverJob].script(), "go list ./...") {
			t.Errorf("job %q enumerates every package; it must test internal/server only", serverJob)
		}

		// The documentation path's job (C-18, amended into this criterion in
		// v1.22.0): the one job gated on the opposite verdict.
		docsJob := ""
		for id, j := range wf.Jobs {
			if j.If == "needs.changes.outputs.go == 'false'" {
				if docsJob != "" {
					t.Errorf("jobs %q and %q both run on the documentation path", docsJob, id)
				}
				docsJob = id
			}
		}
		if docsJob == "" {
			t.Fatal("no job runs on the documentation path (if: needs.changes.outputs.go == 'false')")
		}

		// The aggregate: needs all four, always runs, never continues on error.
		for _, id := range []string{"changes", serverJob, othersJob, docsJob} {
			if !contains(gates.needs(), id) {
				t.Errorf("%q does not need %q", requiredCheck, id)
			}
		}
		if !strings.Contains(gates.If, "always()") {
			t.Errorf("%q runs under if %q; without always() a failed dependency skips it, and a skipped required check passes", requiredCheck, gates.If)
		}
		if gates.Continue != nil {
			t.Errorf("%q sets continue-on-error", requiredCheck)
		}
		for _, s := range gates.Steps {
			if s.Continue != nil {
				t.Errorf("%q step %q sets continue-on-error", requiredCheck, s.Name)
			}
		}

		// The verdict step: bound to every needed result.
		var verdict *ciStep
		for i, s := range gates.Steps {
			if s.Env["CHECKS"] != "" || s.Env["SERVER"] != "" {
				verdict = &gates.Steps[i]
			}
		}
		if verdict == nil {
			t.Fatalf("%q has no step that reads the test jobs' results", requiredCheck)
		}
		if verdict.Continue != nil {
			t.Error("the verdict step sets continue-on-error")
		}
		if verdict.If != "always()" {
			t.Errorf("the verdict step runs under if %q, want always(); an earlier failed step would otherwise skip it", verdict.If)
		}
		wantEnv := map[string]string{
			"CHANGES": "${{ needs.changes.result }}",
			"GO":      "${{ needs.changes.outputs.go }}",
			"CHECKS":  "${{ needs." + othersJob + ".result }}",
			"SERVER":  "${{ needs." + serverJob + ".result }}",
			"DOCS":    "${{ needs." + docsJob + ".result }}",
		}
		for k, v := range wantEnv {
			if verdict.Env[k] != v {
				t.Errorf("verdict env %s = %q, want %q", k, verdict.Env[k], v)
			}
		}

		// The verdict step's script is executed in
		// ci_gates_test_jobs_test.go (AC-65 passes, AC-66 fails).
	})
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// streamFixture is one set of result files for scripts/check-test-streams.py.
// An edit replaces a file's content; "\x00" removes the file.
const (
	streamServerPkg = "github.com/Hanalyx/openwatch/internal/server"
	streamPkgA      = "github.com/Hanalyx/openwatch/internal/a"
	streamPkgB      = "github.com/Hanalyx/openwatch/internal/b"
)

func pkgEvent(pkg, action string) string {
	return `{"Action":"` + action + `","Package":"` + pkg + `"}` + "\n"
}

func testEvent(pkg string) string {
	return `{"Action":"pass","Package":"` + pkg + `","Test":"TestX"}` + "\n"
}

var goodStreams = map[string]string{
	"packages": streamPkgA + "\n" + streamPkgB + "\n" + streamServerPkg + "\n",
	"others":   testEvent(streamPkgA) + pkgEvent(streamPkgA, "pass") + pkgEvent(streamPkgB, "skip"),
	"server":   testEvent(streamServerPkg) + pkgEvent(streamServerPkg, "pass"),
	"junit":    `<testsuites><testsuite name="s"><testcase name="c"/></testsuite></testsuites>`,
}

// runStreamCheck runs the checker on the good fixture with the edits applied
// and returns its exit status and output.
func runStreamCheck(t *testing.T, edit map[string]string) (int, string) {
	t.Helper()
	haveTool(t, "python3")
	tmp := t.TempDir()
	args := []string{"-S", filepath.Join(appDir(t), "scripts", "check-test-streams.py")}
	for _, f := range []string{"packages", "others", "server", "junit"} {
		content, edited := edit[f]
		if !edited {
			content = goodStreams[f]
		}
		path := filepath.Join(tmp, f)
		if content != "\x00" {
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		args = append(args, "--"+f, path)
	}
	out, err := exec.Command("python3", args...).CombinedOutput()
	if err == nil {
		return 0, string(out)
	}
	exit, ok := err.(*exec.ExitError)
	if !ok {
		t.Fatalf("run check-test-streams.py: %v", err)
	}
	return exit.ExitCode(), string(out)
}

// @ac AC-26
// AC-26: a complete set of result files passes the stream check, which says
// how many packages it counted.
func TestCIGates_TestStreamCheckPassesACompleteSet(t *testing.T) {
	t.Run("release-ci-gates/AC-26", func(t *testing.T) {
		exit, out := runStreamCheck(t, nil)
		if exit != 0 {
			t.Fatalf("exit %d, want 0\n%s", exit, out)
		}
		if want := "test streams complete: 3 packages, each reported exactly once; junit parses"; strings.TrimSpace(out) != want {
			t.Errorf("output %q, want %q", strings.TrimSpace(out), want)
		}
	})
}

// @ac AC-105
// AC-105: every way a result file can be lost or broken fails the stream
// check with exit 1, and the diagnostic names the problem. A package that one
// stream reports twice is named, in either stream (CP bugs/OW-OW-158).
func TestCIGates_TestStreamCheckFailsEachDefect(t *testing.T) {
	t.Run("release-ci-gates/AC-105", func(t *testing.T) {
		srv, a, b := streamServerPkg, streamPkgA, streamPkgB
		for _, c := range []struct {
			name, want string
			edit       map[string]string
		}{
			{"server stream missing", "is missing", map[string]string{"server": "\x00"}},
			{"others stream missing", "is missing", map[string]string{"others": "\x00"}},
			{"junit missing", "is missing", map[string]string{"junit": "\x00"}},
			{"package list missing", "is missing", map[string]string{"packages": "\x00"}},
			{"server stream empty", "is empty", map[string]string{"server": ""}},
			{"others stream empty", "is empty", map[string]string{"others": "\n"}},
			{"package list empty", "is empty", map[string]string{"packages": ""}},
			{"junit empty", "is empty", map[string]string{"junit": ""}},
			{"server stream malformed", "is not JSON", map[string]string{"server": "{not json\n"}},
			{"server stream truncated", "is not JSON", map[string]string{"server": testEvent(srv) + `{"Action":"pa`}},
			{"others stream not an object", "not a JSON object", map[string]string{"others": "[1]\n"}},
			{"server stream has no package result", "no package result", map[string]string{"server": testEvent(srv)}},
			{"server stream reports another package", "want only", map[string]string{"server": pkgEvent(srv, "pass") + pkgEvent(a, "pass")}},
			{"package in both streams", "packages reported by both streams: ['" + srv + "']",
				map[string]string{"others": pkgEvent(a, "pass") + pkgEvent(b, "pass") + pkgEvent(srv, "pass")}},
			{"package in neither stream", "listed packages with no result: ['" + b + "']", map[string]string{"others": pkgEvent(a, "pass")}},
			{"result for an unlisted package", "results for packages not listed: ['" + b + "']", map[string]string{"packages": a + "\n" + srv + "\n"}},
			{"server stream repeats its package", "go test stream (internal/server) reports more than one result for ['" + srv + "']",
				map[string]string{"server": pkgEvent(srv, "pass") + pkgEvent(srv, "pass")}},
			{"others stream repeats a package", "go test stream (every package but internal/server) reports more than one result for ['" + a + "']",
				map[string]string{"others": pkgEvent(a, "pass") + pkgEvent(a, "pass") + pkgEvent(b, "skip")}},
			{"others stream reports a package as passed and failed", "reports more than one result for ['" + a + "']",
				map[string]string{"others": pkgEvent(a, "pass") + pkgEvent(a, "fail") + pkgEvent(b, "skip")}},
			{"junit malformed", "does not parse", map[string]string{"junit": "<testsuites><broken"}},
			{"junit has no testcase", "no testcase", map[string]string{"junit": "<testsuites/>"}},
		} {
			exit, out := runStreamCheck(t, c.edit)
			if exit != 1 {
				t.Errorf("%s: exit %d, want 1\n%s", c.name, exit, out)
				continue
			}
			if !strings.Contains(out, c.want) {
				t.Errorf("%s: output does not say %q:\n%s", c.name, c.want, out)
			}
			if strings.Contains(out, "each reported exactly once") {
				t.Errorf("%s: a failing run still claims each package was reported exactly once:\n%s", c.name, out)
			}
		}
	})
}

// streamFlags returns every value that follows a flag in a one-line command.
func streamFlags(cmd string, flag string) []string {
	f := strings.Fields(cmd)
	var out []string
	for i := 0; i+1 < len(f); i++ {
		if f[i] == flag {
			out = append(out, f[i+1])
		}
	}
	return out
}

// @ac AC-106
// AC-106: on the full pipeline, the job behind the required check fetches
// each producing job's results by exact name, then checks the streams, then
// runs the full specter ingest over the same files. The check is bound to the
// full-pipeline ingest, not to the documentation path's later one. Neither
// step can fail without failing the job.
func TestCIGates_TestStreamsAreCheckedBeforeTheFullIngest(t *testing.T) {
	t.Run("release-ci-gates/AC-106", func(t *testing.T) {
		gates := gatesJob(t, readGoCI(t))
		fetch, check, ingest := map[string]int{}, -1, -1
		var checkCmd, ingestCmd string
		for i, s := range gates.Steps {
			if s.If != fullGate {
				continue
			}
			code := strings.Join(strings.Fields(strings.Join(codeLines(s.Run), " ")), " ")
			switch {
			case strings.HasPrefix(s.Uses, "actions/download-artifact@"):
				if s.With["pattern"] != "" || s.With["name"] == "" {
					t.Errorf("download step %q must name its artifact exactly; a pattern that matches nothing succeeds", s.Name)
				}
				fetch[s.With["name"]] = i
			case strings.HasPrefix(code, "python3 -S scripts/check-test-streams.py "):
				if check >= 0 {
					t.Errorf("two full-pipeline steps run the stream check (%d and %d)", check, i)
				}
				check, checkCmd = i, code
			case strings.HasPrefix(code, "specter ingest "):
				if ingest >= 0 {
					t.Errorf("two full-pipeline steps run specter ingest (%d and %d)", ingest, i)
				}
				ingest, ingestCmd = i, code
			}
			if (check == i || ingest == i) && s.Continue != nil {
				t.Errorf("step %q sets continue-on-error", s.Name)
			}
		}
		if check < 0 || ingest < 0 {
			t.Fatalf("on the full pipeline: stream check at step %d, specter ingest at step %d; both must exist", check, ingest)
		}
		for _, name := range []string{"go-ci-checks-results", "go-ci-server-results"} {
			i, ok := fetch[name]
			if !ok {
				t.Errorf("the full pipeline does not fetch %q by name", name)
			} else if i > check {
				t.Errorf("%q is fetched at step %d, after the stream check at step %d", name, i, check)
			}
		}
		if check > ingest {
			t.Errorf("the stream check (step %d) runs after the full specter ingest (step %d); it must come first", check, ingest)
		}
		if strings.Contains(checkCmd, "||") || strings.Contains(ingestCmd, "||") {
			t.Errorf("a step discards its failure: %q / %q", checkCmd, ingestCmd)
		}
		// The check must look at the files the ingest reads.
		checked := append(streamFlags(checkCmd, "--others"), streamFlags(checkCmd, "--server")...)
		if ingested := streamFlags(ingestCmd, "--go-test"); !sameLines(checked, ingested) {
			t.Errorf("the stream check reads go test streams %q, but the ingest reads %q", checked, ingested)
		}
		if c, i := streamFlags(checkCmd, "--junit"), streamFlags(ingestCmd, "--junit"); !sameLines(c, i) || len(c) != 1 {
			t.Errorf("the stream check reads JUnit %q, but the ingest reads %q", c, i)
		}
	})
}
