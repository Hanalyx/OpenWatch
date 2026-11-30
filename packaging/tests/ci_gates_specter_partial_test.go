// @spec release-ci-gates
//
// Specter on the documentation path (AC-31, AC-113 to AC-116):
// scripts/check-specter-partial.py, the ingest step that runs it, and where
// `specter sync` may run. The checker is run directly on fixtures. The
// ingest step's script is run with a stand-in for specter and the real
// checker, with every "/tmp/" pointed at a private folder.

package packaging_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const partialStream = `{"Action":"pass","Package":"` + docPkg + `","Test":"TestX/release-ci-gates/AC-01"}
{"Action":"skip","Package":"` + docPkg + `","Test":"TestY/release-ci-gates/AC-02"}
{"Action":"pass","Package":"` + docPkg + `"}
`

// runPartialCheck writes the results and stream and runs the checker. A nil
// results leaves no results file; age moves its modification time back.
func runPartialCheck(t *testing.T, results *string, age time.Duration, stream string) (int, string) {
	t.Helper()
	haveTool(t, "python3")
	dir := t.TempDir()
	resPath, streamPath := filepath.Join(dir, ".specter-results.json"), filepath.Join(dir, "go-test-docs.json")
	if stream != "" {
		if err := os.WriteFile(streamPath, []byte(stream), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	since := time.Now().Add(-time.Second)
	if results != nil {
		if err := os.WriteFile(resPath, []byte(*results), 0o600); err != nil {
			t.Fatal(err)
		}
		if age != 0 {
			old := since.Add(-age)
			if err := os.Chtimes(resPath, old, old); err != nil {
				t.Fatal(err)
			}
		}
	}
	out, err := exec.Command("python3", "-S", filepath.Join(appDir(t), "scripts", "check-specter-partial.py"),
		"--results", resPath, "--stream", streamPath,
		"--since", strconv.FormatFloat(float64(since.UnixNano())/1e9, 'f', 6, 64)).CombinedOutput()
	if err == nil {
		return 0, string(out)
	}
	exit, ok := err.(*exec.ExitError)
	if !ok {
		t.Fatalf("run check-specter-partial.py: %v", err)
	}
	return exit.ExitCode(), string(out)
}

func results(entries ...string) *string {
	s := `{"results": [` + strings.Join(entries, ", ") + `]}`
	return &s
}

func entry(ac, status string) string {
	return `{"spec_id": "release-ci-gates", "ac_id": "` + ac + `", "status": "` + status + `"}`
}

// @ac AC-31
// AC-31: fresh, well-formed results with a passed criterion, no failed one
// and only criteria the stream exercised pass, and the summary labels them
// partial.
func TestCIGates_PartialSpecterResultsPass(t *testing.T) {
	t.Run("release-ci-gates/AC-31", func(t *testing.T) {
		exit, out := runPartialCheck(t, results(entry("AC-01", "passed"), entry("AC-02", "skipped")), 0, partialStream)
		if exit != 0 {
			t.Fatalf("exit %d, want 0\n%s", exit, out)
		}
		want := "specter, PARTIAL results (documentation path): 1 criteria passed, 0 failed, 1 not run."
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	})
}

// @ac AC-113
// AC-113: results that are missing, malformed, stale, from another run,
// failed or without a pass fail the check with exit 1, and the diagnostic
// names the problem.
func TestCIGates_PartialSpecterResultsFailEachDefect(t *testing.T) {
	t.Run("release-ci-gates/AC-113", func(t *testing.T) {
		raw := func(s string) *string { return &s }
		for _, c := range []struct {
			name, want string
			results    *string
			age        time.Duration
			stream     string
		}{
			{"missing", "is missing; specter ingest wrote nothing", nil, 0, partialStream},
			{"not JSON", "is malformed", raw("{"), 0, partialStream},
			{"no results list", `is malformed: want {"results": [...]}`, raw(`{"entries": []}`), 0, partialStream},
			{"entry without ac_id", "entry 0 is malformed", raw(`{"results": [{"spec_id": "release-ci-gates", "status": "passed"}]}`), 0, partialStream},
			{"entry with an unknown status", "entry 0 is malformed", results(entry("AC-01", "pending")), 0, partialStream},
			{"modified before the ingest", "is stale: modified before this run's ingest started",
				results(entry("AC-01", "passed")), time.Hour, partialStream},
			{"a criterion the stream did not exercise", "criteria this run's stream did not exercise",
				results(entry("AC-01", "passed"), entry("AC-99", "passed")), 0, partialStream},
			{"a failed criterion", "criterion failed: release-ci-gates/AC-01", results(entry("AC-01", "failed")), 0, partialStream},
			{"no passed criterion", "no criterion passed", results(entry("AC-02", "skipped")), 0, partialStream},
			{"stream unreadable", "cannot be read", results(entry("AC-01", "passed")), 0, ""},
		} {
			exit, out := runPartialCheck(t, c.results, c.age, c.stream)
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

// specterStandIn stands in for specter in the ingest step. It records
// whether an earlier results file was still there and its arguments, then
// writes the results the case asks for.
//
// It waits a tenth of a second before writing. A file's modification time
// comes from the kernel's coarse clock, which can trail `date +%s.%N` by a
// clock tick, so a file written within a few milliseconds of the step's
// start time can carry an earlier time than it. A real ingest takes far
// longer than a tick. Without the wait, AC-114 failed in 29 of 40 runs.
const specterStandIn = `#!/bin/sh
printf '%s\n' "$*" >> "$STUB_LOG"
if [ -e .specter-results.json ]; then echo present >> "$STUB_LOG.old"; else echo absent >> "$STUB_LOG.old"; fi
sleep 0.1
if [ -n "$STUB_RESULTS" ]; then printf '%s' "$STUB_RESULTS" > .specter-results.json; fi
exit 0
`

type ingestRun struct {
	exit        int
	out         string
	calls       []string
	oldAtIngest []string
	summary     string
}

// runDocsIngest runs the documentation path's ingest step. An earlier,
// passing results file is planted first, so a step that did not remove it
// could read it.
func runDocsIngest(t *testing.T, written string) ingestRun {
	t.Helper()
	haveTool(t, "bash")
	haveTool(t, "python3")
	var script string
	for _, s := range gatesJob(t, readGoCI(t)).Steps {
		if s.If == docsGate && strings.Contains(strings.Join(codeLines(s.Run), "\n"), "specter ingest") {
			script = s.Run
		}
	}
	if script == "" || !strings.Contains(script, "/tmp/") {
		t.Fatal("no documentation-path step runs specter ingest on a stream under /tmp/")
	}
	dir := t.TempDir()
	bin, tmp := filepath.Join(dir, "bin"), filepath.Join(dir, "tmp")
	for _, d := range []string{bin, tmp, filepath.Join(dir, "scripts")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	checker, err := os.ReadFile(filepath.Join(appDir(t), "scripts", "check-specter-partial.py"))
	if err != nil {
		t.Fatal(err)
	}
	for path, body := range map[string]string{
		filepath.Join(bin, "specter"):                             specterStandIn,
		filepath.Join(dir, "scripts", "check-specter-partial.py"): string(checker),
		filepath.Join(tmp, docsStream):                            partialStream,
		filepath.Join(dir, ".specter-results.json"):               *results(entry("AC-01", "passed")),
	} {
		if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(dir, ".specter-results.json"), old, old); err != nil {
		t.Fatal(err)
	}
	log, summary := filepath.Join(dir, "specter.log"), filepath.Join(dir, "summary.md")
	cmd := exec.Command("bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", strings.ReplaceAll(script, "/tmp/", tmp+"/"))
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"STUB_LOG="+log, "STUB_RESULTS="+written, "GITHUB_STEP_SUMMARY="+summary)
	out, err := cmd.CombinedOutput()
	r := ingestRun{out: string(out), calls: linesOf(t, log), oldAtIngest: linesOf(t, log+".old")}
	if b, err := os.ReadFile(summary); err == nil {
		r.summary = string(b)
	}
	if err != nil {
		exit, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("run the ingest step: %v", err)
		}
		r.exit = exit.ExitCode()
	}
	for i, c := range r.calls {
		r.calls[i] = strings.ReplaceAll(c, tmp+"/", "/tmp/")
	}
	return r
}

// @ac AC-114
// AC-114: the documentation path's ingest step removes the earlier results
// file, takes the start time, ingests only the documentation stream, and
// checks what that ingest wrote. With fresh, passing results it exits 0 and
// writes the partial-validation note to the step summary.
func TestCIGates_DocumentationIngestReadsOnlyItsOwnResults(t *testing.T) {
	t.Run("release-ci-gates/AC-114", func(t *testing.T) {
		r := runDocsIngest(t, *results(entry("AC-01", "passed")))
		if r.exit != 0 {
			t.Fatalf("exit %d, want 0\n%s", r.exit, r.out)
		}
		if want := []string{"ingest --go-test /tmp/" + docsStream}; !sameLines(r.calls, want) {
			t.Errorf("specter calls = %q, want %q", r.calls, want)
		}
		if want := []string{"absent"}; !sameLines(r.oldAtIngest, want) {
			t.Errorf("an earlier results file at the time of the ingest: %q, want %q", r.oldAtIngest, want)
		}
		if !strings.Contains(r.out, "specter, PARTIAL results (documentation path)") {
			t.Errorf("the check's summary is missing from the output:\n%s", r.out)
		}
		if !strings.Contains(r.summary, "### Documentation path: partial validation") {
			t.Errorf("the step summary lacks the partial-validation note:\n%s", r.summary)
		}
	})
}

// @ac AC-115
// AC-115: the ingest step fails with exit 1 when the check fails: when the
// ingest wrote no results, and when the results hold a failed criterion. An
// earlier passing results file cannot stand in for the missing ones.
func TestCIGates_DocumentationIngestFailsWhenTheCheckFails(t *testing.T) {
	t.Run("release-ci-gates/AC-115", func(t *testing.T) {
		for _, c := range []struct{ name, written, want string }{
			{"no results written", "", "is missing; specter ingest wrote nothing"},
			{"a failed criterion", *results(entry("AC-01", "failed")), "criterion failed: release-ci-gates/AC-01"},
		} {
			r := runDocsIngest(t, c.written)
			if r.exit != 1 {
				t.Errorf("%s: exit %d, want 1\n%s", c.name, r.exit, r.out)
			}
			if !strings.Contains(r.out, c.want) {
				t.Errorf("%s: output does not say %q:\n%s", c.name, c.want, r.out)
			}
		}
	})
}

// @ac AC-116
// AC-116: `specter sync` runs in exactly one step of the job behind the
// required check, gated on the full pipeline and after the full ingest. No
// step on the documentation path runs it, because the coverage thresholds
// are global and partial results would fail them.
func TestCIGates_SpecterSyncRunsOnlyOnTheFullPipeline(t *testing.T) {
	t.Run("release-ci-gates/AC-116", func(t *testing.T) {
		gates := gatesJob(t, readGoCI(t))
		syncAt, ingestAt := []int{}, -1
		for i, s := range gates.Steps {
			code := strings.Join(codeLines(s.Run), "\n")
			if strings.Contains(code, "specter sync") {
				syncAt = append(syncAt, i)
				if s.If != fullGate {
					t.Errorf("step %q runs specter sync under if %q, want %q", s.Name, s.If, fullGate)
				}
			}
			if s.If == fullGate && strings.HasPrefix(strings.TrimSpace(code), "specter ingest ") {
				ingestAt = i
			}
		}
		if len(syncAt) != 1 {
			t.Fatalf("%d steps run specter sync, want 1", len(syncAt))
		}
		if ingestAt < 0 || syncAt[0] < ingestAt {
			t.Errorf("specter sync (step %d) must follow the full ingest (step %d)", syncAt[0], ingestAt)
		}
	})
}
