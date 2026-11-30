// @spec release-ci-gates

package packaging_test

import (
	"encoding/json"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Truthful local CI (release-ci-gates C-20). The behavior lives in
// scripts/ci-strict.py and its tests drive it with a fake machine; these
// criteria run those tests and count the cases by name, so a deleted case is
// noticed, and read the Makefile and guides for how it is wired. The verdict
// criteria (AC-37, AC-67 to AC-72) are in ci_gates_test_jobs_test.go.

// strictCase reports whether the named case of scripts/test_ci_strict.py
// ran and passed. A skipped case does not count: unittest reports it as
// "OK (skipped=1)", which is not a pass. Runs only that case; the readiness
// cases need git.
func strictCase(t *testing.T, class, name string) bool {
	t.Helper()
	haveTool(t, "python3")
	haveTool(t, "git")
	cmd := exec.Command("python3", "-S", filepath.Join("scripts", "test_ci_strict.py"), class+"."+name)
	cmd.Dir = appDir(t)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Errorf("%s.%s: %v\n%s", class, name, err, out)
		return false
	}
	return regexp.MustCompile(`(?m)^OK$`).Match(out)
}

const strictSuite = "scripts/test_ci_strict.py"

// @ac AC-38
// AC-38: a second invocation while a live owner holds the lock exits 4,
// runs nothing and changes no state, and an earlier result stays as it was.
func TestCIGates_StrictLocalCIRefusesASecondInvocation(t *testing.T) {
	t.Run("release-ci-gates/AC-38", func(t *testing.T) {
		strictExitCode(t, "EXIT_REFUSED", 4)
		requireCases(t, strictSuite, "ConcurrencyAndResults", "test_a_second_invocation_is_refused_and_touches_nothing")
	})
}

// @ac AC-127
// AC-127: a lock whose owner is gone is reclaimed, kept aside and released at
// the end, and the run completes.
func TestCIGates_StrictLocalCIReclaimsAStaleLock(t *testing.T) {
	t.Run("release-ci-gates/AC-127", func(t *testing.T) {
		strictExitCode(t, "EXIT_COMPLETE", 0)
		requireCases(t, strictSuite, "ConcurrencyAndResults", "test_a_stale_lock_is_reclaimed_and_kept_aside")
	})
}

// @ac AC-128
// AC-128: two invocations write two result directories, the first result is
// unchanged, and latest.json points to the newer one.
func TestCIGates_StrictLocalCIKeepsEachResult(t *testing.T) {
	t.Run("release-ci-gates/AC-128", func(t *testing.T) {
		requireCases(t, strictSuite, "ConcurrencyAndResults", "test_each_invocation_writes_only_its_own_directory")
	})
}

// @ac AC-129
// AC-129: an interrupted run writes no result, leaves latest.json as it was
// and releases the lock, and checking its result says it did not finish.
func TestCIGates_StrictLocalCIInterruptedRunLeavesNoResult(t *testing.T) {
	t.Run("release-ci-gates/AC-129", func(t *testing.T) {
		requireCases(t, strictSuite, "ConcurrencyAndResults", "test_an_interrupted_run_leaves_no_result_and_releases_the_lock")
	})
}

// @ac AC-130
// AC-130: a write that fails leaves the previous file whole.
func TestCIGates_StrictLocalCIWritesAtomically(t *testing.T) {
	t.Run("release-ci-gates/AC-130", func(t *testing.T) {
		requireCases(t, strictSuite, "ConcurrencyAndResults", "test_writes_are_atomic")
	})
}

// @ac AC-131
// AC-131: --check-result accepts a finished COMPLETE result for the expected
// invocation and the current tree, and rejects a missing, malformed,
// unfinished, incomplete, failed, other-invocation or other-tree one.
func TestCIGates_StrictLocalCICheckResultAcceptsOnlyAMatchingComplete(t *testing.T) {
	t.Run("release-ci-gates/AC-131", func(t *testing.T) {
		requireCases(t, strictSuite, "ConcurrencyAndResults", "test_check_result_accepts_only_a_finished_complete_matching_result")
	})
}

// The strict runner command the Make targets must run, as a recording
// stand-in for python3 sees it.
const strictCommand = "python3 -S scripts/ci-strict.py"

// @ac AC-39
// AC-39: make ci-strict and make ci-local each run the strict runner and
// nothing else. The runner's exit 0 is make's exit 0; its exits 1, 3 and 4
// are make's exit 2.
func TestCIGates_StrictLocalCIMakeTargetsRunTheRunner(t *testing.T) {
	t.Run("release-ci-gates/AC-39", func(t *testing.T) {
		sb := newMakeSandbox(t)
		// No git stand-in: the Makefile's version probe then records nothing.
		sb.standIn("python3", "go")
		for _, target := range []string{"ci-strict", "ci-local"} {
			for _, c := range []struct{ runner, make int }{{0, 0}, {1, 2}, {3, 2}, {4, 2}} {
				sb.reset()
				fail := ""
				if c.runner != 0 {
					fail = strictCommand
				}
				res := sb.run(target, fail, c.runner)
				if res.exit != c.make {
					t.Errorf("make %s with the runner exiting %d: exit %d, want %d\n%s%s",
						target, c.runner, res.exit, c.make, res.stdout, res.stderr)
				}
				if got := sb.ran(false); !sameLines(got, []string{strictCommand}) {
					t.Errorf("make %s with the runner exiting %d ran %q, want only %q",
						target, c.runner, got, strictCommand)
				}
			}
		}
	})
}

// @ac AC-132
// AC-132: make ci-quick runs its quick checks and its last line of output
// says it is not CI and names make ci-strict.
func TestCIGates_CIQuickSaysItIsNotCI(t *testing.T) {
	t.Run("release-ci-gates/AC-132", func(t *testing.T) {
		const last = "ci-quick: quick checks passed; this is not CI. Run make ci-strict for the final local gate."
		sb := newMakeSandbox(t)
		sb.standIn("python3", "go", "git")
		sb.linkSystem("xargs", "sort", "sed", "dirname")
		res := sb.run("ci-quick", "", 0)
		if res.exit != 0 {
			t.Fatalf("make ci-quick: exit %d\n%s%s", res.exit, res.stdout, res.stderr)
		}
		lines := strings.Split(strings.TrimRight(res.stdout, "\n"), "\n")
		if got := lines[len(lines)-1]; got != last {
			t.Errorf("make ci-quick ends with %q, want %q", got, last)
		}
		want := []string{
			"go vet ./...",
			"git diff --name-only HEAD -- *.go",
			"git ls-files --others --exclude-standard -- *.go",
			"python3 -S scripts/doc-style-gate.py",
		}
		// The Makefile reads the short commit when it loads, once per make.
		// That is setup, as the lint version probe is.
		var got []string
		for _, l := range sb.ran(false) {
			if l != "git rev-parse --short HEAD" {
				got = append(got, l)
			}
		}
		if !sameLines(got, want) {
			t.Errorf("make ci-quick ran %q, want %q", got, want)
		}
	})
}

// strictRun drives scripts/ci-strict.py once on the fake machine of its own
// suite. A non-empty gate makes `make <gate>` exit 2. It returns the exit, the
// make commands the run called, and the lines it printed.
func strictRun(t *testing.T, gate string) (int, [][]string, []string) {
	t.Helper()
	haveTool(t, "python3")
	const drive = `import json, shutil, sys
sys.path.insert(0, "scripts")
import test_ci_strict as t
gate = sys.argv[1]
root = t.make_repo()
try:
    probe = t.FakeProbe(root, gate_rc={"make " + gate: 2} if gate else None)
    lines = []
    rc = t.cs.strict(probe, set(), out=lines.append)
finally:
    shutil.rmtree(root)
print(json.dumps({"rc": rc, "make": [c for c, _ in probe.calls if c and c[0] == "make"], "lines": lines}))`
	cmd := exec.Command("python3", "-S", "-c", drive, gate)
	cmd.Dir = appDir(t)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("drive scripts/ci-strict.py (gate %q): %v\n%s", gate, err, out)
	}
	var r struct {
		RC    int        `json:"rc"`
		Make  [][]string `json:"make"`
		Lines []string   `json:"lines"`
	}
	if err := json.Unmarshal(out, &r); err != nil {
		t.Fatalf("read the driven run: %v\n%s", err, out)
	}
	return r.RC, r.Make, r.Lines
}

// @ac AC-133
// AC-133: a complete strict run calls make for each of the seven gates, once
// each, and a failure of any one of them makes the run FAILED (exit 1) and
// names that gate.
func TestCIGates_StrictLocalCIRunsTheMakeGates(t *testing.T) {
	t.Run("release-ci-gates/AC-133", func(t *testing.T) {
		gates := []string{"vet", "lint", "vuln", "spec-check", "docs-style", "check-generated", "license-bundle"}
		rc, calls, _ := strictRun(t, "")
		if rc != 0 {
			t.Fatalf("a run on the fake machine exited %d, want 0", rc)
		}
		for _, g := range gates {
			n := 0
			for _, c := range calls {
				if len(c) == 2 && c[0] == "make" && c[1] == g {
					n++
				}
			}
			if n != 1 {
				t.Errorf("a complete run called `make %s` %d times, want 1", g, n)
			}
		}
		for _, g := range gates {
			t.Run(g, func(t *testing.T) {
				rc, _, lines := strictRun(t, g)
				if rc != 1 {
					t.Errorf("with make %s failing the run exited %d, want 1", g, rc)
				}
				named := false
				for _, l := range lines {
					if strings.TrimSpace(l) == "gate failed: "+g {
						named = true
					}
				}
				if !named {
					t.Errorf("with make %s failing the run did not print %q", g, "gate failed: "+g)
				}
			})
		}
	})
}

// markdownSection returns the level-two section of a Markdown file whose
// heading starts with the given text, with white space folded to one space.
func markdownSection(t *testing.T, rel, heading string) string {
	t.Helper()
	doc := readAppFile(t, rel)
	start := strings.Index(doc, "\n## "+heading)
	if start < 0 {
		t.Fatalf("%s has no section %q", rel, "## "+heading)
	}
	rest := doc[start+1:]
	if end := strings.Index(rest[3:], "\n## "); end >= 0 {
		rest = rest[:end+3]
	}
	return strings.Join(strings.Fields(rest), " ")
}

// @ac AC-134
// AC-134: the "Build, run, test" section of AGENTS.md names the strict
// runner, gives its four exit codes with the numbers the script uses, and
// says to run the script directly for the code because make turns every
// failure into exit 2.
func TestCIGates_AgentsGuideDocumentsTheStrictExits(t *testing.T) {
	t.Run("release-ci-gates/AC-134", func(t *testing.T) {
		for name, n := range map[string]int{"EXIT_COMPLETE": 0, "EXIT_FAILED": 1, "EXIT_INCOMPLETE": 3, "EXIT_REFUSED": 4} {
			strictExitCode(t, name, n)
		}
		section := markdownSection(t, "AGENTS.md", "Build, run, test")
		for _, want := range []string{
			strictCommand,
			"Exit 0 is COMPLETE, 1 FAILED, 3 INCOMPLETE",
			"and 4 REFUSED (another run holds the lock)",
			"`make` turns every failure into exit 2, so run the script directly when you need the code.",
		} {
			if !strings.Contains(section, want) {
				t.Errorf("AGENTS.md, Build, run, test, does not say %q", want)
			}
		}
	})
}

// @ac AC-135
// AC-135: no contributor guide says a push is safe, in any case and across a
// line break. The script, the Makefile and a run's output are AC-71.
func TestCIGates_GuidesNeverSaySafeToPush(t *testing.T) {
	t.Run("release-ci-gates/AC-135", func(t *testing.T) {
		safe := regexp.MustCompile(`(?i)safe to push`)
		for _, f := range []string{"AGENTS.md", "CONTRIBUTING.md", "README.md"} {
			text := strings.Join(strings.Fields(readAppFile(t, f)), " ")
			if loc := safe.FindString(text); loc != "" {
				t.Errorf("%s says %q; the local gate makes no claim about whether to push", f, loc)
			}
		}
	})
}

// @ac AC-45
// AC-45 (bugs/OW-124): in a real git repository, a test that is ignored,
// untracked, or staged but not committed cannot make a commit run pass: the
// run is FAILED (exit 1), records mode commit and HEAD, and reports the spec
// gate failed, although the stand-in gate sees the planted file.
func TestCIGates_CommitResultsComeFromTheCommit(t *testing.T) {
	t.Run("release-ci-gates/AC-45", func(t *testing.T) {
		strictExitCode(t, "EXIT_FAILED", 1)
		requireCases(t, strictSuite, "ReadinessFromCommit", "test_an_uncommitted_test_cannot_make_a_commit_result_pass")
	})
}

// @ac AC-156
// AC-156: once the test is committed, a commit run passes (exit 0) and its
// result records the export, the installed dependencies, HEAD's tree id and
// that it tested committed files only.
func TestCIGates_CommittedTestPassesInCommitMode(t *testing.T) {
	t.Run("release-ci-gates/AC-156", func(t *testing.T) {
		strictExitCode(t, "EXIT_COMPLETE", 0)
		requireCases(t, strictSuite, "ReadinessFromCommit", "test_a_committed_test_does_pass_in_commit_mode")
	})
}

// @ac AC-157
// AC-157: a commit run leaves the checkout's status, worktrees, refs and HEAD
// as they were, keeps a staged file, and removes its export.
func TestCIGates_CommitRunLeavesTheCheckoutAsItWas(t *testing.T) {
	t.Run("release-ci-gates/AC-157", func(t *testing.T) {
		requireCases(t, strictSuite, "ReadinessFromCommit", "test_commit_mode_leaves_the_checkout_as_it_was")
	})
}

// @ac AC-158
// AC-158: a failed export runs no gate and the run is INCOMPLETE (exit 3),
// with the export recorded as failed and missing.
func TestCIGates_FailedExportIsIncomplete(t *testing.T) {
	t.Run("release-ci-gates/AC-158", func(t *testing.T) {
		strictExitCode(t, "EXIT_INCOMPLETE", 3)
		requireCases(t, strictSuite, "ReadinessFromCommit", "test_a_failed_export_runs_no_gate_and_is_incomplete")
	})
}

// @ac AC-159
// AC-159: an npm ci that exits non-zero in the export runs no gate, records
// the dependencies as failed with its exit code, keeps its stdout and stderr
// in the run's directory, shows the last lines, and the run is FAILED (exit 1).
func TestCIGates_FailedNpmCIFailsTheCommitRun(t *testing.T) {
	t.Run("release-ci-gates/AC-159", func(t *testing.T) {
		strictExitCode(t, "EXIT_FAILED", 1)
		requireCases(t, strictSuite, "ReadinessFromCommit", "test_a_failed_npm_ci_runs_no_gate_and_fails")
	})
}

// @ac AC-160
// AC-160: a KeyboardInterrupt during the export's clone, checkout or npm ci,
// and a real SIGINT or SIGTERM sent to a separate process paused inside npm
// ci, leave no export directory and release the lock.
func TestCIGates_InterruptedCommitRunLeavesNoExport(t *testing.T) {
	t.Run("release-ci-gates/AC-160", func(t *testing.T) {
		requireCases(t, strictSuite, "ReadinessFromCommit",
			"test_an_interrupt_while_exporting_leaves_no_export",
			"test_a_real_signal_during_npm_ci_leaves_no_export")
	})
}

// @ac AC-161
// AC-161: the command line installs the SIGTERM handler before it runs.
func TestCIGates_StrictMainInstallsTheSigtermHandlerFirst(t *testing.T) {
	t.Run("release-ci-gates/AC-161", func(t *testing.T) {
		requireCases(t, strictSuite, "ReadinessFromCommit", "test_main_installs_the_sigterm_cleanup_before_running")
	})
}

// @ac AC-46
// AC-46: a stale results file naming an AC as passed, for a test the commit
// does not contain, cannot make a commit run pass: it is FAILED (exit 1).
func TestCIGates_StaleResultsCannotPassACommit(t *testing.T) {
	t.Run("release-ci-gates/AC-46", func(t *testing.T) {
		strictExitCode(t, "EXIT_FAILED", 1)
		requireCases(t, strictSuite, "ReadinessFromCommit", "test_a_stale_results_file_cannot_make_a_commit_result_pass")
	})
}

// @ac AC-47
// AC-47: a development run with an ignored source test on disk passes (exit
// 0), records mode development, lists that file, and says it is not
// readiness evidence; check-result accepts it for the same tree and refuses
// it with --commit.
func TestCIGates_ResultsNameWhatTheyTested(t *testing.T) {
	t.Run("release-ci-gates/AC-47", func(t *testing.T) {
		strictExitCode(t, "EXIT_COMPLETE", 0)
		requireCases(t, strictSuite, "ReadinessFromCommit",
			"test_a_development_run_says_what_it_tested_and_is_not_readiness")
	})
}

// @ac AC-162
// AC-162: a commit result passes check-result --commit after a working-tree
// change, since it never tested the working tree, and is refused after a new
// commit, as not HEAD.
func TestCIGates_CommitResultIsEvidenceForHeadOnly(t *testing.T) {
	t.Run("release-ci-gates/AC-162", func(t *testing.T) {
		requireCases(t, strictSuite, "ReadinessFromCommit", "test_a_commit_result_is_readiness_evidence_for_head_only")
	})
}

// @ac AC-163
// AC-163: a commit result whose recorded tree is another commit's tree, a
// made-up tree or absent is refused, with and without --commit, and the
// refusal names the recorded tree and the commit's real one.
func TestCIGates_CommitResultsMustRecordTheirTree(t *testing.T) {
	t.Run("release-ci-gates/AC-163", func(t *testing.T) {
		requireCases(t, strictSuite, "ReadinessFromCommit", "test_a_commit_result_must_record_its_commits_tree")
	})
}

// @ac AC-164
// AC-164: the development identity changes with untracked contents and with
// an ignored source file's contents, and not with dependencies or the
// results file.
func TestCIGates_DevelopmentIdentityCoversWhatItTested(t *testing.T) {
	t.Run("release-ci-gates/AC-164", func(t *testing.T) {
		requireCases(t, strictSuite, "ReadinessFromCommit",
			"test_the_development_identity_covers_untracked_and_ignored_contents")
	})
}

// @ac AC-165
// AC-165: make ci-strict-commit runs python3 -S scripts/ci-strict.py --commit
// and nothing else. The runner's exit 0 is make's exit 0, and its exits 1, 3
// and 4 are make's exit 2.
func TestCIGates_CIStrictCommitTargetRunsCommitMode(t *testing.T) {
	t.Run("release-ci-gates/AC-165", func(t *testing.T) {
		const command = strictCommand + " --commit"
		sb := newMakeSandbox(t)
		sb.standIn("python3", "go")
		for _, c := range []struct{ runner, make int }{{0, 0}, {1, 2}, {3, 2}, {4, 2}} {
			sb.reset()
			fail := ""
			if c.runner != 0 {
				fail = command
			}
			res := sb.run("ci-strict-commit", fail, c.runner)
			if res.exit != c.make {
				t.Errorf("make ci-strict-commit with the runner exiting %d: exit %d, want %d\n%s%s",
					c.runner, res.exit, c.make, res.stdout, res.stderr)
			}
			if got := sb.ran(false); !sameLines(got, []string{command}) {
				t.Errorf("make ci-strict-commit with the runner exiting %d ran %q, want only %q", c.runner, got, command)
			}
		}
	})
}

// @ac AC-48
// AC-48 (bugs/OW-124): with real processes, a descendant that outlives its
// command and takes a second to exit after SIGTERM is gone before run() or
// capture() returns, and capture() returns when its command exits, with the
// command's own output, not when the descendant would.
func TestCIGates_CommandsDoNotOutliveTheRun(t *testing.T) {
	t.Run("release-ci-gates/AC-48", func(t *testing.T) {
		requireCases(t, strictSuite, "ProcessGroups",
			"test_a_descendant_left_behind_is_stopped_before_run_returns",
			"test_capture_stops_its_descendants_too")
	})
}

// @ac AC-166
// AC-166: a descendant that ignores SIGTERM is killed with SIGKILL once the
// grace period has passed, not before, and is not left recorded as a
// survivor.
func TestCIGates_ADescendantIgnoringSigtermIsKilled(t *testing.T) {
	t.Run("release-ci-gates/AC-166", func(t *testing.T) {
		requireCases(t, strictSuite, "ProcessGroups", "test_a_descendant_that_ignores_sigterm_is_killed")
	})
}

// @ac AC-167
// AC-167: a KeyboardInterrupt during run() stops the command's group before
// the interrupt propagates, and a second SIGINT during that wait does not
// cut it short.
func TestCIGates_AnInterruptStopsTheGroupFirst(t *testing.T) {
	t.Run("release-ci-gates/AC-167", func(t *testing.T) {
		requireCases(t, strictSuite, "ProcessGroups",
			"test_an_interrupt_stops_the_group_before_it_propagates",
			"test_a_second_signal_cannot_cut_the_cleanup_short")
	})
}

// @ac AC-168
// AC-168: a SIGTERM that lands while a finished command's group is being
// stopped still stops the run, with exit 143, once the group is gone.
func TestCIGates_ASigtermDuringCleanupStillStopsTheRun(t *testing.T) {
	t.Run("release-ci-gates/AC-168", func(t *testing.T) {
		requireCases(t, strictSuite, "ProcessGroups",
			"test_a_signal_during_a_finished_commands_cleanup_still_stops_the_run")
	})
}

// @ac AC-169
// AC-169: a SIGHUP sent while a SIGTERM's cleanup waits for npm ci's process
// does not cut it short: the run exits 143, that process is gone, the lock
// is released and the export removed.
func TestCIGates_ASighupDoesNotCutSigtermCleanupShort(t *testing.T) {
	t.Run("release-ci-gates/AC-169", func(t *testing.T) {
		requireCases(t, strictSuite, "ProcessGroups", "test_sighup_during_sigterm_cleanup_does_not_cut_it_short")
	})
}

// @ac AC-170
// AC-170: a SIGHUP during the final cleanup does not replace an interrupt
// already ending the run: the KeyboardInterrupt still propagates and the
// lock is released.
func TestCIGates_ADeferredSignalKeepsTheFirstException(t *testing.T) {
	t.Run("release-ci-gates/AC-170", func(t *testing.T) {
		requireCases(t, strictSuite, "ProcessGroups",
			"test_a_signal_deferred_in_final_cleanup_keeps_the_first_exception")
	})
}

// @ac AC-171
// AC-171: main() handles, and cleanup defers, the same three signals:
// SIGINT, SIGTERM and SIGHUP.
func TestCIGates_MainAndCleanupAgreeOnTheSignals(t *testing.T) {
	t.Run("release-ci-gates/AC-171", func(t *testing.T) {
		requireCases(t, strictSuite, "ProcessGroups", "test_main_handles_and_cleanup_defers_the_same_signals")
	})
}

// @ac AC-172
// AC-172: the real Probe has every method the tests' stand-in provides, so a
// method missing from Probe cannot fail only in a real run.
func TestCIGates_RealProbeMatchesTheStandIn(t *testing.T) {
	t.Run("release-ci-gates/AC-172", func(t *testing.T) {
		requireCases(t, strictSuite, "ProcessGroups", "test_the_real_probe_has_every_method_the_fake_stands_in_for")
	})
}

// @ac AC-49
// AC-49 (bugs/OW-124): a process group that survives SIGKILL is recorded,
// in the run's list and in the lock directory's block record, before
// stop_group returns, after SIGTERM and then SIGKILL were sent to it.
func TestCIGates_AnUnstoppableGroupIsRecordedAtOnce(t *testing.T) {
	t.Run("release-ci-gates/AC-49", func(t *testing.T) {
		requireCases(t, strictSuite, "ProcessGroups", "test_a_group_that_will_not_empty_is_recorded_at_once")
	})
}

// @ac AC-173
// AC-173: no command starts after a process group survives SIGKILL: a
// survivor during the first go test stops the second, one during the
// export's clone stops its checkout, one during npm ci stops preflight and
// every gate, and one during a gate stops the remaining gates.
func TestCIGates_NoCommandStartsAfterASurvivor(t *testing.T) {
	t.Run("release-ci-gates/AC-173", func(t *testing.T) {
		requireCases(t, strictSuite, "ProcessGroups",
			"test_a_survivor_inside_a_gate_stops_its_next_command",
			"test_a_survivor_during_export_preparation_stops_the_checkout",
			"test_an_unstoppable_group_stops_the_run_and_blocks_the_next",
			"test_a_group_surviving_during_a_gate_stops_the_remaining_gates")
	})
}

// @ac AC-174
// AC-174: a run in which a group survived SIGKILL is FAILED (exit 1),
// records the group in its result, and keeps the lock and the export.
func TestCIGates_ASurvivorFailsTheRunAndKeepsItsState(t *testing.T) {
	t.Run("release-ci-gates/AC-174", func(t *testing.T) {
		strictExitCode(t, "EXIT_FAILED", 1)
		requireCases(t, strictSuite, "ProcessGroups",
			"test_an_unstoppable_group_stops_the_run_and_blocks_the_next",
			"test_a_group_surviving_during_a_gate_stops_the_remaining_gates")
	})
}

// @ac AC-175
// AC-175: a later run is refused (exit 4) while a recorded group has
// members, even after the recording run's process is gone, and may take the
// lock once the group is empty; the reclaim message names the recorded
// groups.
func TestCIGates_AnUnstoppableGroupBlocksTheNextRun(t *testing.T) {
	t.Run("release-ci-gates/AC-175", func(t *testing.T) {
		strictExitCode(t, "EXIT_REFUSED", 4)
		requireCases(t, strictSuite, "ProcessGroups",
			"test_an_unstoppable_group_stops_the_run_and_blocks_the_next",
			"test_a_valid_record_of_empty_groups_is_reclaimed_and_says_which")
	})
}

// @ac AC-176
// AC-176: a block record that is unreadable, not JSON, not an object,
// missing its list, null, empty, or holds an id that is a string, a boolean,
// a float, 0, 1 or negative is not reclaimed, each with its own reason, and
// strict() refuses (exit 4) saying the groups cannot be determined.
func TestCIGates_AnInvalidBlockingRecordIsNotReclaimed(t *testing.T) {
	t.Run("release-ci-gates/AC-176", func(t *testing.T) {
		strictExitCode(t, "EXIT_REFUSED", 4)
		requireCases(t, strictSuite, "ProcessGroups",
			"test_a_blocking_record_whose_groups_cannot_be_determined_is_not_reclaimed",
			"test_strict_refuses_with_the_reason_when_the_record_is_invalid")
	})
}

// @ac AC-177
// AC-177: Lock.release does not remove a lock that carries a block record.
func TestCIGates_ABlockedLockIsNotReleased(t *testing.T) {
	t.Run("release-ci-gates/AC-177", func(t *testing.T) {
		requireCases(t, strictSuite, "ProcessGroups", "test_a_blocked_lock_is_not_released")
	})
}

// @ac AC-178
// AC-178: a survivor list left from an earlier run in the same process does
// not stop a new run from releasing its lock.
func TestCIGates_AStaleSurvivorListDoesNotKeepTheLock(t *testing.T) {
	t.Run("release-ci-gates/AC-178", func(t *testing.T) {
		requireCases(t, strictSuite, "ProcessGroups", "test_a_stale_unstopped_entry_does_not_keep_a_new_runs_lock")
	})
}
