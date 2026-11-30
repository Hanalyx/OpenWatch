// @spec release-ci-gates
//
// The documentation-review gate D1 (AC-15, AC-91 to AC-104): its declaration
// in release/gates.toml, the checker in scripts/release-status.py, the
// skeleton generator, and the procedure in docs/runbooks/RELEASING.md.
//
// The checker's cases live in scripts/test_release_status.py. Each criterion
// names the cases it relies on (see ci_gates_release_evaluator_test.go). The
// skeleton generator is run against a throwaway repository. The runbook is
// read as commands: a criterion about a command looks only inside the bash
// blocks of the stage that must carry it, so a sentence that names the script
// does not count as running it.

package packaging_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
)

// @ac AC-15
// AC-15: release/gates.toml declares exactly one documentation-review gate.
// It blocks, it requires a human observer, and it names this criterion.
func TestCIGates_DocumentationReviewGateIsDeclared(t *testing.T) {
	t.Run("release-ci-gates/AC-15", func(t *testing.T) {
		var manifest struct {
			Gate []map[string]any `toml:"gate"`
		}
		if _, err := toml.DecodeFile(filepath.Join(appDir(t), "release", "gates.toml"), &manifest); err != nil {
			t.Fatalf("parse release/gates.toml: %v", err)
		}
		var found []map[string]any
		for _, g := range manifest.Gate {
			if g["evidence"] == "doc-review" {
				found = append(found, g)
			}
		}
		if len(found) != 1 {
			t.Fatalf("release/gates.toml declares %d gates with evidence doc-review, want 1", len(found))
		}
		want := map[string]any{
			"id":             "D1",
			"kind":           "documentation-review",
			"human_required": true,
			"blocking":       true,
			"spec":           "release-ci-gates",
			"ac":             "AC-15",
		}
		for _, k := range sortedKeys(want) {
			if found[0][k] != want[k] {
				t.Errorf("gate D1: %s = %v, want %v", k, found[0][k], want[k])
			}
		}
	})
}

// @ac AC-91
// AC-91: the checker's document list for a candidate is every tracked blob
// whose path ends in .md at that commit, root and nested, with no directory
// excluded, sorted by raw path bytes, read from the commit and not the
// working tree. Non-Markdown, ignored and untracked files are not in it.
func TestCIGates_DocReviewEnumeratesTheCandidate(t *testing.T) {
	t.Run("release-ci-gates/AC-91", func(t *testing.T) {
		requireCases(t, statusSuite, "CandidateEnumeration",
			"test_root_and_nested_markdown_are_included",
			"test_there_are_no_path_exclusions",
			"test_non_markdown_ignored_and_untracked_are_excluded",
			"test_entries_are_sorted_by_raw_path_bytes",
			"test_the_tree_is_read_from_the_commit_not_the_working_tree")
	})
}

// @ac AC-92
// AC-92: a tracked path that is not valid UTF-8 stops enumeration with
// PathNotEncodable, which carries the raw bytes. It is never mangled into a
// path the attestation could not hold.
func TestCIGates_DocReviewRejectsAPathThatIsNotUTF8(t *testing.T) {
	t.Run("release-ci-gates/AC-92", func(t *testing.T) {
		requireCases(t, statusSuite, "CandidateEnumeration",
			"test_a_non_utf8_path_is_rejected_rather_than_mangled")
	})
}

// @ac AC-93
// AC-93: an attestation that matches the candidate PASSes. A review dated
// today is accepted, and a stale attestation whose file name sorts later
// does not hide the valid one.
func TestCIGates_DocReviewPassesMatchingEvidence(t *testing.T) {
	t.Run("release-ci-gates/AC-93", func(t *testing.T) {
		scriptValue(t, statusScript, "PASS", "PASS")
		requireCases(t, statusSuite, "DocReviewAcceptsOnlyAMatchingReview", "test_clean_matching_evidence_passes")
		requireCases(t, statusSuite, "DocReviewRequiresANamedHumanAndARealArtifact", "test_today_is_accepted")
		requireCases(t, statusSuite, "DocReviewSelectionIsCandidateBound", "test_a_lexically_later_stale_file_cannot_hide_a_valid_one")
	})
}

// @ac AC-94
// AC-94: when the documents changed since the review, the verdict is STALE
// and the note names each change: added, removed, edited, or renamed when
// the rename is unambiguous. A duplicated blob is reported as an addition
// and a removal, never as a rename.
func TestCIGates_DocReviewIsStaleWhenTheDocumentsChanged(t *testing.T) {
	t.Run("release-ci-gates/AC-94", func(t *testing.T) {
		scriptValue(t, statusScript, "STALE", "STALE")
		requireCases(t, statusSuite, "DocReviewAcceptsOnlyAMatchingReview",
			"test_a_document_added_since_the_review_is_stale",
			"test_a_document_removed_since_the_review_is_stale",
			"test_an_edited_document_is_stale",
			"test_an_unambiguous_rename_is_reported_as_a_rename",
			"test_an_ambiguous_duplicate_blob_is_not_called_a_rename")
		requireCases(t, statusSuite, "DocReviewRejectsUnboundOrUnsoundEvidence",
			"test_a_stored_blob_that_differs_from_the_tree_is_stale",
			"test_a_missing_entry_fails",
			"test_an_extra_entry_fails")
	})
}

// @ac AC-95
// AC-95: an attestation bound to another candidate is STALE, and the note
// names what it is bound to: another tag, another commit, a digest that is
// not in the candidate's SHA256SUMS, or a digest that belongs to another
// artifact. Selection never picks one, and says why when nothing else binds.
func TestCIGates_DocReviewIsStaleWhenBoundToAnotherCandidate(t *testing.T) {
	t.Run("release-ci-gates/AC-95", func(t *testing.T) {
		scriptValue(t, statusScript, "STALE", "STALE")
		requireCases(t, statusSuite, "DocReviewRejectsUnboundOrUnsoundEvidence",
			"test_wrong_tag_is_stale",
			"test_wrong_commit_is_stale",
			"test_artifact_digest_absent_from_the_candidate_is_stale")
		requireCases(t, statusSuite, "DocReviewRequiresANamedHumanAndARealArtifact",
			"test_a_valid_digest_with_the_wrong_artifact_name_is_stale",
			"test_a_non_string_scalar_does_not_crash_selection_either")
		requireCases(t, statusSuite, "DocReviewSelectionIsCandidateBound",
			"test_selection_uses_the_artifact_pair_not_the_digest_alone",
			"test_only_unbound_attestations_report_why")
	})
}

// @ac AC-96
// AC-96: an attestation that is not sound evidence FAILs, and the note names
// the cause: a tampered manifest digest, a verdict other than accurate, a
// duplicate, malformed or extended entry, no entries, an identity that is
// empty or an agent once trimmed, a scalar of the wrong type, no artifact,
// and a date that is malformed or in the future.
func TestCIGates_DocReviewFailsUnsoundEvidence(t *testing.T) {
	t.Run("release-ci-gates/AC-96", func(t *testing.T) {
		scriptValue(t, statusScript, "FAIL", "FAIL")
		requireCases(t, statusSuite, "DocReviewRejectsUnboundOrUnsoundEvidence",
			"test_a_tampered_manifest_digest_fails",
			"test_an_agent_cannot_attest_a_documentation_review",
			"test_any_verdict_other_than_accurate_is_a_no_go",
			"test_a_duplicate_entry_fails",
			"test_a_malformed_entry_fails",
			"test_an_entry_carrying_an_extra_field_fails",
			"test_no_reviewed_entries_fails")
		requireCases(t, statusSuite, "DocReviewRequiresANamedHumanAndARealArtifact",
			"test_an_empty_performed_by_fails",
			"test_a_whitespace_only_performed_by_fails",
			"test_the_agent_test_is_applied_to_the_trimmed_identity",
			"test_a_non_string_scalar_fails_without_a_traceback",
			"test_an_empty_artifact_fails",
			"test_a_malformed_performed_at_fails",
			"test_a_future_performed_at_fails")
	})
}

// @ac AC-97
// AC-97: what the checker cannot read is an ERROR, never a PASS: unreadable
// checksums, directly or through selection, and an unreadable candidate
// tree. Two attestations that both bind to the candidate are an ERROR that
// names both files.
func TestCIGates_DocReviewErrorsWhenItCannotDecide(t *testing.T) {
	t.Run("release-ci-gates/AC-97", func(t *testing.T) {
		scriptValue(t, statusScript, "ERROR", "ERROR")
		requireCases(t, statusSuite, "DocReviewRejectsUnboundOrUnsoundEvidence",
			"test_unreadable_checksums_fail_closed",
			"test_unreadable_candidate_tree_fails_closed")
		requireCases(t, statusSuite, "DocReviewSelectionIsCandidateBound",
			"test_unreadable_checksums_are_an_error_through_selection",
			"test_two_attestations_binding_to_one_candidate_are_ambiguous")
	})
}

// @ac AC-98
// AC-98: with no attestation at all, the gate is MISSING.
func TestCIGates_DocReviewIsMissingWithoutAnAttestation(t *testing.T) {
	t.Run("release-ci-gates/AC-98", func(t *testing.T) {
		scriptValue(t, statusScript, "MISSING", "MISSING")
		requireCases(t, statusSuite, "DocReviewSelectionIsCandidateBound", "test_no_attestation_at_all_is_missing")
	})
}

// skeletonFor runs scripts/doc-review-skeleton.py for the one commit of a
// throwaway repository holding the named files, and returns the skeleton
// parsed by Python's tomllib as JSON.
func skeletonFor(t *testing.T, files ...string) map[string]any {
	t.Helper()
	out := skeletonOutput(t, files...)
	parse := exec.Command("python3", "-S", "-c",
		"import json, sys, tomllib; print(json.dumps(tomllib.loads(sys.stdin.read())))")
	parse.Stdin = strings.NewReader(string(out))
	js, err := parse.Output()
	if err != nil {
		t.Fatalf("the skeleton is not TOML that tomllib reads: %v\n%s", err, out)
	}
	var doc map[string]any
	if err := json.Unmarshal(js, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

// skeletonOutput runs scripts/doc-review-skeleton.py for the one commit of a
// throwaway repository holding the named files, and returns what it printed.
func skeletonOutput(t *testing.T, files ...string) []byte {
	t.Helper()
	haveTool(t, "git")
	haveTool(t, "python3")
	repo := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	for _, f := range files {
		p := filepath.Join(repo, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("text of "+f+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	git("add", "-A")
	git("commit", "-q", "-m", "docs")
	commit := git("rev-parse", "HEAD")

	gen := exec.Command("python3", "-S", filepath.Join(appDir(t), "scripts", "doc-review-skeleton.py"),
		"--commit", commit, "--tag", "v9.9.9")
	gen.Dir = repo
	out, err := gen.Output()
	if err != nil {
		t.Fatalf("doc-review-skeleton.py: %v", err)
	}
	return out
}

// @ac AC-99
// AC-99: the skeleton generator attests nothing. Run on a commit with three
// Markdown files and one other file, it writes one reviewed entry per
// Markdown file, every verdict "pending", and no human identity or date.
func TestCIGates_DocReviewSkeletonSignsNothing(t *testing.T) {
	t.Run("release-ci-gates/AC-99", func(t *testing.T) {
		doc := skeletonFor(t, "README.md", "docs/guides/A.md", ".github/B.md", "main.go")
		entries, _ := doc["reviewed"].([]any)
		var paths []string
		for _, e := range entries {
			entry, _ := e.(map[string]any)
			paths = append(paths, entry["path"].(string))
			if entry["verdict"] != "pending" {
				t.Errorf("entry %v: verdict = %v, want pending", entry["path"], entry["verdict"])
			}
		}
		if want := []string{".github/B.md", "README.md", "docs/guides/A.md"}; !sameLines(paths, want) {
			t.Errorf("reviewed paths = %q, want %q", paths, want)
		}
		for _, k := range []string{"performed_by", "performed_at"} {
			if v, ok := doc[k]; ok && v != "" {
				t.Errorf("%s = %v, want empty: only the reviewer may fill it in", k, v)
			}
		}
		if doc["tag"] != "v9.9.9" {
			t.Errorf("tag = %v, want v9.9.9", doc["tag"])
		}
	})
}

// @ac AC-100
// AC-100: every path Git permits round-trips through the skeleton. A name
// with a quote, a backslash or a control character comes back from tomllib
// as itself.
func TestCIGates_DocReviewSkeletonKeepsEveryLegalPath(t *testing.T) {
	t.Run("release-ci-gates/AC-100", func(t *testing.T) {
		requireCases(t, statusSuite, "SkeletonEncodesEveryLegalPath",
			"test_every_legal_path_round_trips_through_the_skeleton")
	})
}

// runbookStage returns the section of docs/runbooks/RELEASING.md under the
// level-two heading that starts with the given text, up to the next one.
func runbookStage(t *testing.T, heading string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(appDir(t), "docs", "runbooks", "RELEASING.md"))
	if err != nil {
		t.Fatalf("read RELEASING.md: %v", err)
	}
	book := string(raw)
	start := strings.Index(book, "\n## "+heading)
	if start < 0 {
		t.Fatalf("docs/runbooks/RELEASING.md has no section %q", "## "+heading)
	}
	rest := book[start+1:]
	if end := strings.Index(rest[3:], "\n## "); end >= 0 {
		rest = rest[:end+3]
	}
	return rest
}

var bashBlock = regexp.MustCompile("(?s)```bash\n(.*?)```")

// stageCommands returns the command lines of a section's bash blocks, with
// indentation, trailing comments and repeated spaces removed. A line that
// continues with a backslash is joined to the next.
func stageCommands(section string) []string {
	var out []string
	for _, m := range bashBlock.FindAllStringSubmatch(section, -1) {
		joined := strings.ReplaceAll(m[1], "\\\n", " ")
		for _, ln := range strings.Split(joined, "\n") {
			ln = strings.TrimSpace(ln)
			if strings.HasPrefix(ln, "#") || ln == "" {
				continue
			}
			if i := strings.Index(ln, " #"); i >= 0 {
				ln = ln[:i]
			}
			out = append(out, strings.Join(strings.Fields(ln), " "))
		}
	}
	return out
}

// requireInOrder fails unless each wanted command appears in cmds, in order.
func requireInOrder(t *testing.T, where string, cmds []string, want ...string) {
	t.Helper()
	i := 0
	for _, c := range cmds {
		if i < len(want) && c == want[i] {
			i++
		}
	}
	if i < len(want) {
		t.Errorf("%s: the bash blocks do not run %q (after %q). Commands found:\n  %s",
			where, want[i], want[:i], strings.Join(cmds, "\n  "))
	}
}

// @ac AC-101
// AC-101: the runbook's D1 procedure runs the real scripts, in this order,
// in the bash blocks of Stage 3b: resolve the candidate commit from the tag,
// generate the skeleton for that commit, and run the checker against the
// completed attestation. Each named case is a command the stage must carry.
func TestCIGates_RunbookRunsTheDocReviewProcedure(t *testing.T) {
	t.Run("release-ci-gates/AC-101", func(t *testing.T) {
		cmds := stageCommands(runbookStage(t, "Stage 3b: Documentation review"))
		requireInOrder(t, "Stage 3b", cmds,
			`COMMIT=$(git rev-list -n 1 "$TAG")`,
			`python3 -S scripts/doc-review-skeleton.py --commit "$COMMIT" --tag "$TAG" > /tmp/doc-review-$TAG.toml`,
			`python3 -S scripts/release-status.py --tag "$TAG"`)
	})
}

// @ac AC-102
// AC-102: the GA stage publishes through scripts/release-publish.py: a dry
// run, then the same command with --yes, in the bash blocks of Stage 4. No
// bash block in the runbook creates, edits, uploads to or deletes a release,
// or dispatches a workflow.
func TestCIGates_RunbookPublishesThroughTheFlip(t *testing.T) {
	t.Run("release-ci-gates/AC-102", func(t *testing.T) {
		cmds := stageCommands(runbookStage(t, "Stage 4: The GA candidate"))
		requireInOrder(t, "Stage 4", cmds,
			`python3 -S scripts/release-publish.py --tag "$TAG"`,
			`python3 -S scripts/release-publish.py --tag "$TAG" --yes`)

		raw, err := os.ReadFile(filepath.Join(appDir(t), "docs", "runbooks", "RELEASING.md"))
		if err != nil {
			t.Fatal(err)
		}
		forbidden := regexp.MustCompile(`\bgh (release (create|edit|upload|delete)|workflow run)\b`)
		for _, c := range stageCommands(string(raw)) {
			if forbidden.MatchString(c) {
				t.Errorf("a runbook bash block runs %q; publication is the flip and nothing else", c)
			}
		}
	})
}

// @ac AC-103
// AC-103: the runbook has one tagging path. Stage 2's bash block signs
// through scripts/release_tag.py on the explicit candidate SHA, and no bash
// block or line anywhere in the runbook runs `git tag`.
func TestCIGates_RunbookTagsOnlyThroughReleaseTag(t *testing.T) {
	t.Run("release-ci-gates/AC-103", func(t *testing.T) {
		cmds := stageCommands(runbookStage(t, "Stage 2: Cut the release candidate"))
		requireInOrder(t, "Stage 2", cmds,
			`python3 -S scripts/release_tag.py --commit "$CANDIDATE" --key "$KEY"`,
			`python3 -S scripts/release_tag.py --commit "$CANDIDATE" --key "$KEY" --sign`,
			`python3 -S scripts/release_tag.py --commit "$CANDIDATE" --key "$KEY" --push`)
		raw, err := os.ReadFile(filepath.Join(appDir(t), "docs", "runbooks", "RELEASING.md"))
		if err != nil {
			t.Fatal(err)
		}
		if lines := regexp.MustCompile(`(?m)^\s*git tag\b.*$`).FindAllString(string(raw), -1); len(lines) != 0 {
			t.Errorf("docs/runbooks/RELEASING.md has `git tag` lines %q; tagging goes through scripts/release_tag.py only", lines)
		}
	})
}

// @ac AC-104
// AC-104: the attestation stays internal. Stage 3b tells the reviewer to
// leave it untracked while the decision is open and to archive it outside
// the repository after publication, and its bash blocks write and verify a
// checksum manifest. Nothing in the runbook says to commit or upload one.
func TestCIGates_RunbookKeepsTheAttestationInternal(t *testing.T) {
	t.Run("release-ci-gates/AC-104", func(t *testing.T) {
		stage := runbookStage(t, "Stage 3b: Documentation review")
		requireInOrder(t, "Stage 3b", stageCommands(stage),
			`sha256sum -- *.toml > SHA256SUMS`,
			`sha256sum -c SHA256SUMS`)
		for _, want := range []string{
			`(?i)leave that file untracked while the decision is open`,
			`(?i)archive the attestation internally after publication`,
		} {
			if !regexp.MustCompile(want).MatchString(stage) {
				t.Errorf("Stage 3b does not say %q", want)
			}
		}
		raw, err := os.ReadFile(filepath.Join(appDir(t), "docs", "runbooks", "RELEASING.md"))
		if err != nil {
			t.Fatal(err)
		}
		for _, re := range []string{`(?i)\bcommit the attestations?\b`, `(?i)git add[^\n]*release/attestations`} {
			if loc := regexp.MustCompile(re).FindString(string(raw)); loc != "" {
				t.Errorf("docs/runbooks/RELEASING.md says %q; attestations stay internal", loc)
			}
		}
	})
}
