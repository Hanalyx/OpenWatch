// @spec release-ci-gates

package packaging_test

import (
	"os/exec"
	"sort"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
)

// Accepted documentation defects (release-ci-gates C-22). The behavior lives in
// scripts/release-status.py and the registry in release/doc-review-exceptions.toml;
// the cases of scripts/test_release_status.py drive both. Each criterion names
// the cases it relies on; the registry is also read here with a TOML parser.

// The two candidates whose defects C-22 accepts.
const (
	v084Commit = "474d9af26e457fc6a47b5475fab87394433a687b" // pragma: allowlist secret
	v086Commit = "904c69731d8c69d872aaec310d6d5c5f7461615b" // pragma: allowlist secret
)

// @ac AC-41
// AC-41: a review whose accepted-defect entry names a registered exception,
// states the rest is accurate and is accepted internally passes, and the note
// reports the document as an accepted defect, not accurate.
func TestCIGates_DocumentationReviewAcceptsOnlyRegisteredDefects(t *testing.T) {
	t.Run("release-ci-gates/AC-41", func(t *testing.T) {
		scriptValue(t, "scripts/release-status.py", "PASS", "PASS")
		scriptValue(t, "scripts/release-status.py", "DOC_EXCEPTION_RULE", "release-ci-gates 1.36.0 C-22")
		requireCases(t, releaseSuite, "DocReviewAcceptedDefects",
			"test_a_registered_accepted_defect_passes_and_is_reported_not_accurate")
	})
}

// @ac AC-147
// AC-147: an accepted defect that breaks one of the C-22 rules fails, and the
// note names the cause. One case per rule.
func TestCIGates_AcceptedDefectFailsWithItsCause(t *testing.T) {
	t.Run("release-ci-gates/AC-147", func(t *testing.T) {
		scriptValue(t, "scripts/release-status.py", "FAIL", "FAIL")
		requireCases(t, releaseSuite, "DocReviewAcceptedDefects",
			"test_the_entry_must_name_the_exception_and_state_the_rest_is_accurate",
			"test_an_unregistered_exception_fails",
			"test_the_exception_does_not_extend_to_another_candidate_document_or_version",
			"test_the_registered_scope_must_be_complete",
			"test_the_public_registry_cannot_carry_the_acceptance",
			"test_the_registered_scope_alone_is_not_an_acceptance",
			"test_the_internal_acceptance_must_be_a_complete_human_record",
			"test_an_acceptance_must_be_used_once_and_only_by_its_document",
			"test_an_accurate_entry_cannot_carry_an_exception",
			"test_no_other_verdict_is_accepted",
			"test_an_unreadable_registry_fails_any_accepted_defect",
			"test_the_manifest_records_the_accepted_defect_verdict",
			"test_an_accepted_defect_is_never_inherited")
		requireCases(t, releaseSuite, "AcceptedDefectRegistry", "test_loading")
	})
}

// @ac AC-148
// AC-148: an inheriting review may carry an accepted defect, and passes.
func TestCIGates_InheritingReviewMayCarryAnAcceptedDefect(t *testing.T) {
	t.Run("release-ci-gates/AC-148", func(t *testing.T) {
		requireCases(t, releaseSuite, "DocReviewAcceptedDefects", "test_an_inheriting_review_can_carry_an_accepted_defect")
	})
}

// @ac AC-149
// AC-149: the tracked registry holds exactly nine records, each with the
// technical scope fields and nothing else, bound to the candidates, paths and
// fixes C-22 names.
func TestCIGates_AcceptedDefectRegistryHoldsTheNineRecords(t *testing.T) {
	t.Run("release-ci-gates/AC-149", func(t *testing.T) {
		var reg struct {
			Exception []map[string]any `toml:"exception"`
		}
		md, err := toml.Decode(readAppFile(t, "release/doc-review-exceptions.toml"), &reg)
		if err != nil {
			t.Fatalf("release/doc-review-exceptions.toml: %v", err)
		}
		if extra := md.Undecoded(); len(extra) > 0 {
			t.Errorf("release/doc-review-exceptions.toml carries more than [[exception]] records: %v", extra)
		}
		want := map[string]struct{ tag, commit, fix string }{
			".github/BRANCH_MANAGEMENT.md":              {"v0.8.4", v084Commit, "#930"},
			".github/workflows/README.md":               {"v0.8.4", v084Commit, "#931"},
			"CONTRIBUTING.md":                           {"v0.8.6", v086Commit, "#971"},
			"docs/runbooks/RELEASING.md":                {"v0.8.6", v086Commit, "#971"},
			"README.md":                                 {"v0.8.6", v086Commit, "#969"},
			"docs/guides/SCANNING_AND_COMPLIANCE.md":    {"v0.8.6", v086Commit, "#969"},
			"docs/guides/INSTALLATION.md":               {"v0.8.6", v086Commit, "#969"},
			"docs/guides/LINUX_DISTRIBUTION_SUPPORT.md": {"v0.8.6", v086Commit, "#969"},
			"docs/guides/INTRODUCTION.md":               {"v0.8.6", v086Commit, "#973"},
		}
		if len(reg.Exception) != len(want) {
			t.Errorf("the registry holds %d records, want %d", len(reg.Exception), len(want))
		}
		fields := "blob candidate_tag commit findings fixes id path"
		seen := map[string]bool{}
		for _, rec := range reg.Exception {
			var keys []string
			for k := range rec {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			path, _ := rec["path"].(string)
			if got := strings.Join(keys, " "); got != fields {
				t.Errorf("record for %s has fields %q, want exactly %q", path, got, fields)
			}
			w, ok := want[path]
			if !ok {
				t.Errorf("record for %s is not one C-22 names", path)
				continue
			}
			seen[path] = true
			if rec["candidate_tag"] != w.tag || rec["commit"] != w.commit {
				t.Errorf("record for %s is bound to %v at %v, want %s at %s", path, rec["candidate_tag"], rec["commit"], w.tag, w.commit)
			}
			fixes, _ := rec["fixes"].([]any)
			named := false
			for _, f := range fixes {
				if s, _ := f.(string); strings.HasPrefix(s, w.fix) {
					named = true
				}
			}
			if !named {
				t.Errorf("record for %s does not name fix %s: %v", path, w.fix, fixes)
			}
		}
		for p := range want {
			if !seen[p] {
				t.Errorf("the registry has no record for %s", p)
			}
		}
		requireCases(t, releaseSuite, "AcceptedDefectRegistry",
			"test_the_tracked_registry_is_exactly_the_accepted_records",
			"test_the_installation_record_names_the_unfixed_ci_claim")
	})
}

// @ac AC-150
// AC-150: each registered blob is the blob of its path at its candidate
// commit, read from Git. The Python case skips in a shallow checkout that lacks
// the commits; this criterion requires the commits and requires the case to run
// and pass, so the skip cannot stand in for the check.
func TestCIGates_AcceptedDefectBlobsAreReadFromTheCandidate(t *testing.T) {
	t.Run("release-ci-gates/AC-150", func(t *testing.T) {
		haveTool(t, "git")
		for _, candidate := range []string{v084Commit, v086Commit} {
			have := exec.Command("git", "cat-file", "-e", candidate+"^{commit}")
			have.Dir = appDir(t)
			if err := have.Run(); err != nil {
				t.Fatalf("commit %s is not in this checkout; this criterion needs full history to "+
					"read the registered blobs (actions/checkout fetch-depth: 0)", candidate[:12])
			}
		}
		requireCases(t, releaseSuite, "AcceptedDefectRegistry", "test_the_registered_blobs_are_the_tagged_blobs")
	})
}

// @ac AC-151
// AC-151: Stage 3b of the release runbook describes the exception as C-22
// only, for the registered v0.8.4 and v0.8.6 documents and their fixes, puts
// the captain's acceptance in the internal attestation, and says there is no
// general waiver.
func TestCIGates_RunbookLimitsTheExceptionToC22(t *testing.T) {
	t.Run("release-ci-gates/AC-151", func(t *testing.T) {
		text := strings.Join(strings.Fields(runbookStage(t, "Stage 3b: Documentation review")), " ")
		for _, want := range []string{
			"There is no general waiver.",
			"**The one exception: C-22, for two v0.8.4 and seven v0.8.6 documents.**",
			"`release-ci-gates` C-22 lets the D1 review of v0.8.4 record",
			"and the D1 review of v0.8.6 do the same",
			"(#930 and #931 for v0.8.4; #969, #971 and #973 for v0.8.6)",
			"registered in `release/doc-review-exceptions.toml`, which holds the technical scope only",
			"The release captain's acceptance is internal: add one `[[defect_acceptance]]` entry per document",
			"Never write `accurate` for them.",
			"C-22 covers nothing else: no other candidate, document or defect.",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("Stage 3b does not say %q", want)
			}
		}
	})
}

// @ac AC-152
// AC-152: the skeleton the generator prints, in its full and its inheriting
// mode, says there is no general waiver and limits C-22 to the registered
// v0.8.4 and v0.8.6 documents.
func TestCIGates_SkeletonSaysThereIsNoGeneralWaiver(t *testing.T) {
	t.Run("release-ci-gates/AC-152", func(t *testing.T) {
		var comment []string
		for _, l := range strings.Split(string(skeletonOutput(t, "README.md")), "\n") {
			if strings.HasPrefix(l, "#") {
				comment = append(comment, strings.TrimSpace(strings.TrimPrefix(l, "#")))
			}
		}
		text := strings.Join(strings.Fields(strings.Join(comment, " ")), " ")
		for _, want := range []string{
			"and there is no general waiver. The only exception is C-22: for v0.8.4 and v0.8.6, " +
				"the documents registered in release/doc-review-exceptions.toml may be \"accepted-defect\", never \"accurate\"",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("the full skeleton does not say %q", want)
			}
		}
		requireCases(t, releaseSuite, "SkeletonCanInheritFromThePublishedReview", "test_split_and_flag")
	})
}
