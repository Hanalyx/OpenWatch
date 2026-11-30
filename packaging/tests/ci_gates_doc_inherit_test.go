// @spec release-ci-gates

package packaging_test

import (
	"strings"
	"testing"
)

// Documentation-review inheritance (release-ci-gates C-21). The behavior lives
// in scripts/release-status.py and scripts/doc-review-skeleton.py, and the
// cases of scripts/test_release_status.py drive it. Each criterion names the
// cases it relies on, and the verdict criteria check the value behind the
// verdict's name, because the cases compare against the names.

const releaseSuite = "scripts/test_release_status.py"

// @ac AC-40
// AC-40: a review that inherits the unchanged documents from the last
// published release and reviews the rest fresh passes, and its note counts
// both and names the prior release and the rule.
func TestCIGates_DocumentationReviewInheritsOnlyUnchangedDocuments(t *testing.T) {
	t.Run("release-ci-gates/AC-40", func(t *testing.T) {
		scriptValue(t, "scripts/release-status.py", "PASS", "PASS")
		scriptValue(t, "scripts/release-status.py", "DOC_INHERITANCE_RULE", "release-ci-gates 1.25.0 C-21")
		requireCases(t, releaseSuite, "DocReviewInheritance",
			"test_reviewing_the_changed_and_inheriting_the_unchanged_passes")
	})
}

// @ac AC-136
// AC-136: an inheriting review that breaks one of its rules fails, and the
// note names the cause. One case per rule.
func TestCIGates_DocumentationReviewInheritanceFailsWithItsCause(t *testing.T) {
	t.Run("release-ci-gates/AC-136", func(t *testing.T) {
		scriptValue(t, "scripts/release-status.py", "FAIL", "FAIL")
		requireCases(t, releaseSuite, "DocReviewInheritance",
			"test_a_document_changed_since_the_prior_release_cannot_be_inherited",
			"test_every_document_is_covered_once",
			"test_an_inherited_entry_has_no_verdict_or_date_of_its_own",
			"test_fresh_verdicts_must_still_be_accurate",
			"test_inherited_entries_need_an_inherits_table",
			"test_the_reviewer_must_state_the_checked_change_range",
			"test_the_prior_review_must_still_hold_against_its_own_release",
			"test_the_prior_review_is_bound_by_its_recorded_digest",
			"test_the_manifest_covers_reviewed_and_inherited_entries")
	})
}

// @ac AC-137
// AC-137: an inheriting review is STALE, with the cause named, when an
// inherited entry does not match the candidate tree, when a document of the
// candidate is not covered, or when the prior is not the last published
// release.
func TestCIGates_DocumentationReviewInheritanceIsStale(t *testing.T) {
	t.Run("release-ci-gates/AC-137", func(t *testing.T) {
		scriptValue(t, "scripts/release-status.py", "STALE", "STALE")
		requireCases(t, releaseSuite, "DocReviewInheritance",
			"test_an_inherited_entry_that_does_not_match_the_candidate_is_stale",
			"test_every_document_is_covered_once",
			"test_only_the_last_published_release_can_be_inherited_from")
	})
}

// @ac AC-138
// AC-138: an inheriting review whose prior attestation is absent is MISSING,
// and the note says where it was looked for.
func TestCIGates_DocumentationReviewInheritanceMissingPrior(t *testing.T) {
	t.Run("release-ci-gates/AC-138", func(t *testing.T) {
		scriptValue(t, "scripts/release-status.py", "MISSING", "MISSING")
		requireCases(t, releaseSuite, "DocReviewInheritance",
			"test_a_missing_prior_attestation_is_missing_evidence")
	})
}

// @ac AC-139
// AC-139: an evaluation with no way to read the prior release's review is
// ERROR for an inheriting review, and the note says so.
func TestCIGates_DocumentationReviewInheritanceWithoutAResolver(t *testing.T) {
	t.Run("release-ci-gates/AC-139", func(t *testing.T) {
		scriptValue(t, "scripts/release-status.py", "ERROR", "ERROR")
		requireCases(t, releaseSuite, "DocReviewInheritance",
			"test_without_a_resolver_inheritance_is_not_accepted")
	})
}

// @ac AC-140
// AC-140: a chain of inheriting reviews is followed back to a full review,
// and the candidate passes.
func TestCIGates_DocumentationReviewInheritanceFollowsTheChain(t *testing.T) {
	t.Run("release-ci-gates/AC-140", func(t *testing.T) {
		requireCases(t, releaseSuite, "DocReviewInheritance", "test_a_chain_is_followed_back_to_a_full_review")
	})
}

// @ac AC-141
// AC-141: the last published release is the latest published ancestor of the
// candidate. A later release that is not an ancestor, the candidate itself,
// another tag on its commit, drafts and pre-releases are never chosen, and no
// published ancestor is an empty answer.
func TestCIGates_LastPublishedReleaseLookup(t *testing.T) {
	t.Run("release-ci-gates/AC-141", func(t *testing.T) {
		requireCases(t, releaseSuite, "LastPublishedReleaseIsTheOnlySource",
			"test_the_latest_published_ancestor_is_chosen",
			"test_a_later_release_that_is_not_an_ancestor_is_ignored",
			"test_the_candidate_itself_is_never_its_own_prior",
			"test_another_published_tag_on_the_candidate_commit_is_not_before_it",
			"test_no_published_ancestor_is_an_empty_answer",
			"test_the_query_excludes_drafts_and_pre_releases")
	})
}

// @ac AC-142
// AC-142: a full prior review whose verdict the checker loaded from the prior
// release's tagged commit accepts stands, although today's checker would
// refuse it.
func TestCIGates_PriorReviewIsVerifiedByItsOwnChecker(t *testing.T) {
	t.Run("release-ci-gates/AC-142", func(t *testing.T) {
		scriptValue(t, "scripts/release-status.py", "PASS", "PASS")
		requireCases(t, releaseSuite, "DocReviewInheritance", "test_a_verdict_the_prior_checker_accepts_stands")
	})
}

// @ac AC-202
// AC-202: a full prior review whose verdict its own release's checker refuses
// fails the inheriting review, with that checker's reason.
func TestCIGates_PriorReviewRefusedByItsOwnCheckerFails(t *testing.T) {
	t.Run("release-ci-gates/AC-202", func(t *testing.T) {
		scriptValue(t, "scripts/release-status.py", "FAIL", "FAIL")
		requireCases(t, releaseSuite, "DocReviewInheritance", "test_a_verdict_the_prior_checker_refuses_fails")
	})
}

// @ac AC-203
// AC-203: the prior release's checker is loaded from its tagged commit, not
// from the working tree.
func TestCIGates_TaggedCheckerIsLoadedFromThePriorCommit(t *testing.T) {
	t.Run("release-ci-gates/AC-203", func(t *testing.T) {
		requireCases(t, releaseSuite, "DocReviewInheritance", "test_the_tagged_checker_is_loaded_from_the_prior_commit")
	})
}

// @ac AC-204
// AC-204: a commit whose checker has no eval_doc_review loads no checker, so
// it cannot verify a review.
func TestCIGates_CheckerWithoutReviewEvaluatorLoadsNone(t *testing.T) {
	t.Run("release-ci-gates/AC-204", func(t *testing.T) {
		requireCases(t, releaseSuite, "DocReviewInheritance", "test_a_checker_without_eval_doc_review_loads_none")
	})
}

// @ac AC-143
// AC-143: a review without inheritance is judged exactly as before: it passes
// and its note says nothing about inheritance.
func TestCIGates_FullReviewIsJudgedAsBefore(t *testing.T) {
	t.Run("release-ci-gates/AC-143", func(t *testing.T) {
		requireCases(t, releaseSuite, "DocReviewInheritance", "test_a_full_review_is_judged_exactly_as_before")
	})
}

// @ac AC-144
// AC-144: the skeleton generator's --inherit-from mode splits the documents,
// puts an unchanged document that names a changed file under fresh review,
// writes pending verdicts, no identity and an empty changes_reviewed, records
// the prior file's sha256, and marks its split provisional.
func TestCIGates_SkeletonInheritsFromThePublishedReview(t *testing.T) {
	t.Run("release-ci-gates/AC-144", func(t *testing.T) {
		requireCases(t, releaseSuite, "SkeletonCanInheritFromThePublishedReview", "test_split_and_flag")
	})
}

// @ac AC-145
// AC-145: Stage 3b of the release runbook runs the generator with
// --inherit-from in its commands, and its text names C-21, the change range
// the reviewer records, that nothing carries over from an RC, that the split
// is provisional, and that the prior review is verified by the checker from
// its own release's tag.
func TestCIGates_RunbookDescribesInheritance(t *testing.T) {
	t.Run("release-ci-gates/AC-145", func(t *testing.T) {
		section := runbookStage(t, "Stage 3b: Documentation review")
		found := false
		for _, c := range stageCommands(section) {
			if strings.HasPrefix(c, "python3 -S scripts/doc-review-skeleton.py ") && strings.Contains(c, " --inherit-from ") {
				found = true
			}
		}
		if !found {
			t.Error("Stage 3b runs no `python3 -S scripts/doc-review-skeleton.py ... --inherit-from` command")
		}
		text := strings.Join(strings.Fields(section), " ")
		for _, want := range []string{
			"**Inheriting from the last published release** (`release-ci-gates` C-21).",
			"nothing is ever carried over from an RC.",
			"set `inherits.changes_reviewed` to exactly",
			"The split the generator writes is provisional",
			"checker from that release's own tag",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("Stage 3b does not say %q", want)
			}
		}
	})
}

// @ac AC-146
// AC-146: when the documentation gate accepts a review under C-21 for a
// candidate whose tagged checker lacks the rule, the checker's report prints
// the candidate's own policy, the amendment and the checker commit, marks a
// run with local changes as not recordable, and prints nothing when the
// tagged checker has the rule.
func TestCIGates_AmendmentNoteRecordsThePolicyAndChecker(t *testing.T) {
	t.Run("release-ci-gates/AC-146", func(t *testing.T) {
		requireCases(t, releaseSuite, "AmendmentNote",
			"test_a_later_rule_prints_the_policy_the_amendment_and_the_checker",
			"test_local_changes_make_the_run_not_recordable",
			"test_no_note_when_the_tagged_checker_has_the_rule")
	})
}
