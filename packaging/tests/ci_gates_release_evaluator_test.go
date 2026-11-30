// @spec release-ci-gates
//
// The release evaluator and the publish script (AC-19 to AC-21, AC-23, AC-77
// to AC-90).
//
// The behavior lives in scripts/release-status.py and
// scripts/release-publish.py. Their own suites drive them with GitHub access
// replaced. Each criterion here names the cases it relies on, so a deleted,
// skipped or failing case fails the criterion it backs and no other.
//
// Those cases compare against names (rs.FAIL, rp.REFUSED). A changed value
// behind a name would pass them all, so each criterion also checks the value
// it promises.

package packaging_test

import (
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"testing"
)

const (
	statusSuite  = "scripts/test_release_status.py"
	publishSuite = "scripts/test_release_publish.py"
	statusScript = "scripts/release-status.py"
	publishScrpt = "scripts/release-publish.py"
)

var (
	pyCaseMu      sync.Mutex
	pyCaseResults = map[string]map[string]string{}
	// A verbose unittest line: "test_x (__main__.Class.test_x) ... ok". A case
	// with a docstring puts the result on the next line instead, and a case
	// that prints puts its output between the head and the result.
	pyCaseHead = regexp.MustCompile(`^(test_\w+) \(__main__\.(\w+)\.test_\w+\)(?: \.\.\. (.+))?$`)
	pyCaseTail = regexp.MustCompile(` \.\.\. (.+)$`)
	// The results unittest prints. Anything else after a head is the case's
	// own output, not its result.
	pyCaseResult = regexp.MustCompile(`^(ok|FAIL|ERROR|skipped.*|expected failure|unexpected success)$`)
)

// pythonCaseResults runs a unittest script once and returns the result of
// each case, keyed "Class.test_name". Both suites ignore a case name on the
// command line, so the whole script runs and its verbose output is read.
func pythonCaseResults(t *testing.T, script string) map[string]string {
	t.Helper()
	haveTool(t, "python3")
	pyCaseMu.Lock()
	defer pyCaseMu.Unlock()
	if got, ok := pyCaseResults[script]; ok {
		return got
	}
	cmd := exec.Command("python3", "-S", script)
	cmd.Dir = appDir(t)
	out, _ := cmd.CombinedOutput() // a failing case is reported per criterion below
	results := map[string]string{}
	pending := ""
	for _, ln := range strings.Split(string(out), "\n") {
		if m := pyCaseHead.FindStringSubmatch(ln); m != nil {
			key := m[2] + "." + m[1]
			if pyCaseResult.MatchString(m[3]) {
				results[key], pending = m[3], ""
			} else {
				pending = key
			}
			continue
		}
		if pending != "" {
			line := strings.TrimSpace(ln)
			if m := pyCaseTail.FindStringSubmatch(ln); m != nil && pyCaseResult.MatchString(m[1]) {
				line = m[1]
			}
			if pyCaseResult.MatchString(line) {
				results[pending], pending = line, ""
			}
		}
	}
	if len(results) == 0 {
		t.Fatalf("%s reported no cases:\n%s", script, tailOf(out, 40))
	}
	pyCaseResults[script] = results
	return results
}

// requireCases fails unless every named case of a class ran and passed.
func requireCases(t *testing.T, script, class string, names ...string) {
	t.Helper()
	results := pythonCaseResults(t, script)
	for _, name := range names {
		switch got := results[class+"."+name]; got {
		case "ok":
		case "":
			t.Errorf("%s: %s.%s did not run; the criterion has no evidence without it", script, class, name)
		default:
			t.Errorf("%s: %s.%s ended %q, want ok", script, class, name, got)
		}
	}
}

// scriptValue checks the value behind a name in a Python script.
func scriptValue(t *testing.T, script, name, want string) {
	t.Helper()
	haveTool(t, "python3")
	const read = `import importlib.util, sys
spec = importlib.util.spec_from_file_location("m", sys.argv[1])
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
print(getattr(m, sys.argv[2]))`
	cmd := exec.Command("python3", "-S", "-c", read, script, name)
	cmd.Dir = appDir(t)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("read %s from %s: %v\n%s", name, script, err, out)
	}
	if got := strings.TrimSpace(string(out)); got != want {
		t.Errorf("%s %s = %s, want %s", script, name, got, want)
	}
}

// @ac AC-19
// AC-19: every asset of a draft is downloaded and hashed, and bytes that
// match the manifest PASS.
func TestCIGates_EvaluatorPassesMatchingDraftBytes(t *testing.T) {
	t.Run("release-ci-gates/AC-19", func(t *testing.T) {
		scriptValue(t, statusScript, "PASS", "PASS")
		requireCases(t, statusSuite, "AssetDigestsAreHashedNotTrusted", "test_matching_bytes_pass")
		requireCases(t, statusSuite, "DraftReleasesAreVisible", "test_assets_and_checksums_are_read_from_the_draft")
	})
}

// @ac AC-77
// AC-77: a draft is found through the release listing, and the state of a
// release is reported as what it is: draft, published, pre-release, none or
// ambiguous.
func TestCIGates_EvaluatorReportsTheReleaseState(t *testing.T) {
	t.Run("release-ci-gates/AC-77", func(t *testing.T) {
		requireCases(t, statusSuite, "DraftReleasesAreVisible",
			"test_a_draft_is_found_through_the_listing_not_the_tag_endpoint",
			"test_no_release_and_two_releases_are_distinct_facts",
			"test_published_state_is_reported_as_such")
	})
}

// @ac AC-78
// AC-78: a draft whose assets do not match its manifest FAILs, and the note
// names the asset: a changed byte, a manifested asset that is absent, and a
// package or a signature on the release that the manifest does not list.
func TestCIGates_EvaluatorFailsAssetsThatDoNotMatchTheManifest(t *testing.T) {
	t.Run("release-ci-gates/AC-78", func(t *testing.T) {
		scriptValue(t, statusScript, "FAIL", "FAIL")
		requireCases(t, statusSuite, "AssetDigestsAreHashedNotTrusted",
			"test_one_changed_byte_fails_and_names_the_asset",
			"test_a_manifested_asset_missing_from_the_release_fails",
			"test_a_package_on_the_release_but_not_in_the_manifest_fails",
			"test_a_deb_signature_on_the_release_but_not_in_the_manifest_fails")
	})
}

// @ac AC-79
// AC-79: a manifest the evaluator cannot read is ERROR, never a PASS.
func TestCIGates_EvaluatorErrorsOnAnUnreadableManifest(t *testing.T) {
	t.Run("release-ci-gates/AC-79", func(t *testing.T) {
		scriptValue(t, statusScript, "ERROR", "ERROR")
		requireCases(t, statusSuite, "AssetDigestsAreHashedNotTrusted",
			"test_unreadable_manifest_is_an_error_not_a_pass")
	})
}

// @ac AC-89
// AC-89: with no release for the tag the byte check is MISSING, never a
// PASS.
func TestCIGates_EvaluatorReportsNoReleaseAsMissing(t *testing.T) {
	t.Run("release-ci-gates/AC-89", func(t *testing.T) {
		scriptValue(t, statusScript, "MISSING", "MISSING")
		requireCases(t, statusSuite, "AssetDigestsAreHashedNotTrusted", "test_no_release_is_missing")
	})
}

// @ac AC-80
// AC-80: a good signature on the manifest by a key in security/KEYS passes
// and names the signer. The second case makes a real detached signature
// with a throwaway key.
func TestCIGates_EvaluatorPassesAGoodManifestSignature(t *testing.T) {
	t.Run("release-ci-gates/AC-80", func(t *testing.T) {
		scriptValue(t, statusScript, "PASS", "PASS")
		requireCases(t, statusSuite, "ChecksumSignatureIsVerified",
			"test_good_signature_passes_and_names_the_signer",
			"test_a_real_signature_verifies_against_an_exported_key_and_tampering_fails")
	})
}

// @ac AC-81
// AC-81: every other signature result FAILs, and the note gives the reason
// the input warrants: a bad signature, an unknown key, an expired key, a
// revoked key, a zero exit without GOODSIG, a missing signature asset, and a
// real signature over a manifest changed afterwards.
func TestCIGates_EvaluatorFailsAnyOtherSignatureResult(t *testing.T) {
	t.Run("release-ci-gates/AC-81", func(t *testing.T) {
		scriptValue(t, statusScript, "FAIL", "FAIL")
		requireCases(t, statusSuite, "ChecksumSignatureIsVerified",
			"test_bad_signature_fails",
			"test_unknown_key_fails",
			"test_an_expired_or_revoked_key_fails_even_when_gpg_exits_0",
			"test_exit_zero_without_goodsig_is_not_a_pass",
			"test_missing_signature_asset_fails_before_any_download",
			"test_a_real_signature_verifies_against_an_exported_key_and_tampering_fails")
	})
}

// @ac AC-20
// AC-20: with a GO verdict and --yes, publication is one request that
// carries only draft=false. The same asset ids are public afterwards, and
// nothing is uploaded, deleted or dispatched.
func TestCIGates_PublicationIsOnlyTheFlip(t *testing.T) {
	t.Run("release-ci-gates/AC-20", func(t *testing.T) {
		requireCases(t, publishSuite, "PublicationFlipsOnlyTheDraftFlag",
			"test_go_plus_yes_publishes_the_same_assets",
			"test_the_request_carries_only_the_draft_flag",
			"test_nothing_is_ever_uploaded_deleted_or_rebuilt")
	})
}

// @ac AC-82
// AC-82: publication is refused with exit 2 and nothing changed when there
// is no release, when the release is already published, and on a NO-GO
// verdict, --yes included.
func TestCIGates_PublicationIsRefusedWithoutADraftAndAGoVerdict(t *testing.T) {
	t.Run("release-ci-gates/AC-82", func(t *testing.T) {
		scriptValue(t, publishScrpt, "REFUSED", "2")
		requireCases(t, publishSuite, "PublicationPreconditions",
			"test_no_release_is_refused",
			"test_an_already_published_release_is_refused",
			"test_no_go_is_refused_even_with_yes")
	})
}

// @ac AC-83
// AC-83: without --yes the publish script is a dry run. It exits 0 and
// flips nothing.
func TestCIGates_PublicationDryRunFlipsNothing(t *testing.T) {
	t.Run("release-ci-gates/AC-83", func(t *testing.T) {
		requireCases(t, publishSuite, "PublicationPreconditions", "test_a_dry_run_flips_nothing")
	})
}

// @ac AC-84
// AC-84: an asset or a manifest replaced between the verdict and the flip is
// refused with exit 2, and the draft stays a draft.
func TestCIGates_PublicationRefusesAChangedDraft(t *testing.T) {
	t.Run("release-ci-gates/AC-84", func(t *testing.T) {
		scriptValue(t, publishScrpt, "REFUSED", "2")
		requireCases(t, publishSuite, "PublicationRefusesAChangedDraft",
			"test_an_asset_replaced_between_go_and_the_flip_is_refused",
			"test_a_manifest_changed_between_go_and_the_flip_is_refused")
	})
}

// @ac AC-85
// AC-85: a change seen after the flip is reported as CHANGED, exit 3, and
// never as success: an asset that changed, or a tag that moved.
func TestCIGates_PublicationReportsAChangeAfterTheFlip(t *testing.T) {
	t.Run("release-ci-gates/AC-85", func(t *testing.T) {
		scriptValue(t, publishScrpt, "CHANGED", "3")
		requireCases(t, publishSuite, "PublicationRefusesAChangedDraft",
			"test_a_change_after_the_flip_is_reported_as_changed_not_success",
			"test_a_tag_moved_after_the_flip_is_reported_as_changed")
	})
}

// @ac AC-21
// AC-21: evidence gathered for one candidate is STALE against another: a
// release candidate's review and fleet attestation against the GA candidate,
// and a GA candidate's against its replacement.
func TestCIGates_NothingIsInherited(t *testing.T) {
	t.Run("release-ci-gates/AC-21", func(t *testing.T) {
		scriptValue(t, statusScript, "STALE", "STALE")
		requireCases(t, statusSuite, "StaleEvidenceInTheGAFlow",
			"test_the_rc_documentation_review_is_stale_against_the_ga_tag",
			"test_an_rc_fleet_attestation_is_stale_against_the_ga_digests",
			"test_a_ga_review_of_a_replaced_candidate_is_stale_against_the_replacement",
			"test_a_ga_fleet_attestation_of_a_replaced_candidate_is_stale")
	})
}

// @ac AC-86
// AC-86: the evaluator's source has no promotion flag, no inherited-verdict
// field and no carry-forward function.
func TestCIGates_EvaluatorHasNoPromotionPath(t *testing.T) {
	t.Run("release-ci-gates/AC-86", func(t *testing.T) {
		requireCases(t, statusSuite, "StaleEvidenceInTheGAFlow",
			"test_the_evaluator_has_no_promotion_or_inheritance_path")
	})
}

// @ac AC-23
// AC-23: the tag-identity gate passes when the tag on origin names the
// evaluated commit. The tag is read through the API, and an annotated tag
// is dereferenced to its commit.
func TestCIGates_TagIdentityPassesOnTheEvaluatedCommit(t *testing.T) {
	t.Run("release-ci-gates/AC-23", func(t *testing.T) {
		scriptValue(t, statusScript, "PASS", "PASS")
		requireCases(t, statusSuite, "TagIdentityIsCheckedOnOrigin",
			"test_matching_commits_pass",
			"test_an_annotated_tag_is_dereferenced_to_its_commit",
			"test_a_lightweight_tag_resolves_directly")
	})
}

// @ac AC-87
// AC-87: the tag-identity gate FAILs and names both commits when origin
// names another commit.
func TestCIGates_TagIdentityFailsOnAMovedTag(t *testing.T) {
	t.Run("release-ci-gates/AC-87", func(t *testing.T) {
		scriptValue(t, statusScript, "FAIL", "FAIL")
		requireCases(t, statusSuite, "TagIdentityIsCheckedOnOrigin",
			"test_a_moved_or_stale_tag_fails_and_names_both_commits")
	})
}

// @ac AC-90
// AC-90: the tag-identity gate is ERROR when the tag cannot be read on
// origin.
func TestCIGates_TagIdentityErrorsOnAnUnreadableTag(t *testing.T) {
	t.Run("release-ci-gates/AC-90", func(t *testing.T) {
		scriptValue(t, statusScript, "ERROR", "ERROR")
		requireCases(t, statusSuite, "TagIdentityIsCheckedOnOrigin",
			"test_an_unreadable_tag_is_an_error_not_a_pass")
	})
}

// @ac AC-88
// AC-88: the publish script refuses, with exit 2 and no request sent, a tag
// that names another commit than the verdict's, and a tag that moved between
// the verdict and the flip.
func TestCIGates_PublicationRefusesAMovedTag(t *testing.T) {
	t.Run("release-ci-gates/AC-88", func(t *testing.T) {
		scriptValue(t, publishScrpt, "REFUSED", "2")
		requireCases(t, publishSuite, "PublicationRefusesAChangedDraft",
			"test_a_tag_that_never_matched_the_verdict_is_refused",
			"test_a_tag_moved_between_go_and_the_flip_is_refused")
	})
}
