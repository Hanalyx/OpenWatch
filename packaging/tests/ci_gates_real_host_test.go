// @spec release-ci-gates

package packaging_test

import (
	"strings"
	"testing"
)

// Real-host install and upgrade (release-ci-gates C-28). The behavior lives in
// scripts/release-status.py and its scope in release/gates.toml; the cases of
// scripts/test_release_status.py (classes RealHostGates and RealHostManifest)
// drive both. Each criterion names the cases it relies on, and the verdict
// criteria check the value behind the verdict's name.

func realHost(t *testing.T, names ...string) {
	t.Helper()
	requireCases(t, releaseSuite, "RealHostGates", names...)
}

// @ac AC-54
// AC-54: a tag before 0.8.7 reports each real-host gate N/A, naming C-28 and
// v0.8.7, without reading the previous release; release tags parse, and a
// pre-release is its release.
func TestCIGates_RealHostGatesScopeByReleaseType(t *testing.T) {
	t.Run("release-ci-gates/AC-54", func(t *testing.T) {
		scriptValue(t, "scripts/release-status.py", "NA", "N/A")
		realHost(t, "test_a_candidate_before_the_rule_is_not_held_to_it",
			"test_release_versions_parse_and_a_prerelease_is_its_release")
	})
}

// @ac AC-191
// AC-191: v0.9.0 with a real host of all four tested platforms passes on
// every platform row.
func TestCIGates_MinorReleaseNeedsEveryTestedPlatform(t *testing.T) {
	t.Run("release-ci-gates/AC-191", func(t *testing.T) {
		scriptValue(t, "scripts/release-status.py", "PASS", "PASS")
		realHost(t, "test_a_minor_release_passes_with_all_four")
	})
}

// @ac AC-205
// AC-205: a minor release or its candidate without a host for some tested
// platforms reports each of those rows MISSING, naming the platform, and
// passes the others. Each named case is one complete result.
func TestCIGates_MinorReleaseReportsEachMissingPlatform(t *testing.T) {
	t.Run("release-ci-gates/AC-205", func(t *testing.T) {
		scriptValue(t, "scripts/release-status.py", "MISSING", "MISSING")
		realHost(t, "test_a_minor_release_needs_every_tested_platform",
			"test_a_minor_release_missing_one_platform_reports_it",
			"test_a_release_candidate_of_a_minor_release_needs_all_four")
	})
}

// @ac AC-192
// AC-192: v0.8.7 with a rhel9 host and a debian12 host passes both rows: the
// RHEL row and the "ubuntu2404 or debian12" row.
func TestCIGates_PatchReleaseNeedsRhelAndOneDebianFamilyHost(t *testing.T) {
	t.Run("release-ci-gates/AC-192", func(t *testing.T) {
		realHost(t, "test_a_patch_release_needs_rhel_and_one_debian_family_host")
	})
}

// @ac AC-206
// AC-206: v0.8.7 without a RHEL host reports the RHEL row MISSING, naming
// rhel9, and passes the Debian-family row; an AlmaLinux host does not stand
// in for RHEL.
func TestCIGates_PatchReleaseWithoutRhelReportsItMissing(t *testing.T) {
	t.Run("release-ci-gates/AC-206", func(t *testing.T) {
		realHost(t, "test_a_patch_release_without_a_rhel_host_reports_rhel_missing",
			"test_an_almalinux_host_does_not_stand_in_for_rhel_on_a_patch")
	})
}

// @ac AC-207
// AC-207: a wrong attestation in a patch group fails that group rather than
// counting as absent.
func TestCIGates_WrongAttestationFailsItsGroup(t *testing.T) {
	t.Run("release-ci-gates/AC-207", func(t *testing.T) {
		realHost(t, "test_a_wrong_attestation_outranks_an_absent_one_in_a_group")
	})
}

// @ac AC-193
// AC-193: a host must report the platform it stands for: an ID of rocky,
// almalinux, ol or centos fails the RHEL platform, a wrong VERSION_ID fails,
// 24.10 does not match 24.04, and a missing or empty host name fails, each
// naming what the host reported.
func TestCIGates_RealHostMustReportItsPlatform(t *testing.T) {
	t.Run("release-ci-gates/AC-193", func(t *testing.T) {
		scriptValue(t, "scripts/release-status.py", "FAIL", "FAIL")
		realHost(t, "test_a_rebuild_reporting_another_id_cannot_satisfy_rhel",
			"test_the_host_must_report_the_platform_version",
			"test_a_real_host_attestation_names_the_host")
	})
}

// @ac AC-194
// AC-194: a real-host attestation whose artifact name or digest is not in
// the candidate's SHA256SUMS is STALE.
func TestCIGates_RealHostArtifactBindingIsStale(t *testing.T) {
	t.Run("release-ci-gates/AC-194", func(t *testing.T) {
		scriptValue(t, "scripts/release-status.py", "STALE", "STALE")
		realHost(t, "test_artifact_binding_still_applies")
	})
}

// @ac AC-195
// AC-195: an upgrade from the previous published release passes on both
// rows, and the previous release is looked up once.
func TestCIGates_UpgradeStartsFromThePreviousRelease(t *testing.T) {
	t.Run("release-ci-gates/AC-195", func(t *testing.T) {
		realHost(t, "test_an_upgrade_from_the_previous_release_passes")
	})
}

// @ac AC-208
// AC-208: an upgrade from any other version fails its row, naming the
// previous release, and the previous release is looked up once in each case.
func TestCIGates_UpgradeFromAnotherVersionFails(t *testing.T) {
	t.Run("release-ci-gates/AC-208", func(t *testing.T) {
		scriptValue(t, "scripts/release-status.py", "FAIL", "FAIL")
		realHost(t, "test_an_upgrade_from_another_version_fails")
	})
}

// @ac AC-196
// AC-196: when the previous published release cannot be determined, each
// upgrade gate is ERROR, saying so.
func TestCIGates_UnknownPreviousReleaseIsAnError(t *testing.T) {
	t.Run("release-ci-gates/AC-196", func(t *testing.T) {
		scriptValue(t, "scripts/release-status.py", "ERROR", "ERROR")
		realHost(t, "test_an_unknown_previous_release_fails_closed")
	})
}

// @ac AC-197
// AC-197: with no published release before the candidate, each upgrade gate
// is N/A, saying so.
func TestCIGates_NoPreviousReleaseMakesUpgradeNotApplicable(t *testing.T) {
	t.Run("release-ci-gates/AC-197", func(t *testing.T) {
		scriptValue(t, "scripts/release-status.py", "NA", "N/A")
		realHost(t, "test_no_previous_release_makes_the_upgrade_not_applicable")
	})
}

// @ac AC-198
// AC-198: an install attestation never satisfies U3, and an install gate
// never reads the previous release.
func TestCIGates_InstallAttestationNeverProvesAnUpgrade(t *testing.T) {
	t.Run("release-ci-gates/AC-198", func(t *testing.T) {
		realHost(t, "test_an_install_attestation_never_proves_an_upgrade")
	})
}

// @ac AC-199
// AC-199: a broken real-host manifest, a platform without a host identity, or
// a tag that is not vX.Y.Z is ERROR with its cause, never a pass; and
// evaluate() dispatches the real-host kind to these rules.
func TestCIGates_RealHostManifestErrorIsAnError(t *testing.T) {
	t.Run("release-ci-gates/AC-199", func(t *testing.T) {
		scriptValue(t, "scripts/release-status.py", "ERROR", "ERROR")
		realHost(t, "test_a_manifest_error_is_an_error_not_a_pass",
			"test_a_platform_without_a_host_identity_is_an_error",
			"test_evaluate_dispatches_the_real_host_kind")
	})
}

// @ac AC-200
// AC-200: the shipped release/gates.toml declares I3 and U3 as blocking
// real-host gates, applies_from 0.8.7, a host identity on every tested
// platform with rhel9 at ID rhel, and patch groups of RHEL and of
// Debian-family platforms.
func TestCIGates_ShippedManifestDeclaresTheRealHostRule(t *testing.T) {
	t.Run("release-ci-gates/AC-200", func(t *testing.T) {
		requireCases(t, releaseSuite, "RealHostManifest",
			"test_both_gates_are_blocking_real_host_gates",
			"test_the_rule_starts_after_v0_8_6",
			"test_every_tested_platform_declares_its_host_identity",
			"test_a_patch_needs_rhel_and_one_debian_family_platform")
	})
}

// @ac AC-201
// AC-201: Stage 3 of the release runbook, read with white space folded,
// tells the operator which real hosts each release type needs, that the RHEL
// host must report ID=rhel, which attestation kinds and fields to record,
// and that v0.8.6 and earlier report I3 and U3 as N/A.
func TestCIGates_RunbookNamesTheRealHosts(t *testing.T) {
	t.Run("release-ci-gates/AC-201", func(t *testing.T) {
		stage := stage3Text(t)
		for _, want := range []string{
			"**Which real hosts (gates I3 and U3, `release-ci-gates` C-28).**",
			"A release `vX.Y.0`, and each of its `-rc.N` candidates, needs a real host of every tested platform: RHEL 9, AlmaLinux 10, Ubuntu 24.04 LTS and Debian 12.",
			"A patch release `vX.Y.Z` needs one RHEL 9 host and one Ubuntu 24.04 or Debian 12 host.",
			"The RHEL host must be RHEL itself, `ID=rhel` in `/etc/os-release`.",
			"`kind`: `host-clean-install` or `host-upgrade`;",
			"for an upgrade, `upgraded_from`: the previous release's version",
			"v0.8.6 and earlier report I3 and U3 as N/A",
		} {
			if !strings.Contains(stage, want) {
				t.Errorf("Stage 3 of RELEASING.md does not say %q", want)
			}
		}
	})
}
