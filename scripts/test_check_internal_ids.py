#!/usr/bin/env python3
"""Tests for the internal tracker id checker.

    python3 -S scripts/test_check_internal_ids.py

The repository is public. Internal tracker ids must not reach GitHub in a
branch name, a pull request title or body, or a new commit message. These
tests pin what the checker flags, what it must leave alone (spec criteria,
CVE ids, Go versions, NIST SP 800 controls, pull request numbers), and that
its report names the token and where it is, never the surrounding text.

The ids in this file are synthetic examples in the shape the checker
refuses. They are test data, not references.
"""

import importlib.util
import io
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

_here = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("check_internal_ids", _here / "check-internal-ids.py")
cii = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cii)

SCRIPT = _here / "check-internal-ids.py"


def tokens(found):
    return [f.token for f in found]


class TextMode(unittest.TestCase):
    def test_flags_single_and_two_part_ids(self):
        for text, want in [
            ("fix the scan path (OW-96)", ["OW-96"]),
            ("see OW-OW-198 for the cause", ["OW-OW-198"]),
            ("engine change KN-359", ["KN-359"]),
            ("filed as SP-SP-055", ["SP-SP-055"]),
            ("platform request HP-OW-12.", ["HP-OW-12"]),
            ("OW-1 and KN-2", ["OW-1", "KN-2"]),
            ("ends with an id: OW-12", ["OW-12"]),
            ("OW-96's follow-up", ["OW-96"]),
            ("the Context Plane's own CP-12", ["CP-12"]),
            ("two-part CP-OW-3 and OW-CP-4", ["CP-OW-3", "OW-CP-4"]),
            ("an id with its slug OW-OW-224-scan-history", ["OW-OW-224"]),
        ]:
            with self.subTest(text=text):
                self.assertEqual(tokens(cii.find_in_text(text)), want)

    def test_leaves_other_identifiers_alone(self):
        for text in [
            "covers AC-07 and C-12 of the spec",
            "patches CVE-2026-1234",
            "built with go1.26.12",
            "maps to NIST SP 800-53 AC-2",
            "maps to SP-800-53 and SP-800-171",
            "merged in #1234",
            "OW_12 is not an id",
            "SHOW-12 is not an id",
            "OW-12x is not an id",
            "ow-12 in lower case is prose, not an id",
            "",
        ]:
            with self.subTest(text=text):
                self.assertEqual(tokens(cii.find_in_text(text)), [])

    def test_reports_line_and_column(self):
        found = cii.find_in_text("first line\nsecond OW-OW-7 here")
        self.assertEqual(len(found), 1)
        self.assertEqual((found[0].line, found[0].col), (2, 8))


class BranchMode(unittest.TestCase):
    def test_flags_ids_in_any_case_between_separators(self):
        for name, want in [
            ("fix/ow-224-x", ["ow-224"]),
            ("feat/OW-OW-12", ["OW-OW-12"]),
            ("fix/kn-359", ["kn-359"]),
            ("chore/x_sp-sp-55_y", ["sp-sp-55"]),
            ("docs/a.hp-ow-3.b", ["hp-ow-3"]),
            ("ow-5-start", ["ow-5"]),
            ("feat/new-Ow-77-thing", ["Ow-77"]),
            ("fix/cp-7-x", ["cp-7"]),
            ("feat/ow-ow-224-scan-history", ["ow-ow-224"]),
        ]:
            with self.subTest(name=name):
                self.assertEqual(tokens(cii.find_in_branch(name)), want)

    def test_leaves_other_branch_names_alone(self):
        for name in [
            "ci/ban-internal-ids",
            "fix/scan-history-failed",
            "feat/sp-800-53-mapping",
            "chore/go1.26.12",
            "fix/cve-2026-1234",
            "test/ac-07-guard",
            "dependabot/go_modules/github.com/hanalyx/kensa-0.14.0",
            "dependabot/npm_and_yarn/frontend/vite-7.1.2",
            "fix/show-12",
            "fix/ow-12x",
            "main",
        ]:
            with self.subTest(name=name):
                self.assertEqual(tokens(cii.find_in_branch(name)), [])

    def test_strips_a_refs_heads_prefix(self):
        self.assertEqual(tokens(cii.find_in_branch("refs/heads/fix/ow-9-a")), ["ow-9"])


class CommitMessageMode(unittest.TestCase):
    def test_ignores_comment_lines_and_the_scissors_diff(self):
        msg = (
            "fix(scans): say a scan failed\n\n"
            "Body text.\n"
            "# Please enter the commit message. OW-1 in a comment is dropped by git.\n"
            "# ------------------------ >8 ------------------------\n"
            "diff --git a/x b/x\n+OW-2 in the verbose diff\n"
        )
        self.assertEqual(tokens(cii.find_in_commit_message(msg)), [])

    def test_flags_subject_and_body(self):
        msg = "fix(scans): say a scan failed (OW-OW-224)\n\nFollows KN-12.\n"
        self.assertEqual(tokens(cii.find_in_commit_message(msg)), ["OW-OW-224", "KN-12"])


class Cli(unittest.TestCase):
    def run_cli(self, *args, stdin="", env=None):
        e = dict(os.environ)
        if env:
            e.update(env)
        return subprocess.run(
            [sys.executable, "-S", str(SCRIPT), *args],
            input=stdin, capture_output=True, text=True, env=e,
        )

    def test_text_reports_token_and_place_only(self):
        surrounding = "the confidential sentence around it"
        r = self.run_cli("text", "--label", "PR body", stdin=f"line one\n{surrounding} OW-OW-198\n")
        self.assertEqual(r.returncode, 1)
        self.assertIn('PR body line 2, column 37: "OW-OW-198"', r.stdout + r.stderr)
        self.assertNotIn(surrounding, r.stdout + r.stderr)

    def test_text_clean_exits_zero(self):
        r = self.run_cli("text", "--label", "PR title", stdin="feat(scans): show the status (#1234)\n")
        self.assertEqual((r.returncode, r.stdout), (0, ""))

    def test_branch(self):
        r = self.run_cli("branch", "fix/ow-224-x")
        self.assertEqual(r.returncode, 1)
        self.assertIn('branch name: "ow-224"', r.stdout + r.stderr)
        self.assertEqual(self.run_cli("branch", "ci/ban-internal-ids").returncode, 0)

    def test_commit_msg_file(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "COMMIT_EDITMSG"
            p.write_text("fix: a thing\n\nSee KN-4.\n")
            r = self.run_cli("commit-msg", str(p))
            self.assertEqual(r.returncode, 1)
            self.assertIn('commit message line 3, column 5: "KN-4"', r.stdout + r.stderr)
            p.write_text("fix: a thing\n\n# OW-1 in a comment\n")
            self.assertEqual(self.run_cli("commit-msg", str(p)).returncode, 0)

    def test_pre_push_reads_pre_commit_branch_env(self):
        r = self.run_cli("pre-push", env={"PRE_COMMIT_LOCAL_BRANCH": "refs/heads/fix/ow-9-a",
                                          "PRE_COMMIT_REMOTE_BRANCH": "refs/heads/fix/ow-9-a"})
        self.assertEqual(r.returncode, 1)
        self.assertIn('"ow-9"', r.stdout + r.stderr)
        r = self.run_cli("pre-push", env={"PRE_COMMIT_LOCAL_BRANCH": "refs/heads/fix/clean",
                                          "PRE_COMMIT_REMOTE_BRANCH": "refs/heads/fix/clean"})
        self.assertEqual(r.returncode, 0)
        # A push that renames on the way (local:remote) is checked on both names.
        r = self.run_cli("pre-push", env={"PRE_COMMIT_LOCAL_BRANCH": "refs/heads/fix/clean",
                                          "PRE_COMMIT_REMOTE_BRANCH": "refs/heads/fix/kn-3-x"})
        self.assertEqual(r.returncode, 1)

    def test_usage_error_exits_two(self):
        self.assertEqual(self.run_cli().returncode, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
