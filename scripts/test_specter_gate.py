#!/usr/bin/env python3
"""Guards for scripts/specter-gate.py.

Standard library only, and run under `python3 -S`, because the gate it tests
declares itself dependency-free and CI installs no Python packages.

Both classes here exist because the gate had a false-green path that looked
fine by inspection:

  * It parsed Specter's JSON and never looked at the exit status, so a run
    that failed while printing a zeroed summary passed.
  * Its .tsx title scan was a raw regex, so a commented-out decoy carrying the
    token kept the gate green while the real test had lost it.

A third false-green path was a spec file whose id specter.yaml never listed.
Specter counts the files, so such a spec passed every stage while its criteria
went ungated (OW-OW-189). The registry guards below run against a COPY of the
manifest and specs/, never the real tree, so a planted file cannot race another
test reading the tree (OW-OW-188).
"""

import contextlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
GATE = REPO / "scripts" / "specter-gate.py"

_spec = importlib.util.spec_from_file_location("specter_gate", GATE)
gate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gate)

TOKEN = "frontend-demo/AC-01"


class ReachabilityGateRejectsWhatIsNotACollectedTitle(unittest.TestCase):
    """Drives check_tsx_reachability itself, not a helper it happens to call.

    An earlier version of this file exercised the title scanner directly, so
    replacing the whole reachability check with a no-op left every test green.
    These write real .test.tsx files into a temporary root and feed the
    collected-title map the runner would have produced.

    The decoys matter because two hand-written scanners were wrong about them:
    a raw regex accepted a commented-out test, and the lexer that replaced it
    read `return /test("...")/` as an executable call.
    """

    TOKEN = "frontend-demo/AC-01"

    def run_gate(self, body, collected):
        """Write one annotated .test.tsx and run the real check over it."""
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            f = root / "demo.test.tsx"
            f.write_text("// @spec frontend-demo\n//\n// @ac AC-01\n" + body)
            titles = {str(f.resolve()): list(collected)}
            try:
                gate.check_tsx_reachability(root=root, titles_by_file=titles)
                return True
            except SystemExit:
                return False

    def test_a_collected_title_passes(self):
        self.assertTrue(self.run_gate(
            f'test("{self.TOKEN} — real", () => {{}});\n', [f"{self.TOKEN} — real"]))

    def test_no_collected_title_fails(self):
        self.assertFalse(self.run_gate(
            'test("some other name", () => {});\n', ["some other name"]))

    def test_a_line_comment_decoy_fails(self):
        # The source LOOKS annotated and covered; the runner collected only
        # the real, untokened title.
        self.assertFalse(self.run_gate(
            f'// test("{self.TOKEN}", () => {{}})\ntest("real", () => {{}});\n',
            ["real"]))

    def test_a_block_comment_decoy_fails(self):
        self.assertFalse(self.run_gate(
            f'/* test("{self.TOKEN}", () => {{}}) */\ntest("real", () => {{}});\n',
            ["real"]))

    def test_an_ordinary_string_decoy_fails(self):
        self.assertFalse(self.run_gate(
            f'const s = \'test("{self.TOKEN}")\';\ntest("real", () => {{}});\n',
            ["real"]))

    def test_a_regex_after_return_decoy_fails(self):
        # The exact shape that defeated the hand-written lexer: a `/` after
        # `return` read as division, then the regex body lexed as code.
        self.assertFalse(self.run_gate(
            'function f() {\n  return /test("frontend-demo\\/AC-01")/;\n}\n'
            'test("real", () => {});\n',
            ["real"]))

    def test_an_unannotated_file_is_ignored(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "x.test.tsx").write_text('test("no annotations here", () => {});\n')
            try:
                gate.check_tsx_reachability(root=root, titles_by_file={})
            except SystemExit:
                self.fail("a file with no @spec must not be checked")


class SummaryDoesNotOutrankExitStatus(unittest.TestCase):
    """A clean summary from a failed run must not pass.

    The gate shells out to `specter`, so the fake below is a `specter` earlier
    on PATH that prints {"errors":0,"warnings":0,"info":0} and exits 1. That
    is the shape the old code accepted.
    """

    def _fake_specter(self, tmp, exit_code, summary):
        d = Path(tmp)
        (d / "specter").write_text(
            "#!/usr/bin/env python3\n"
            "import sys, json\n"
            "if '--version' in sys.argv:\n"
            "    print('specter version ' + open(%r).read().strip()); sys.exit(0)\n"
            "if '--json' in sys.argv:\n"
            "    print(json.dumps({'diagnostics': None, 'summary': %r}))\n"
            "    sys.exit(%d)\n"
            "print('coverage'); sys.exit(0)\n"
            % (str(REPO / ".specter-version"), summary, exit_code)
        )
        (d / "specter").chmod(0o755)
        env = dict(os.environ, PATH=f"{d}:{os.environ['PATH']}")
        # --only annotations: this class is about the summary-versus-exit-code
        # rule, and CI runs this file BEFORE `npm ci`, so nothing here may
        # depend on a Vitest collection.
        return subprocess.run([sys.executable, "-S", str(GATE), "--only", "annotations"],
                              capture_output=True, text=True, env=env, cwd=REPO)

    def test_clean_json_with_a_nonzero_exit_fails(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            r = self._fake_specter(tmp, 1, {"errors": 0, "warnings": 0, "info": 0})
        self.assertNotEqual(r.returncode, 0,
                            "a failed specter run reporting a clean summary must not pass")
        self.assertIn("does not describe the run", r.stdout + r.stderr)

    def test_clean_json_with_a_zero_exit_passes_this_stage(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            r = self._fake_specter(tmp, 0, {"errors": 0, "warnings": 0, "info": 0})
        self.assertIn("annotations clean", r.stdout)


class EveryStageIsWiredIntoMain(unittest.TestCase):
    """main() must call every stage, proven WITHOUT frontend dependencies.

    An earlier version of this guard ran the whole gate and skipped when
    Vitest was unavailable. CI runs this file before `npm ci`, so the skip
    fired there and deleting the .tsx stage from main() passed a clean build.
    A guard that opts out on the machine it is meant to protect is not a
    guard.

    Stubbing the four stage functions removes every external dependency, so
    this can never skip.
    """

    def dispatch(self, argv):
        calls = []
        originals = {}
        names = ("check_version", "check_registry", "check_annotations",
                 "check_tsx_reachability", "check_structural_coverage")
        for n in names:
            originals[n] = getattr(gate, n)
            setattr(gate, n, (lambda n: lambda *a, **k: calls.append(n))(n))
        try:
            gate.main(argv)
        finally:
            for n, fn in originals.items():
                setattr(gate, n, fn)
        return calls

    def test_a_full_run_calls_every_stage_exactly_once(self):
        calls = self.dispatch([])
        for stage in ("check_version", "check_registry", "check_annotations",
                      "check_tsx_reachability", "check_structural_coverage"):
            self.assertEqual(calls.count(stage), 1,
                             f"main() called {stage} {calls.count(stage)} times; "
                             "every stage must run exactly once")

    def test_only_tsx_runs_that_stage_alone(self):
        calls = self.dispatch(["--only", "tsx"])
        self.assertEqual(calls, ["check_tsx_reachability"])

    def test_each_named_stage_dispatches_to_itself(self):
        for stage, fn in (
            ("version", "check_version"),
            ("registry", "check_registry"),
            ("annotations", "check_annotations"),
            ("tsx", "check_tsx_reachability"),
            ("coverage", "check_structural_coverage"),
        ):
            with self.subTest(stage=stage):
                self.assertEqual(self.dispatch(["--only", stage]), [fn])

    def test_an_unknown_stage_is_refused(self):
        with self.assertRaises(SystemExit):
            self.dispatch(["--only", "nonsense"])


class CollectedTitlesDoNotCrossFiles(unittest.TestCase):
    """Two files may share a basename. Their titles must not."""

    TOKEN = "frontend-demo/AC-01"

    def test_a_same_named_file_elsewhere_does_not_satisfy_an_annotation(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a = root / "a" / "demo.test.tsx"
            b = root / "b" / "demo.test.tsx"
            for f in (a, b):
                f.parent.mkdir(parents=True)
                f.write_text("// @spec frontend-demo\n//\n// @ac AC-01\n"
                             'test("whatever", () => {});\n')
            # The token was collected for a/ only. b/ must still fail.
            titles = {str(a.resolve()): [f"{self.TOKEN} — real"]}
            with self.assertRaises(SystemExit):
                gate.check_tsx_reachability(root=root, titles_by_file=titles)

    def test_the_file_that_owns_the_title_passes_alone(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a = root / "a" / "demo.test.tsx"
            a.parent.mkdir(parents=True)
            a.write_text("// @spec frontend-demo\n//\n// @ac AC-01\n"
                         'test("whatever", () => {});\n')
            titles = {str(a.resolve()): [f"{self.TOKEN} — real"]}
            gate.check_tsx_reachability(root=root, titles_by_file=titles)


class RegistryMatchesSpecFiles(unittest.TestCase):
    """Every spec file's id is listed in specter.yaml, and every listed id has a file.

    Each case copies specter.yaml and specs/ into a temporary root and changes
    only the copy. The real tree is read, never written.
    """

    DEMO_ID = "release-registry-demo"
    DEMO_PATH = "specs/release/registry-demo.spec.yaml"

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        shutil.copy2(REPO / "specter.yaml", self.root / "specter.yaml")
        shutil.copytree(REPO / "specs", self.root / "specs")

    def tearDown(self):
        self._tmp.cleanup()

    def gate(self):
        """Run the real stage over the copy. Return (passed, combined output)."""
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                gate.check_registry(root=self.root)
                passed = True
            except SystemExit:
                passed = False
        return passed, out.getvalue() + err.getvalue()

    def plant_spec(self, spec_id=DEMO_ID, rel=DEMO_PATH, body=None):
        f = self.root / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        if body is None:
            body = f"spec:\n  id: {spec_id}\n  version: \"1.0.0\"\n"
        f.write_text(body)

    def register(self, spec_id=DEMO_ID):
        """List an id first in the copy's default domain."""
        m = self.root / "specter.yaml"
        text = m.read_text()
        anchor = "    default:\n"
        i = text.index(anchor)
        j = text.index("        specs:\n", i) + len("        specs:\n")
        m.write_text(text[:j] + f"            - {spec_id}\n" + text[j:])

    def test_the_copied_tree_passes(self):
        passed, out = self.gate()
        self.assertTrue(passed, out)
        self.assertIn("registry matches", out)

    def test_an_unregistered_spec_fails_and_is_named(self):
        self.plant_spec()
        passed, out = self.gate()
        self.assertFalse(passed, "an unregistered spec file must fail the gate")
        self.assertIn(self.DEMO_ID, out)
        self.assertIn(self.DEMO_PATH, out)
        self.assertIn("not registered", out)

    def test_the_same_spec_passes_once_registered(self):
        self.plant_spec()
        self.register()
        passed, out = self.gate()
        self.assertTrue(passed, out)

    def test_a_listed_id_with_no_file_fails_and_is_named(self):
        self.register("release-registry-gone")
        passed, out = self.gate()
        self.assertFalse(passed, "a dangling registry entry must fail the gate")
        self.assertIn("release-registry-gone", out)
        self.assertIn("no spec file", out)

    def test_every_finding_is_named_not_only_the_first(self):
        self.plant_spec()
        self.plant_spec("release-registry-demo-two", "specs/release/registry-demo-two.spec.yaml")
        self.register("release-registry-gone")
        passed, out = self.gate()
        self.assertFalse(passed)
        for name in (self.DEMO_ID, "release-registry-demo-two", "release-registry-gone"):
            self.assertIn(name, out)

    def test_an_id_in_a_second_domain_counts(self):
        self.plant_spec()
        text = (self.root / "specter.yaml").read_text()
        i = text.index("\nsettings:")
        extra = (f"\n    second:\n        description: a second domain\n"
                 f"        specs:\n            - {self.DEMO_ID}")
        (self.root / "specter.yaml").write_text(text[:i] + extra + text[i:])
        passed, out = self.gate()
        self.assertTrue(passed, out)

    def test_a_specs_list_outside_domains_does_not_register(self):
        # Only a domain's specs: list registers a spec. The same key under
        # any other top-level section is not a registration.
        self.plant_spec()
        m = self.root / "specter.yaml"
        m.write_text(m.read_text().rstrip("\n")
                     + f"\nextra:\n    specs:\n        - {self.DEMO_ID}\n")
        passed, out = self.gate()
        self.assertFalse(passed, "an id listed outside domains must not count as registered")
        self.assertIn(f"not registered: {self.DEMO_ID}", out)

    def test_an_unreadable_registry_entry_is_refused(self):
        # An entry the parser cannot read must stop the gate with the line,
        # not end the list and leave the ids after it unread.
        m = self.root / "specter.yaml"
        text = m.read_text()
        m.write_text(text.replace("        specs:\n", "        specs:\n            - Not_A_Spec_Id\n", 1))
        passed, out = self.gate()
        self.assertFalse(passed)
        self.assertIn("cannot read the registry entry", out)
        self.assertIn("Not_A_Spec_Id", out)

    def test_a_spec_file_without_a_readable_id_fails(self):
        self.plant_spec(body="spec:\n  title: no id here\n")
        passed, out = self.gate()
        self.assertFalse(passed, "a spec file whose id cannot be read must not be skipped")
        self.assertIn(self.DEMO_PATH, out)

    def test_a_registry_read_as_empty_fails(self):
        # A format change that leaves the parser reading nothing must fail,
        # not report every file unregistered or, worse, nothing at all.
        (self.root / "specter.yaml").write_text("schema_version: 1\ndomains:\n    default:\n        description: x\n")
        shutil.rmtree(self.root / "specs")
        (self.root / "specs").mkdir()
        passed, out = self.gate()
        self.assertFalse(passed)
        self.assertIn("0 registered", out)

    def test_an_inline_specs_list_is_refused(self):
        m = self.root / "specter.yaml"
        text = m.read_text()
        m.write_text(text.replace("        specs:\n", f"        specs: [{self.DEMO_ID}]\n        other:\n", 1))
        passed, out = self.gate()
        self.assertFalse(passed)
        self.assertIn("one `- <id>` per line", out)


class GateIsStandardLibraryOnly(unittest.TestCase):
    def test_the_gate_imports_no_third_party_module(self):
        r = subprocess.run([sys.executable, "-S", "-c",
                            f"import importlib.util as u;"
                            f"s=u.spec_from_file_location('g', {str(GATE)!r});"
                            f"m=u.module_from_spec(s);s.loader.exec_module(m)"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0,
                         f"the gate does not import under -S:\n{r.stderr[-2000:]}")


if __name__ == "__main__":
    unittest.main(verbosity=2, argv=[sys.argv[0]])
