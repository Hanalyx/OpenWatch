#!/usr/bin/env python3
"""Check adapter test selection and result routing in local and hosted CI."""

import json
import os
import shlex
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

import test_ci_strict as local

ROOT = Path(__file__).resolve().parent.parent
TAG = "openwatch_adapter_fixture"
PACKAGES = ["github.com/Hanalyx/openwatch/internal/ssh",
            "github.com/Hanalyx/openwatch/internal/credprotect", local.cs.SERVER_PKG]


def tagged(args):
    return "-tags=" + TAG in args or any(
        args[i:i + 2] == ["-tags", TAG] for i in range(len(args)))


def hosted_body():
    text = (ROOT / ".github/workflows/go-ci.yml").read_text()
    step = text.split("      - name: go test (race + json), every package except internal/server\n", 1)[1]
    lines = step.split("        run: |\n", 1)[1].splitlines()
    body = []
    for line in lines:
        if line and not line.startswith("          "):
            break
        body.append(line[10:])
    return "\n".join(body) + "\n"


class AdapterCI(unittest.TestCase):
    def test_local_selection_and_existing_stream_route(self):
        class Probe(local.FakeProbe):
            def __init__(self, root, failure):
                super().__init__(root)
                self.failure = failure
                self.outputs = []

            def capture(self, cmd, cwd=None):
                if cmd == ["go", "list", "./..."]:
                    return 0, "\n".join(PACKAGES)
                return super().capture(cmd, cwd)

            def run(self, cmd, cwd=None, env=None, stdout=None, merge_stderr=False):
                if cmd[:2] == ["go", "test"]:
                    self.outputs.append((cmd, env, Path(stdout)))
                    packages = [p for p in PACKAGES if p in cmd or p + "/" in cmd]
                    Path(stdout).write_text("".join(local.stream(p, [("TestControl", "pass", None)]) for p in packages))
                    self.calls.append((cmd, env))
                    return self.failure if PACKAGES[0] in cmd else 0
                return super().run(cmd, cwd, env, stdout, merge_stderr)

        for failure in (0, 17):
            with self.subTest(test_exit=failure), tempfile.TemporaryDirectory() as directory:
                run = Path(directory)
                probe = Probe(ROOT, failure)
                self.assertEqual(local.cs.run_go_tests(probe, run), 0 if failure == 0 else 1)
                self.assertEqual(len(probe.outputs), 2)
                server, others = probe.outputs
                self.assertFalse(tagged(server[0]))
                self.assertTrue(tagged(others[0]), "local acceptance omits adapter tests")
                self.assertNotIn("GOFLAGS", others[1])
                self.assertEqual(server[2], run / "go-test-server.json")
                self.assertEqual(others[2], run / "go-test.json")
                self.assertEqual((run / "go-packages.txt").read_text().splitlines(), PACKAGES)
                self.assertEqual([p for p in PACKAGES if p in others[0]], PACKAGES[:2])
                # Check the real routing code, without running Specter on fake results.
                probe.repo = run
                local.cs.run_gate("test-streams", probe, run)
                local.cs.run_gate("specter-coverage", probe, run)
                checker = next(c for c, _ in probe.calls if "--others" in c)
                ingest = next(c for c, _ in probe.calls if c[:2] == ["specter", "ingest"])
                for path in (str(server[2]), str(others[2])):
                    self.assertIn(path, checker)
                    self.assertIn(path, ingest)

    def test_hosted_command_execution_and_existing_stream_route(self):
        # Execute the workflow shell body with a recording Go process. This
        # checks command arguments and routing, not SSH acceptance behavior.
        for failure in (0, 17):
            with self.subTest(test_exit=failure), tempfile.TemporaryDirectory() as directory:
                run = Path(directory)
                executable = run / "go"
                executable.write_text("#!" + sys.executable + "\n" + textwrap.dedent('''\
                    import json, os, sys
                    args = sys.argv[1:]
                    with open(os.environ['COMMAND_LOG'], 'a') as out:
                        out.write(json.dumps(args) + '\\n')
                    packages = json.loads(os.environ['TEST_PACKAGES'])
                    if args == ['list', './...']:
                        print('\\n'.join(packages))
                    elif args[:2] == ['list', '-m']:
                        print('/fixture/kensa')
                    elif args[0] == 'test':
                        for package in packages:
                            if package in args:
                                print(json.dumps({'Package': package, 'Action': 'pass'}))
                        sys.exit(int(os.environ['STUB_TEST_EXIT']))
                    else:
                        sys.exit(99)
                    '''))
                executable.chmod(0o755)
                body = hosted_body()
                for name in ("go-packages.txt", "go-test.json"):
                    body = body.replace("/tmp/" + name, shlex.quote(str(run / name)))
                env = dict(os.environ, PATH=str(run) + os.pathsep + os.environ.get("PATH", ""),
                           COMMAND_LOG=str(run / "commands.jsonl"),
                           TEST_PACKAGES=json.dumps(PACKAGES), STUB_TEST_EXIT=str(failure))
                env.pop("GOFLAGS", None)
                result = subprocess.run(["bash", "-c", body], cwd=ROOT, env=env,
                                        capture_output=True, text=True, timeout=30)
                self.assertEqual(result.returncode, 0 if failure == 0 else 1, result.stdout + result.stderr)
                commands = [json.loads(line) for line in (run / "commands.jsonl").read_text().splitlines()]
                tests = [c for c in commands if c[0] == "test"]
                self.assertEqual(len(tests), 1)
                self.assertTrue(tagged(tests[0]), "hosted acceptance omits adapter tests")
                self.assertEqual([p for p in PACKAGES if p in tests[0]], PACKAGES[:2])
                events = [json.loads(line) for line in (run / "go-test.json").read_text().splitlines()]
                self.assertEqual([e["Package"] for e in events], PACKAGES[:2])
                self.assertEqual((run / "go-packages.txt").read_text().splitlines(), PACKAGES)
                self.assertFalse(any(tagged(c) for c in commands if c[0] != "test"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
