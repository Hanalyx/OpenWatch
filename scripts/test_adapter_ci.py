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


def hosted_body(server=False):
    text = (ROOT / ".github/workflows/go-ci.yml").read_text()
    name = "internal/server" if server else "every package except internal/server"
    step = text.split("      - name: go test (race + json), " + name + "\n", 1)[1]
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
            def __init__(self, root, failed_phase):
                super().__init__(root)
                self.failed_phase = failed_phase
                self.outputs = []

            def capture(self, cmd, cwd=None):
                if cmd == ["go", "list", "./..."]:
                    return 0, "\n".join(PACKAGES)
                return super().capture(cmd, cwd)

            def run(self, cmd, cwd=None, env=None, stdout=None, merge_stderr=False):
                if cmd[:2] == ["go", "test"]:
                    self.outputs.append((cmd, env, Path(stdout)))
                    server = "./internal/server/" in cmd
                    packages = [local.cs.SERVER_PKG] if server else [p for p in PACKAGES if p in cmd]
                    phase = "server" if server else "others"
                    action = "fail" if phase == self.failed_phase else "pass"
                    name = "TestAudit/system-audit-emission/AC-27" if server and tagged(cmd) else "TestControl"
                    Path(stdout).write_text("".join(local.stream(p, [(name, action, None)]) for p in packages))
                    self.calls.append((cmd, env))
                    return 17 if phase == self.failed_phase else 0
                return super().run(cmd, cwd, env, stdout, merge_stderr)

        for failed_phase in (None, "server", "others"):
            with self.subTest(failed_phase=failed_phase), tempfile.TemporaryDirectory() as directory:
                run = Path(directory)
                probe = Probe(ROOT, failed_phase)
                self.assertEqual(local.cs.run_go_tests(probe, run), 0 if failed_phase is None else 1)
                self.assertEqual(len(probe.outputs), 2)
                server, others = probe.outputs
                self.assertTrue(tagged(server[0]), "local server acceptance omits tagged audit evidence")
                self.assertTrue(tagged(others[0]), "local acceptance omits adapter tests")
                self.assertTrue(all("GOFLAGS" not in env for _, env, _ in probe.outputs))
                self.assertEqual(server[2], run / "go-test-server.json")
                self.assertEqual(others[2], run / "go-test.json")
                self.assertEqual((run / "go-packages.txt").read_text().splitlines(), PACKAGES)
                self.assertEqual([p for p in PACKAGES if p in others[0]], PACKAGES[:2])
                server_events = [json.loads(line) for line in server[2].read_text().splitlines()]
                self.assertEqual({e["Package"] for e in server_events}, {local.cs.SERVER_PKG})
                self.assertTrue(any(e.get("Test") == "TestAudit/system-audit-emission/AC-27" for e in server_events))
                (run / "vitest-junit.xml").write_text('<testsuites><testsuite><testcase name="v"/></testsuite></testsuites>')
                checker_path = run / "scripts/check-test-streams.py"
                checker_path.parent.mkdir()
                checker_path.write_bytes((ROOT / "scripts/check-test-streams.py").read_bytes())
                # Check the real routing code, without running Specter on fake results.
                probe.repo = run
                local.cs.run_gate("test-streams", probe, run)
                local.cs.run_gate("specter-coverage", probe, run)
                checker = next(c for c, _ in probe.calls if "--others" in c)
                ingest = next(c for c, _ in probe.calls if c[:2] == ["specter", "ingest"])
                for path in (str(server[2]), str(others[2])):
                    self.assertIn(path, checker)
                    self.assertIn(path, ingest)
                complete = subprocess.run(checker, cwd=ROOT, capture_output=True, text=True, timeout=30)
                self.assertEqual(complete.returncode, 0, complete.stdout + complete.stderr)
                accounting = local.cs.summarize_streams(run)
                failed = 1 if failed_phase == "server" else 2 if failed_phase == "others" else 0
                self.assertEqual(accounting, {"passed": 3 - failed, "failed": failed,
                                             "not_run": {}, "unexpected_not_run": {}})

    def test_hosted_command_execution_and_existing_stream_route(self):
        self.hosted_execution(server=False)

    def test_hosted_server_command_execution_and_existing_stream_route(self):
        self.hosted_execution(server=True)

    def hosted_execution(self, server):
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
                        tagged = '-tags=openwatch_adapter_fixture' in args
                        is_server = './internal/server/' in args
                        chosen = packages[-1:] if is_server else [p for p in packages if p in args]
                        action = 'fail' if int(os.environ['STUB_TEST_EXIT']) else 'pass'
                        name = 'TestAudit/system-audit-emission/AC-27' if is_server and tagged else 'TestControl'
                        for package in chosen:
                            print(json.dumps({'Package': package, 'Test': name, 'Action': action}))
                            print(json.dumps({'Package': package, 'Action': action}))
                        sys.exit(int(os.environ['STUB_TEST_EXIT']))
                    else:
                        sys.exit(99)
                    '''))
                executable.chmod(0o755)
                body = hosted_body(server)
                for name in ("go-packages.txt", "go-test.json", "go-test-server.json"):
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
                expected = PACKAGES[-1:] if server else PACKAGES[:2]
                if server:
                    self.assertIn("./internal/server/", tests[0])
                    self.assertFalse(any(p in tests[0] for p in PACKAGES[:2]))
                    self.assertFalse(any(c[:2] == ["list", "./..."] for c in commands))
                else:
                    self.assertEqual([p for p in PACKAGES if p in tests[0]], expected)
                    self.assertEqual((run / "go-packages.txt").read_text().splitlines(), PACKAGES)
                stream = "go-test-server.json" if server else "go-test.json"
                events = [json.loads(line) for line in (run / stream).read_text().splitlines()]
                self.assertEqual([e["Package"] for e in events if "Test" not in e], expected)
                if server:
                    self.assertTrue(any(e.get("Test") == "TestAudit/system-audit-emission/AC-27" for e in events))
                self.assertFalse((run / ("go-test.json" if server else "go-test-server.json")).exists())
                self.assertFalse(any(tagged(c) for c in commands if c[0] != "test"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
