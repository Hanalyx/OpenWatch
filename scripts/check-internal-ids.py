#!/usr/bin/env python3
"""Refuse internal tracker ids in what this public repository puts on GitHub.

The repository is public. Internal tracker ids (Context Plane request ids
and Project Tracker item ids) must not appear in a branch name, a pull
request title or body, or a new commit message. The tracker links to the
pull request number instead. File contents and existing history are out of
scope.

An id is a project symbol, optionally a second symbol, then a number:
OW-12, OW-OW-12, HP-OW-12. The symbols are the official project symbols,
HP, KN, OW and SP, and nothing else: CP is left out on purpose, because NIST
SP 800-53 names its contingency planning controls CP-1 to CP-13, and this
is a compliance product. An id may be followed by a slug
(OW-OW-12-some-slug); the id part is what is reported.

Usage:
    python3 -S scripts/check-internal-ids.py branch NAME
    python3 -S scripts/check-internal-ids.py text --label "PR title" [--file PATH]   (stdin by default)
    python3 -S scripts/check-internal-ids.py commit-msg FILE
    python3 -S scripts/check-internal-ids.py pre-push

Branch names match in any case, between `/ _ . -` or the ends of the name.
Text matches upper case on word boundaries. Spec criteria (AC-07, C-12),
CVE ids, Go versions, NIST SP 800 and SP 1800 controls (SP-800-53) and pull
request numbers (#1234) are not ids and pass.

The report names each token and where it is, never the text around it.

Exit codes: 0 clean, 1 an id was found, 2 usage error.

Used by the internal-ids gate of scripts/ci-strict.py, which loads this
file and calls find_in_branch and find_in_text, and by the commit-msg and
pre-push hooks in .pre-commit-config.yaml. Rule: .github/BRANCH_MANAGEMENT.md.
"""

import argparse
import os
import re
import subprocess
import sys
from typing import NamedTuple

# The official project symbols. Add a symbol here when a project gets one.
# Not CP: NIST SP 800-53 contingency planning controls are CP-1 to CP-13.
PREFIXES = ("HP", "KN", "OW", "SP")

_P = "|".join(PREFIXES)
_ID = rf"(?:{_P})(?:-(?:{_P}))?-[0-9]+"

# Text: upper case, on word boundaries.
TEXT_RE = re.compile(rf"\b{_ID}\b")
# Branch: any case, bounded by a separator or either end of the name.
_SEP = r"/_.\-"
BRANCH_RE = re.compile(rf"(?<![^{_SEP}]){_ID}(?![^{_SEP}])", re.IGNORECASE)

# NIST Special Publications are cited as SP-800-53 or SP-1800-26. The id
# pattern matches their first two parts, so a single-symbol SP match on the
# 800 or 1800 series followed by -<digits> is a NIST control, not an id.
_NIST_SERIES = {"800", "1800"}
_NIST_TAIL = re.compile(r"-[0-9]")

HINT = ("Internal tracker ids must not appear on GitHub in branch names, pull request "
        "titles or bodies, or commit messages. See .github/BRANCH_MANAGEMENT.md.")

SCISSORS = "# ------------------------ >8 ------------------------"


class Finding(NamedTuple):
    token: str
    line: int
    col: int


def _is_nist(m: "re.Match[str]") -> bool:
    parts = m.group(0).upper().split("-")
    return (len(parts) == 2 and parts[0] == "SP" and parts[1] in _NIST_SERIES
            and _NIST_TAIL.match(m.string, m.end()) is not None)


def _scan(regex: "re.Pattern[str]", line: str, lineno: int) -> list[Finding]:
    return [Finding(m.group(0), lineno, m.start() + 1)
            for m in regex.finditer(line) if not _is_nist(m)]


def find_in_text(text: str) -> list[Finding]:
    found: list[Finding] = []
    for n, line in enumerate(text.splitlines(), 1):
        found.extend(_scan(TEXT_RE, line, n))
    return found


def find_in_branch(name: str) -> list[Finding]:
    if name.startswith("refs/heads/"):
        name = name[len("refs/heads/"):]
    return _scan(BRANCH_RE, name, 1)


def find_in_commit_message(msg: str) -> list[Finding]:
    """Text mode over the lines git keeps: no comment lines, nothing after the
    scissors line of a verbose commit. Line numbers stay those of the file."""
    found: list[Finding] = []
    for n, line in enumerate(msg.splitlines(), 1):
        if line == SCISSORS:
            break
        if line.startswith("#"):
            continue
        found.extend(_scan(TEXT_RE, line, n))
    return found


def _report(found: list[Finding], where: str, with_position: bool = True) -> int:
    if not found:
        return 0
    for f in found:
        if with_position:
            print(f'{where} line {f.line}, column {f.col}: "{f.token}"')
        else:
            print(f'{where}: "{f.token}"')
    print(HINT, file=sys.stderr)
    return 1


def _current_branch() -> str:
    try:
        out = subprocess.run(["git", "symbolic-ref", "-q", "HEAD"],
                             capture_output=True, text=True, check=False)
    except OSError:
        return ""
    return out.stdout.strip()


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Refuse internal tracker ids on GitHub.")
    sub = ap.add_subparsers(dest="mode", required=True)
    b = sub.add_parser("branch", help="check a branch name")
    b.add_argument("name")
    t = sub.add_parser("text", help="check text from --file or stdin")
    t.add_argument("--label", required=True, help="what the text is, for the report")
    t.add_argument("--file")
    c = sub.add_parser("commit-msg", help="check a commit message file (the commit-msg hook)")
    c.add_argument("file")
    sub.add_parser("pre-push", help="check the pushed branch names (the pre-push hook)")
    args = ap.parse_args(argv)

    if args.mode == "branch":
        return _report(find_in_branch(args.name), "branch name", with_position=False)
    if args.mode == "text":
        if args.file:
            with open(args.file, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        else:
            text = sys.stdin.read()
        return _report(find_in_text(text), args.label)
    if args.mode == "commit-msg":
        with open(args.file, encoding="utf-8", errors="replace") as fh:
            return _report(find_in_commit_message(fh.read()), "commit message")
    # pre-push: pre-commit sets both refs; a refspec can rename on the way.
    names = {os.environ.get("PRE_COMMIT_LOCAL_BRANCH", ""), os.environ.get("PRE_COMMIT_REMOTE_BRANCH", "")}
    names.discard("")
    if not names:
        names = {_current_branch()} - {""}
    found = [f for n in sorted(names) for f in find_in_branch(n)]
    return _report(found, "branch name", with_position=False)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
