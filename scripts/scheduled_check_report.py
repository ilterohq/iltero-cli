"""Write the text of the issue that the weekly dependency audit opens.

Usage: python scripts/scheduled_check_report.py --audits FOLDER --run-url URL --output PATH --result PATH

The ``--audits`` folder holds two files for each audited list of packages. ``NAME.json`` is what
``pip-audit --format json`` found, and ``NAME.code`` is its exit code. The folder also holds an empty file named
``finished`` when every list was audited. Anything unexpected in these files counts as an audit that did not finish.

The result file holds one word. ``clean`` means that every audit finished and found nothing, and the text is then empty.
``findings`` means that every audit finished and at least one found a vulnerability. ``unfinished`` means that an audit
did not finish, and the text then lists what the others found.

The last line of the text is a hidden marker, which is a digest (fingerprint) of the findings and of whether every audit
finished. The workflow comments on the open issue only when the issue does not hold that marker yet.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Final

FINISHED_FILE: Final = "finished"
CLEAN: Final = "clean"
FINDINGS: Final = "findings"
UNFINISHED: Final = "unfinished"
# The accepted shapes of a package name, its version and a vulnerability's id. No other text reaches the issue.
_PACKAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")
_LOCKED_VERSION = re.compile(r"[0-9][A-Za-z0-9.+!_-]{0,49}")
_VULNERABILITY_ID = re.compile(r"[A-Z][A-Z0-9]{1,15}-[A-Za-z0-9-]{1,40}")
AUDIT_INTRO: Final = "These packages in `pdm.lock` have a known vulnerability."
AUDIT_NOT_FINISHED: Final = (
    "Part of the dependency audit did not finish, so some vulnerabilities may not be listed. "
    "The run shows what happened."
)


def vulnerabilities(result: Path, code: str) -> tuple[set[str], bool]:
    """Return one table row for each vulnerability in ``result``, and whether that audit finished.

    An audit finished when it checked at least one package, every value has the expected shape, and its exit code is 1
    with a vulnerability or 0 without one. A value with another shape is left out and never hides the others.
    """
    try:
        packages = json.loads(result.read_bytes())["dependencies"]
        found = [(package["name"], package["version"], each["id"]) for package in packages for each in package["vulns"]]
    except (OSError, ValueError, KeyError, TypeError):
        return set(), False
    rows = {f"| {' | '.join(values)} |" for values in found if _is_expected(values)}
    finished = bool(packages) and all(_is_expected(values) for values in found) and code == ("1" if found else "0")
    return rows, finished


def _is_expected(values: tuple[object, object, object]) -> bool:
    patterns = (_PACKAGE, _LOCKED_VERSION, _VULNERABILITY_ID)
    return all(isinstance(v, str) and p.fullmatch(v) is not None for v, p in zip(values, patterns, strict=True))


def read_audits(audits: Path) -> tuple[list[str], bool]:
    """Return the table rows of every audited list, each once, and whether every audit finished."""
    rows: set[str] = set()
    codes = sorted(audits.glob("*.code"))
    finished = bool(codes) and (audits / FINISHED_FILE).is_file()
    for code in codes:
        found, complete = vulnerabilities(code.with_suffix(".json"), code.read_text(encoding="utf-8").strip())
        rows |= found
        finished = finished and complete
    return sorted(rows), finished


def result_name(rows: list[str], finished: bool) -> str:
    if not finished:
        return UNFINISHED
    return FINDINGS if rows else CLEAN


def issue_text(rows: list[str], finished: bool, run_url: str) -> str:
    """Return the issue's text as Markdown, or an empty text after a clean audit."""
    if result_name(rows, finished) == CLEAN:
        return ""
    parts: list[str] = []
    if rows:
        table = "\n".join(["| Package | Version | Known vulnerability |", "| --- | --- | --- |", *rows])
        parts.append(f"{AUDIT_INTRO}\n\n{table}")
    if not finished:
        parts.append(AUDIT_NOT_FINISHED)
    return "\n\n".join([*parts, f"See the run: {run_url}", marker(rows, finished)]) + "\n"


def marker(rows: list[str], finished: bool) -> str:
    """Return the hidden line that identifies these findings and whether every audit finished."""
    digest = hashlib.sha256(json.dumps([rows, finished]).encode()).hexdigest()
    return f"<!-- findings {digest} -->"


def main(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(description="Write the text of the issue that the weekly audit opens.")
    parser.add_argument("--audits", type=Path, required=True, help="the folder with what pip-audit found")
    parser.add_argument("--run-url", required=True, help="the address of the workflow run")
    parser.add_argument("--output", type=Path, required=True, help="where to write the text")
    parser.add_argument("--result", type=Path, required=True, help="where to write clean, findings or unfinished")
    given = parser.parse_args(argv[1:])
    rows, finished = read_audits(given.audits)
    given.output.write_text(issue_text(rows, finished, given.run_url), encoding="utf-8")
    given.result.write_text(f"{result_name(rows, finished)}\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
