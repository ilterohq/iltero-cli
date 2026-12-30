"""The weekly dependency audit: what its issue says, and when the workflow opens, comments on or closes the issue.

The tests run the workflow's own steps, with stand-ins for the programs that reach the network.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "scheduled_check_report.py"
WORKFLOW = ROOT / ".github" / "workflows" / "scheduled-checks.yml"
RUN_URL = "https://github.com/ilterohq/iltero-cli/actions/runs/1"
NOT_FINISHED = "Part of the dependency audit did not finish"

runs_workflow_steps = pytest.mark.skipif(sys.platform == "win32", reason="the workflow's steps run on Linux only")


def _found(*rows: tuple[str, str, str]) -> str:
    """What pip-audit writes as JSON for one clean package and one package for each of ``rows``."""
    packages: list[dict[str, Any]] = [{"name": "clean", "version": "1.0", "vulns": []}]
    packages += [{"name": name, "version": version, "vulns": [{"id": found}]} for name, version, found in rows]
    return json.dumps({"dependencies": packages, "fixes": []})


CLEAN = _found()
AUDIT = _found(("orjson", "3.13.0", "PYSEC-2026-4404"), ("asteval", "1.0.6", "GHSA-9w56-46f6-3qhx"))
OTHER_AUDIT = _found(("ecdsa", "0.19.2", "PYSEC-2026-1325"))


def _report(tmp_path: Path, folder: Path) -> str:
    output = tmp_path / "issue.md"
    arguments = ["--audits", str(folder), "--run-url", RUN_URL, "--output", str(output)]
    arguments += ["--result", str(tmp_path / "result")]
    subprocess.run([sys.executable, "-I", str(SCRIPT), *arguments], check=True)
    return output.read_text(encoding="utf-8")


def _text(tmp_path: Path, audits: dict[str, str], *, finished: bool = True) -> str:
    folder = tmp_path / "audits"
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir()
    for name, found in audits.items():
        (folder / f"{name}.json").write_text(found, encoding="utf-8")
        (folder / f"{name}.code").write_text("0\n" if found == CLEAN else "1\n", encoding="utf-8")
    if finished:
        (folder / "finished").touch()
    return _report(tmp_path, folder)


def _marker(text: str) -> str:
    return text.strip().splitlines()[-1]


def test_nothing_is_written_when_nothing_is_found(tmp_path: Path) -> None:
    assert _text(tmp_path, {"prod": CLEAN, "dev": CLEAN}) == ""


def test_the_issue_lists_each_vulnerability_once(tmp_path: Path) -> None:
    text = _text(tmp_path, {"prod": AUDIT, "dev": AUDIT})
    assert text.count("| asteval | 1.0.6 | GHSA-9w56-46f6-3qhx |") == 1
    assert text.count("| orjson | 3.13.0 | PYSEC-2026-4404 |") == 1
    assert NOT_FINISHED not in text and RUN_URL in text


@pytest.mark.parametrize(
    "unexpected",
    [
        "",
        "[]",
        '{"dependencies": [{"name": "a", "skip_reason": "not on PyPI"}]}',
        _found(("a", "1.0", "@someone [x](https://example.com)")),
    ],
)
def test_an_unexpected_result_is_reported_beside_the_findings_of_the_other_list(
    tmp_path: Path, unexpected: str
) -> None:
    text = _text(tmp_path, {"prod": AUDIT, "dev": unexpected})
    assert NOT_FINISHED in text and "PYSEC-2026-4404" in text
    assert "someone" not in text and "example.com" not in text


def test_an_unexpected_value_never_hides_the_other_findings_of_its_list(tmp_path: Path) -> None:
    text = _text(tmp_path, {"prod": _found(("a", "1.0", "PYSEC-1"), ("@someone", "1.0", "PYSEC-2"))})
    assert "| a | 1.0 | PYSEC-1 |" in text and NOT_FINISHED in text and "someone" not in text


@pytest.mark.parametrize(("found", "code"), [('{"dependencies": []}', "0"), (CLEAN, "1"), (AUDIT, "0")])
def test_an_empty_audit_or_an_exit_code_that_does_not_fit_counts_as_not_finished(
    tmp_path: Path, found: str, code: str
) -> None:
    (tmp_path / "prod.json").write_text(found, encoding="utf-8")
    (tmp_path / "prod.code").write_text(code, encoding="utf-8")
    (tmp_path / "finished").touch()
    text = _report(tmp_path, tmp_path)
    assert NOT_FINISHED in text and ("PYSEC-2026-4404" in text) == (found == AUDIT)


def test_an_audit_that_stopped_early_or_never_started_counts_as_not_finished(tmp_path: Path) -> None:
    assert NOT_FINISHED in _text(tmp_path, {"prod": CLEAN}, finished=False)
    assert NOT_FINISHED in _report(tmp_path, tmp_path / "never-made")
    assert NOT_FINISHED in _text(tmp_path, {})


def test_the_marker_changes_only_with_a_finding_or_an_unfinished_audit(tmp_path: Path) -> None:
    first = _marker(_text(tmp_path, {"prod": AUDIT}))
    assert _marker(_text(tmp_path, {"prod": CLEAN, "dev": AUDIT})) == first
    assert _marker(_text(tmp_path, {"prod": OTHER_AUDIT})) != first
    assert _marker(_text(tmp_path, {"prod": AUDIT, "dev": ""})) != first


def _jobs() -> dict[str, Any]:
    jobs: dict[str, Any] = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]
    return jobs


def _step(job: str, name: str) -> dict[str, Any]:
    (step,) = [step for step in _jobs()[job]["steps"] if name in (step.get("id"), step.get("name"))]
    return dict(step)


def _run_step(tmp_path: Path, step: dict[str, Any], programs: dict[str, str], environment: dict[str, str]) -> None:
    """Run a workflow step the way GitHub does. ``programs`` holds the Python source of each stand-in program."""
    folder = tmp_path / "bin"
    folder.mkdir(exist_ok=True)
    for name, source in programs.items():
        (folder / name).write_text(f"#!{sys.executable}\nimport json, os, sys\n{source}", encoding="utf-8")
        (folder / name).chmod(0o755)
    bash = shutil.which("bash")
    assert bash is not None
    command = [bash, "--noprofile", "--norc", "-eo", "pipefail", "-c", str(step["run"])]
    path = f"{folder}{os.pathsep}{os.environ['PATH']}"
    subprocess.run(command, check=True, env={"PATH": path, **environment}, cwd=ROOT)


# The runtime list has a finding, and the development list is clean or cannot be audited.
PDM = """
print('iltero-schemas==0.1.0')
print('asteval==1.0.6' if '--prod' in sys.argv else 'rich==15.0.0')
print('cryptography==48.0.1; sys_platform == "another"')
"""
PYTHON = "os.execv(sys.executable, [sys.executable, *sys.argv[1:]])\n"
PIP_AUDIT = """
text = open(sys.argv[-1]).read()
output = sys.argv.index('--output') + 1
with open(os.environ['RUNNER_TEMP'] + '/calls', 'a') as calls:
    calls.write(json.dumps([sys.argv[1:output - 1], text]) + '\\n')
if 'rich' in text and os.environ['DEV'] == 'broken':
    sys.exit(1)
found = 'asteval' in text
open(sys.argv[output], 'w').write(os.environ['FOUND' if found else 'CLEAN'])
sys.exit(int(found))
"""


@runs_workflow_steps
@pytest.mark.parametrize("dev", ["clean", "broken"])
def test_the_audit_step_audits_every_list_even_when_the_first_has_a_finding(tmp_path: Path, dev: str) -> None:
    environment = {"RUNNER_TEMP": str(tmp_path), "FOUND": AUDIT, "CLEAN": CLEAN, "DEV": dev}
    _run_step(tmp_path, _step("check", "audit"), {"pdm": PDM, "pip-audit": PIP_AUDIT, "python": PYTHON}, environment)
    calls = [json.loads(line) for line in (tmp_path / "calls").read_text(encoding="utf-8").splitlines()]
    always, output = ["--strict", "--disable-pip", "--no-deps"], ["--format", "json", "--desc", "off"]
    accepted = [word for number in (3552, 3553, 3554) for word in ("--ignore-vuln", f"PYSEC-2026-{number}")]
    elsewhere = 'cryptography==48.0.1; sys_platform == "another"\n'
    assert calls == [
        [always + output, f"iltero-schemas==0.1.0\nasteval==1.0.6\n{elsewhere}"],
        [always + output, f"iltero-schemas==0.1.0\nrich==15.0.0\n{elsewhere}"],
        [always + accepted + output, "cryptography==48.0.1\n"],
    ]
    text = _report(tmp_path, tmp_path / "audits")
    assert "| asteval | 1.0.6 |" in text and (NOT_FINISHED in text) == (dev == "broken")


@runs_workflow_steps
@pytest.mark.parametrize(
    ("name", "refusal"),
    [
        ("prod", "the prod list holds no package"),
        ("dev", "the dev list holds no package"),
        ("other-systems", "the other-systems list holds no package"),
        ("other", "unknown list: other"),
    ],
)
def test_the_audit_refuses_an_empty_list_and_an_unknown_one(tmp_path: Path, name: str, refusal: str) -> None:
    for program, source in (
        ("pdm", "print('# no package')"),
        ("pip-audit", "open('audited', 'w')"),
        ("python", PYTHON),
    ):
        (tmp_path / program).write_text(f"#!{sys.executable}\nimport os, sys\n{source}\n", encoding="utf-8")
        (tmp_path / program).chmod(0o755)
    done = subprocess.run(
        [str(ROOT / "scripts" / "audit-dependencies.sh"), name, str(tmp_path / "list.txt")],
        capture_output=True,
        text=True,
        cwd=tmp_path,
        env={"PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}"},
    )
    assert (done.returncode, done.stderr.strip()) == (2, refusal)
    assert not (tmp_path / "audited").exists()


@runs_workflow_steps
@pytest.mark.parametrize(("audit", "result"), [(CLEAN, "clean"), (AUDIT, "findings"), ("", "unfinished")])
def test_the_report_step_gives_its_result_and_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, audit: str, result: str
) -> None:
    text = _text(tmp_path, {"prod": audit})
    output = tmp_path / "output"
    environment = {"RUNNER_TEMP": str(tmp_path), "GITHUB_OUTPUT": str(output), "RUN_URL": RUN_URL}
    monkeypatch.chdir(ROOT)
    _run_step(tmp_path, _step("check", "report"), {"python": PYTHON}, environment)
    first, opening, *rest = output.read_text(encoding="utf-8").splitlines()
    assert first == f"result={result}" and opening.startswith("report<<")
    assert "\n".join(rest[:-1]).strip() == text.strip() and rest[-1] == opening.removeprefix("report<<")


def test_the_issue_job_reads_the_outputs_of_the_check_job() -> None:
    outputs, read = _jobs()["check"]["outputs"], _step("issue", "Write the issue")["env"]
    for name, variable in (("report", "REPORT"), ("result", "AUDIT_RESULT")):
        assert outputs[name] == f"${{{{ steps.report.outputs.{name} }}}}"
        assert read[variable] == f"${{{{ needs.check.outputs.{name} }}}}"


def test_the_issue_job_runs_after_every_check_except_a_skipped_one() -> None:
    assert str(_jobs()["issue"]["if"]).startswith("always() && needs.check.result != 'skipped' &&")


GH = """
name = sys.argv[2]
text = sys.stdin.read() if name in ('edit', 'create') else ''
for option in ('--body', '--comment'):
    if option in sys.argv:
        text = sys.argv[sys.argv.index(option) + 1]
with open(os.environ['CALLS'], 'a') as calls:
    calls.write(json.dumps([name, text]) + '\\n')
if name == 'list' and os.environ['OPEN'] == 'yes':
    print(7)
if name == 'view':
    print(os.environ['BODY'])
"""


class Issue:
    """The one issue of the weekly audit. The workflow's step changes it through a stand-in for ``gh``."""

    def __init__(self, tmp_path: Path) -> None:
        self.tmp_path = tmp_path
        self.body: str | None = None
        self.comment = ""

    def after(self, report: str, check: str = "success", result: str | None = None) -> list[str]:
        """Run the step and return the changes it made. ``result`` defaults to what the report step would give."""
        if result is None:
            result = "unfinished" if NOT_FINISHED in report else "findings" if report else "clean"
        calls = self.tmp_path / "issue-calls"
        calls.write_text("", encoding="utf-8")
        environment = {
            "CALLS": str(calls),
            "OPEN": "no" if self.body is None else "yes",
            "BODY": self.body or "",
            "CHECK_RESULT": check,
            "AUDIT_RESULT": result,
            "REPORT": report.strip(),
            "RUN_URL": RUN_URL,
            "TITLE": "title",
        }
        _run_step(self.tmp_path, _step("issue", "Write the issue"), {"gh": GH}, environment)
        made = [json.loads(line) for line in calls.read_text(encoding="utf-8").splitlines()]
        for name, text in made:
            if name in ("edit", "create"):
                self.body = text
            elif name == "close":
                self.body = None
            if name in ("comment", "close"):
                self.comment = text
        return [name for name, _ in made if name not in ("list", "view")]


@runs_workflow_steps
def test_the_workflow_comments_on_the_open_issue_only_when_the_findings_changed(tmp_path: Path) -> None:
    issue = Issue(tmp_path)
    first, changed = _text(tmp_path, {"prod": AUDIT}), _text(tmp_path, {"prod": OTHER_AUDIT})
    assert issue.after(first) == ["create"]
    assert issue.after(first) == ["edit"]
    assert issue.after(changed) == ["comment", "edit"]
    assert issue.comment.startswith("The result of the scheduled check changed.") and RUN_URL in issue.comment
    assert issue.body is not None and issue.body.strip() == changed.strip()


@runs_workflow_steps
def test_the_workflow_closes_the_issue_when_nothing_is_found_and_opens_a_new_one_later(tmp_path: Path) -> None:
    issue = Issue(tmp_path)
    found = _text(tmp_path, {"prod": AUDIT})
    assert issue.after("") == []
    assert issue.after(found) == ["create"]
    assert issue.after("") == ["close"]
    assert issue.comment.startswith("The scheduled check found nothing this time.") and RUN_URL in issue.comment
    assert issue.after(found) == ["create"]


@runs_workflow_steps
@pytest.mark.parametrize("prod", ["", OTHER_AUDIT])
def test_a_partial_audit_keeps_the_earlier_findings_and_adds_its_own(tmp_path: Path, prod: str) -> None:
    issue = Issue(tmp_path)
    full, partial = _text(tmp_path, {"prod": AUDIT}), _text(tmp_path, {"prod": prod, "dev": ""})
    assert issue.after(full) == ["create"]
    assert issue.after(partial) == ["comment", "edit"]
    assert issue.comment.startswith("Part of the scheduled check did not finish.") and RUN_URL in issue.comment
    assert issue.body is not None and full.strip() in issue.body and partial.strip() in issue.body
    assert issue.after(partial) == []
    assert issue.after(full) == ["edit"]
    assert issue.body.strip() == full.strip()


@runs_workflow_steps
def test_a_new_finding_in_a_second_partial_audit_is_commented_on(tmp_path: Path) -> None:
    issue = Issue(tmp_path)
    nothing, found = _text(tmp_path, {"prod": "", "dev": ""}), _text(tmp_path, {"prod": AUDIT, "dev": ""})
    assert issue.after(nothing) == ["create"]
    assert issue.body is not None and issue.body.strip() == nothing.strip()
    assert issue.after(found) == ["comment", "edit"]
    assert "PYSEC-2026-4404" in issue.body
    assert issue.after("") == ["close"]


@runs_workflow_steps
def test_a_broken_check_between_two_partial_audits_loses_nothing(tmp_path: Path) -> None:
    issue = Issue(tmp_path)
    partial, other = (_text(tmp_path, {"prod": found, "dev": ""}) for found in (AUDIT, OTHER_AUDIT))
    assert issue.after(partial) == ["create"]
    assert issue.after("", "failure", "") == ["comment", "edit"]
    assert issue.after(partial) == []
    assert issue.after(other) == ["comment", "edit"]
    assert issue.body is not None and partial.strip() in issue.body and other.strip() in issue.body


# A check that broke or ran out of time, or that gave no usable report.
BROKEN = [("", "failure", ""), ("", "cancelled", ""), ("", "success", ""), ("", "success", "findings")]
BROKEN += [("", "success", "unfinished")]


@runs_workflow_steps
@pytest.mark.parametrize(("report", "check", "result"), BROKEN)
def test_a_broken_check_keeps_the_findings_and_comments_once(
    tmp_path: Path, report: str, check: str, result: str
) -> None:
    issue = Issue(tmp_path)
    found = _text(tmp_path, {"prod": AUDIT})
    assert issue.after(found) == ["create"]
    assert issue.after(report, check, result) == ["comment", "edit"]
    assert issue.comment.startswith("The scheduled check could not run to the end.") and RUN_URL in issue.comment
    assert issue.body is not None and found.strip() in issue.body
    assert issue.after(report, check, result) == []
    assert issue.after(found) == ["edit"]
    assert issue.body.strip() == found.strip()


@runs_workflow_steps
@pytest.mark.parametrize(("report", "check", "result"), BROKEN)
def test_a_broken_check_opens_an_issue_when_none_is_open(tmp_path: Path, report: str, check: str, result: str) -> None:
    issue = Issue(tmp_path)
    assert issue.after(report, check, result) == ["create"]
    assert issue.body is not None and "could not run to the end" in issue.body
    assert issue.after(report, check, result) == []
