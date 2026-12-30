"""``iltero iac check --stage post_deploy --state-unreadable``, without an evaluator.

The pipeline says the IaC tool could not read the state after the apply. Post-deploy then records the apply log
alone. Its verdicts with the real evaluator are in ``tests/smoke/iac/test_post_deploy_state_not_read.py``.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from iltero import cli
from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.verified import verify_record
from iltero.assurance.iac.car.binding import STATE_NOT_READ_LINE
from iltero.assurance.iac.run import plan_stage, post_deploy_stage, post_verify_stage
from iltero.core.exit_codes import ExitCode
from tests.conftest import TERRAFORM_FIXTURES, git_project
from tests.signing_keys_helper import signing_keys_source

APPLY = TERRAFORM_FIXTURES / "apply"
REFRESH = TERRAFORM_FIXTURES / "refresh"
# The fixture applies started on 2026-09-23 (UTC). A plan stage has to run before its apply starts.
BEFORE_THE_APPLY = "2026-09-22T00:00:00.000Z"
AFTER_THE_APPLY = "2026-09-24T00:00:00.000Z"
Run = Callable[..., tuple[int, str]]


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Run:
    """Run the real entry point with no evaluator. Errors become exit codes there."""
    project = git_project(tmp_path / "project", "ILT.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED")
    monkeypatch.chdir(project)
    for module in (plan_stage, post_deploy_stage, post_verify_stage):
        monkeypatch.setattr(module, "resolve_opa", lambda override: None)
    monkeypatch.setattr(plan_stage, "now_rfc3339_milliseconds", lambda: BEFORE_THE_APPLY)

    def _run(*argv: str) -> tuple[int, str]:
        full = [
            "iltero",
            "--scratch-dir",
            str(tmp_path / "state"),
            "iac",
            "check",
            *argv,
            "--out",
            str(tmp_path / "out"),
        ]
        monkeypatch.setattr(sys, "argv", full)
        code = cli._run()
        captured = capsys.readouterr()
        return code, captured.out + captured.err

    return _run


def _plan(name: str) -> tuple[str, ...]:
    return ("--stage", "plan", "--plan", str(APPLY / f"{name}.plan.json"))


def _post_deploy(name: str, *files: str) -> tuple[str, ...]:
    log = ("--apply-log", str(APPLY / f"{name}.apply.ndjson"))
    return ("--stage", "post_deploy", "--plan", str(APPLY / f"{name}.plan.json"), *log, *files)


def _unit(tmp_path: Path) -> Path:
    return tmp_path / "out" / "units" / "root"


def _record(tmp_path: Path) -> dict[str, Any]:
    document: dict[str, Any] = json.loads((_unit(tmp_path) / "car.json").read_bytes())
    return document


def test_the_record_says_the_state_was_not_read_and_names_no_identities(run: Run, tmp_path: Path) -> None:
    run(*_plan("errored"))
    code, output = run(*_post_deploy("errored", "--state-unreadable"))
    assert code == ExitCode.COVERAGE_GAP, output
    car = _record(tmp_path)
    apply = car["change"]["deployment"]["apply"]
    assert apply["state"] == {"__unknown": True, "reason": "state_not_read"}
    assert apply["outcomes_from"] == "apply_log_alone"
    assert car["change"]["identity"] is None
    stage = car["stages"]["post_deploy"]
    assert {"kind": "state_not_read", "stage": None} in stage["coverage"]["gaps"]
    assert stage["evidence_status"]["value"] == "has_gaps"
    assert stage["evidence_status"]["reasons"][0]["reason"] == "state_not_read"
    assert stage["verdict"] == {
        "value": "incomplete",
        "reason": "not_evaluated",
        "computed_from": "status_counts",
        "stage": None,
    }


def test_the_record_whose_state_was_not_read_still_keeps_its_apply_log(run: Run, tmp_path: Path) -> None:
    run(*_plan("errored"))
    run(*_post_deploy("errored", "--state-unreadable"))
    car = _record(tmp_path)
    log = car["change"]["deployment"]["apply"]["source"]["digest"]
    assert any((entry.get("source") or {}).get("digest") == log for entry in car["evidence_refs"])


@pytest.mark.parametrize(
    "files",
    [(), ("--state", str(APPLY / "errored.state.json"), "--state-unreadable")],
    ids=["neither", "both"],
)
def test_post_deploy_needs_exactly_one_of_the_state_and_the_switch(
    run: Run, tmp_path: Path, files: tuple[str, ...]
) -> None:
    """A pipeline that forgets --state must fail loudly, never be read as saying the state could not be read."""
    run(*_plan("errored"))
    before = _record(tmp_path)
    code, output = run(*_post_deploy("errored", *files))
    assert code == ExitCode.USAGE_ERROR and "requires exactly one" in output, output
    assert _record(tmp_path) == before


def test_the_switch_still_needs_the_apply_log(run: Run) -> None:
    run(*_plan("errored"))
    code, output = run("--stage", "post_deploy", "--plan", str(APPLY / "errored.plan.json"), "--state-unreadable")
    assert code == ExitCode.USAGE_ERROR and "--apply-log" in output, output


@pytest.mark.parametrize("stage", ["plan", "post_verify"])
def test_another_stage_refuses_the_switch(run: Run, stage: str) -> None:
    code, output = run("--stage", stage, "--state-unreadable")
    assert code == ExitCode.USAGE_ERROR and "stage does not accept --state-unreadable" in output, output


def test_post_verify_after_a_state_not_read_is_refused_with_its_own_reason(run: Run, tmp_path: Path) -> None:
    run(*_plan("errored"))
    run(*_post_deploy("errored", "--state-unreadable"))
    readings = (
        "--refresh-plan",
        str(REFRESH / "verified.refresh-1.json"),
        "--refresh-plan",
        str(REFRESH / "verified.refresh-2.json"),
    )
    code, output = run("--stage", "post_verify", *readings)
    assert code == ExitCode.INVALID_INPUT, output
    assert "did not read the state after the apply" in output


def test_a_refusal_note_names_no_state_when_it_was_not_read(
    run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(plan_stage, "now_rfc3339_milliseconds", lambda: AFTER_THE_APPLY)
    run(*_plan("errored"))
    code, output = run(*_post_deploy("errored", "--state-unreadable"))
    assert code == ExitCode.INVALID_INPUT and "after the apply had started" in output, output
    (path,) = (_unit(tmp_path) / "refused-attempts").glob("post-deploy-refused-*.json")
    note = json.loads(path.read_bytes())
    assert note["inputs"]["state"] == {"__unknown": True, "reason": "state_not_read"}
    assert note["inputs"]["apply_log"]["name"] == "errored.apply.ndjson"


def test_verify_says_the_deployment_was_read_from_the_apply_log_alone(run: Run, tmp_path: Path) -> None:
    run(*_plan("errored"))
    run(*_post_deploy("errored", "--state-unreadable"))
    claims = {
        claim.key: claim.value
        for claim in verify_record(
            load_record(_unit(tmp_path)),
            signing_keys_source(),
            None,
            cited_files_hold=True,
            compare_with=NO_RECORDS_TO_COMPARE,
        ).claims
    }
    assert claims["deployment"].endswith(f"; {STATE_NOT_READ_LINE}")
