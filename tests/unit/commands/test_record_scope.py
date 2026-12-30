"""``iltero record scope``: whether a stage is in a unit's record's scope, answered by exit code.

0 means in scope and 3 means out of scope. Every error exits another code, so a runner never takes an error for an
answer. The record is verified before it answers.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, OutOfScope

from iltero import cli
from iltero.assurance.car import completeness
from iltero.assurance.car.report.words import LEFT_OUT_BECAUSE
from iltero.assurance.iac.run import plan_stage
from iltero.core.exit_codes import ExitCode
from tests.conftest import TERRAFORM_FIXTURES, git_project

ANSWERS = (ExitCode.OK, ExitCode.NO_MATCH)
# The project file that left a stage out, as a record names it.
DECLARED_IN = {"path": ".iltero/config.yml", "digest": "sha256:" + "a" * 64}


def _in_scope(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str, str]:
    monkeypatch.setattr(sys, "argv", ["iltero", "record", "scope", *argv])
    code = cli._run()
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def _unit(recorded: Path) -> Path:
    return recorded / "units" / "root"


def _car(unit: Path) -> dict[str, Any]:
    car: dict[str, Any] = json.loads((unit / "car.json").read_bytes())
    return car


def test_a_stage_the_record_expects_is_in_scope_and_names_the_run(
    recorded: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    unit = _unit(recorded)
    code, out, _ = _in_scope(monkeypatch, capsys, str(unit), "--stage", "post_deploy")
    assert code == ExitCode.OK
    assert "post-deploy stage is in scope for unit root" in out and _car(unit)["run"]["id"] in out


def test_a_stage_the_record_leaves_out_is_out_of_scope_and_says_why(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A project that leaves the post-verify stage out writes a record whose scope says so, and why."""
    project = git_project(tmp_path / "project", "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC")
    config = project / ".iltero" / "config.yml"
    config.write_text(config.read_text().replace("out_of_scope: []", "out_of_scope: [post_verify]"), encoding="utf-8")
    monkeypatch.chdir(project)
    monkeypatch.setattr(plan_stage, "resolve_opa", lambda override: None)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "iltero",
            "--scratch-dir",
            str(tmp_path / "state"),
            "iac",
            "check",
            "--stage",
            "plan",
            "--plan",
            str(TERRAFORM_FIXTURES / "plan-create.json"),
            "--out",
            str(out),
        ],
    )
    # Without the evaluator the plan stage reports a coverage gap (6), and still writes the record.
    assert cli._run() == ExitCode.COVERAGE_GAP and (_unit(out) / "car.json").is_file()
    capsys.readouterr()
    code, text, _ = _in_scope(monkeypatch, capsys, str(_unit(out)), "--stage", "post_verify")
    assert code == ExitCode.NO_MATCH
    assert "post-verify stage is out of scope for unit root" in text and "left out by the project" in text
    code, text, _ = _in_scope(monkeypatch, capsys, str(_unit(out)), "--stage", "pre_deploy")
    assert code == ExitCode.NO_MATCH
    assert f"pre-deploy stage is out of scope for unit root (run {_car(_unit(out))['run']['id']}): " in text
    assert LEFT_OUT_BECAUSE["needs_the_server"] in text


def test_the_json_output_names_the_unit_the_run_the_stage_and_the_answer(
    recorded: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    unit = _unit(recorded)
    code, out, _ = _in_scope(monkeypatch, capsys, str(unit), "--stage", "plan", "--format", "json")
    assert code == ExitCode.OK
    assert json.loads(out) == {"unit": "root", "run_id": _car(unit)["run"]["id"], "stage": "plan", "in_scope": True}


def test_no_record_to_read_exits_5(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, _ = _in_scope(monkeypatch, capsys, str(tmp_path / "missing"), "--stage", "plan")
    assert code == ExitCode.INVALID_INPUT and out == ""


def test_a_record_that_does_not_verify_exits_9_and_gives_no_answer(
    recorded: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    unit = _unit(recorded)
    events = unit / "plan" / "events.json"
    events.write_bytes(events.read_bytes() + b" ")
    code, out, err = _in_scope(monkeypatch, capsys, str(unit), "--stage", "plan")
    assert code == ExitCode.INTEGRITY_FAILED and out == "" and "does not verify" in err


def test_the_record_s_own_run_id_gives_the_answer(
    recorded: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    unit = _unit(recorded)
    run_id = _car(unit)["run"]["id"].upper()  # a run id is compared in lower case
    code, _, _ = _in_scope(monkeypatch, capsys, str(unit), "--stage", "plan", "--run-id", run_id)
    assert code == ExitCode.OK


def test_a_record_of_another_run_exits_9_and_gives_no_answer(
    recorded: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    other = "11111111-2222-4333-8444-aaaabbbbcccc"
    code, out, err = _in_scope(monkeypatch, capsys, str(_unit(recorded)), "--stage", "plan", "--run-id", other)
    assert code == ExitCode.INTEGRITY_FAILED and out == "" and f"not to run {other}" in err


def test_a_run_id_that_is_not_a_uuid_is_a_usage_error(
    recorded: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, _ = _in_scope(monkeypatch, capsys, str(_unit(recorded)), "--stage", "plan", "--run-id", "run-1")
    assert code == ExitCode.USAGE_ERROR and out == ""


def test_an_unknown_stage_is_a_usage_error(
    recorded: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, _ = _in_scope(monkeypatch, capsys, str(_unit(recorded)), "--stage", "deploy")
    assert code == ExitCode.USAGE_ERROR and out == ""


def test_an_unexpected_failure_never_reads_as_an_answer(
    recorded: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def broken(car: CAR, stage: Stage) -> tuple[bool, str]:
        raise RuntimeError("boom")

    monkeypatch.setattr("iltero.commands.record.stage_in_scope", broken)
    code, _, _ = _in_scope(monkeypatch, capsys, str(_unit(recorded)), "--stage", "plan")
    assert code not in ANSWERS


@pytest.mark.parametrize(
    ("left_out", "said"),
    [
        ({"reason": "project_config", "declared_in": DECLARED_IN}, "left out by the project (.iltero/config.yml)"),
        (
            {"reason": "environment_policy", "declared_in": None},
            "the environment's policy leaves it out",
        ),
        ({"reason": "not_supported", "declared_in": None}, "the tool that made the change cannot run this stage"),
    ],
)
def test_the_sentence_gives_the_record_s_reason_for_leaving_a_stage_out(
    recorded: Path, left_out: dict[str, Any], said: str
) -> None:
    """Each reason the contract names, in words. The record is changed in memory, past the contract's own rules
    about which reason a local run may give, because only the sentence is under test here."""
    car = CAR.model_validate(_car(_unit(recorded)))
    left = OutOfScope.model_validate({"stage": "post_verify", **left_out})
    expected_stages = [stage for stage in car.expected_stages if stage is not Stage.POST_VERIFY]
    car = car.model_copy(update={"expected_stages": expected_stages, "out_of_scope": [left]})
    expected, sentence = completeness.stage_in_scope(car, Stage.POST_VERIFY)
    assert not expected and sentence.endswith(f": {said}.")


def test_a_stage_the_record_neither_expects_nor_names_is_out_of_scope_with_no_reason(recorded: Path) -> None:
    car = CAR.model_validate(_car(_unit(recorded)))
    expected, sentence = completeness.stage_in_scope(car, Stage.RUNTIME)
    assert not expected and sentence.endswith(": the record names no reason.")
