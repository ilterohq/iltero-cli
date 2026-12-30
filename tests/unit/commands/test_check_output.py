"""A check command prints text for a person, or one JSON object for a runner that holds what every step did."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from iltero.assurance.bundle.signing_keys import SigningKeysSource
from iltero.assurance.run.stage import AssureOutcome, StageProblem
from iltero.commands._check_output import AFTER_THE_STAGE_FAILED, CheckOutput
from iltero.commands._params import Format
from iltero.core.console import print_json, print_note
from iltero.core.exit_codes import ExitCode, highest

SUMMARY_FILE = Path("out/units/root/plan/summary.json")


@dataclass(frozen=True)
class Report:
    exit_code: ExitCode
    lines: tuple[str, ...]
    warnings: tuple[str, ...]
    error: str | None


def _output(output_format: Format) -> CheckOutput:
    return CheckOutput(output_format, SigningKeysSource(None, option_offered=False))


def _outcome(problem: StageProblem | None = None) -> AssureOutcome:
    summary: dict[str, Any] = {
        "stage": "plan",
        "unit": "root",
        "run": {"id": "r", "opened_by": "local"},
        "environment": "production",
        "verdict": {"value": "met", "reason": None},
        "evidence_status": {"value": "whole", "reasons": []},
        "outcome": "checks_met",
        "problem": None if problem is None else problem.message,
        "waived": None,
        "enforcement_mode": "enforcing",
        "record": "units/root/car.json",
        "findings": [],
        "evaluations": 1,
        "status_counts": {"pass": 1, "fail": 0, "unknown": 0, "not_applicable": 0, "not_evaluated": 0, "error": 0},
        "checks_postponed": 0,
        "checks_only_a_server_decides": [],
        "settings_matched_by_inference": 0,
        "served_exceptions_applied": False,
        "production": None,
    }
    return AssureOutcome(ExitCode.OK if problem is None else problem.exit_code, summary, SUMMARY_FILE, problem, None)


def test_json_holds_the_stage_result_each_step_and_the_final_exit_code(capsys: pytest.CaptureFixture[str]) -> None:
    output = _output(Format.JSON)
    output.info("This stage joined run r on the server.")
    code = output.stage_result(_outcome(), Path("out"))
    stored = output.step("store", Report(ExitCode.OK, ("Kept 3 files.",), ("a warning",), None))
    final = output.finish(highest([code, stored]))
    captured = capsys.readouterr()
    document = json.loads(captured.out)
    assert final == ExitCode.OK == document["exit_code"]
    assert (document["outcome"], document["record"]) == ("checks_met", str(Path("out/units/root/car.json")))
    assert document["store"] == {
        "ran": True,
        "exit_code": 0,
        "lines": ["Kept 3 files."],
        "warnings": ["a warning"],
        "error": None,
    }
    assert document["upload"] is None
    # A warning still goes to stderr, and nothing but the object reaches stdout.
    assert "a warning" in captured.err and "joined run" not in captured.out


def test_a_skipped_upload_says_why_in_the_object_and_on_stderr(capsys: pytest.CaptureFixture[str]) -> None:
    output = _output(Format.JSON)
    output.stage_result(_outcome(), Path("out"))
    output.skipped("upload", "The upload was skipped.")
    output.finish(ExitCode.INTEGRITY_FAILED)
    captured = capsys.readouterr()
    upload = json.loads(captured.out)["upload"]
    assert (upload["ran"], upload["error"]) == (False, "The upload was skipped.")
    assert "The upload was skipped." in captured.err


def test_a_problem_found_once_the_stage_was_recorded_is_an_error_in_both_formats(
    capsys: pytest.CaptureFixture[str],
) -> None:
    problem = StageProblem(ExitCode.INTEGRITY_FAILED, "the run broke")
    output = _output(Format.JSON)
    assert output.stage_result(_outcome(problem), Path("out")) is ExitCode.INTEGRITY_FAILED
    output.finish(ExitCode.INTEGRITY_FAILED)
    captured = capsys.readouterr()
    assert json.loads(captured.out)["problem"] == "the run broke" and "the run broke" in captured.err


def test_text_prints_as_it_goes_and_finish_prints_nothing_more(capsys: pytest.CaptureFixture[str]) -> None:
    output = _output(Format.TEXT)
    output.info("This stage joined run r on the server.")
    output.step("upload", Report(ExitCode.OK, ("Sent.",), (), None))
    before = capsys.readouterr().out
    assert output.finish(ExitCode.OK) is ExitCode.OK
    assert "joined run r" in before and "Sent." in before and capsys.readouterr().out == ""


def test_a_note_from_inside_the_stage_goes_to_stderr_so_json_stays_one_object(
    capsys: pytest.CaptureFixture[str],
) -> None:
    print_note("The run settings name its assertions.")
    output = _output(Format.JSON)
    output.stage_result(_outcome(), Path("out"))
    output.finish(ExitCode.OK)
    captured = capsys.readouterr()
    json.loads(captured.out)
    assert captured.err.strip() == "Note: The run settings name its assertions."


def test_text_ends_on_a_failure_when_a_step_after_the_stage_fails_the_command(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The stage's result said its step passes. A failed store must not leave that as the last word."""
    output = _output(Format.TEXT)
    output.stage_result(_outcome(), Path("out"))
    output.step("store", Report(ExitCode.RECORD_NOT_SAVED, (), (), "The store stopped."))
    assert output.finish(ExitCode.RECORD_NOT_SAVED) is ExitCode.RECORD_NOT_SAVED
    assert capsys.readouterr().out.rstrip().endswith(AFTER_THE_STAGE_FAILED)


def test_a_hash_in_json_output_is_escaped_so_no_ci_system_reads_a_command(capsys: pytest.CaptureFixture[str]) -> None:
    print_json({"problem": "##vso[task.complete result=Succeeded]"})
    out = capsys.readouterr().out
    assert "#" not in out and json.loads(out) == {"problem": "##vso[task.complete result=Succeeded]"}
