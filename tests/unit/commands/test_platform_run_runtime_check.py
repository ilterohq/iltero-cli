"""``iltero run close --runtime-check``: close the runtime check run of the project's stack and an environment."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from iltero.cli import app
from iltero.core.exit_codes import ExitCode
from tests.unit.cloud.conftest import STACK_ID
from tests.unit.cloud.test_close import close_answer
from tests.unit.cloud.test_close_stage_gaps import gap, with_gaps
from tests.unit.commands.test_platform_run import _closing, _code

runner = CliRunner()
_CLOSE = ["run", "close", "--environment", "production", "--runtime-check"]
_NOTHING: dict[str, Any] = {
    "not_evaluated": [],
    "not_evaluated_count": 0,
    "missing_documents": [],
    "missing_documents_count": 0,
}


def _runtime_answer() -> dict[str, object]:
    missing = {"unit": "root", "stage": "runtime", "document": "unresolved_resources", "reason": "refused"}
    changes = {**_NOTHING, "missing_documents": [missing], "missing_documents_count": 1}
    return {**with_gaps(gap(stage="runtime"), **changes), "type": "runtime_check"}


def test_close_of_a_runtime_check_run_names_its_type(job: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    recorder = _closing(monkeypatch, _runtime_answer())
    result = runner.invoke(app, _CLOSE)
    assert _code(result) == ExitCode.OK, result.output
    (request,) = recorder.requests
    assert json.loads(request.content) == {
        "stack_id": STACK_ID,
        "environment_key": "production",
        "type": "runtime_check",
    }
    assert "list of unresolved resources" in result.output


def test_close_of_a_change_run_names_no_type(job: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    recorder = _closing(monkeypatch, close_answer())
    runner.invoke(app, ["run", "close", "--environment", "production"])
    assert "type" not in json.loads(recorder.requests[0].content)


@pytest.mark.parametrize(
    "options",
    [
        ["--runtime-check"],
        ["--runtime-check", "--application", "api"],
        ["--runtime-check", "--environment", "production", "--application", "api"],
    ],
    ids=["no environment", "application only", "application and environment"],
)
def test_runtime_check_needs_the_environment_and_no_application(
    job: Path, monkeypatch: pytest.MonkeyPatch, options: list[str]
) -> None:
    recorder = _closing(monkeypatch, close_answer())
    result = runner.invoke(app, ["run", "close", *options])
    assert _code(result) == ExitCode.USAGE_ERROR and recorder.requests == []
    assert "--runtime-check with --environment" in str(result.exception)


def test_an_answer_that_does_not_name_a_runtime_check_run_is_refused(
    job: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    answer = _runtime_answer()
    del answer["type"]
    _closing(monkeypatch, answer)
    result = runner.invoke(app, _CLOSE)
    assert _code(result) == ExitCode.INTEGRITY_FAILED, result.output
    assert "does not say that it is a runtime check run" in str(result.exception)
    assert "Report it to whoever runs the server." in str(result.exception)
    assert str(answer["run_id"]) in str(result.exception)


def test_a_runtime_check_run_is_not_the_change_run_the_cli_asked_to_close(
    job: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    answer = _runtime_answer()
    _closing(monkeypatch, answer)
    result = runner.invoke(app, ["run", "close", "--environment", "production"])
    assert _code(result) == ExitCode.INTEGRITY_FAILED, result.output
    assert f"closed run {answer['run_id']}, which is a runtime check run" in str(result.exception)


def test_an_answer_of_another_type_is_refused(job: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _closing(monkeypatch, {**_runtime_answer(), "type": "change"})
    result = runner.invoke(app, _CLOSE)
    assert _code(result) == ExitCode.EVALUATOR_ERROR, result.output
    assert "type" in str(result.exception)


@pytest.mark.parametrize(
    "changes",
    [
        {"stage_gaps": [gap(stage="plan")]},
        {"upload_budget_exceeded": {"stage": "plan", "unit": "root", "received_at": "2026-12-04T21:00:00Z"}},
    ],
    ids=["a stage gap", "a passed upload budget"],
)
def test_an_answer_of_a_runtime_check_that_lists_another_stage_is_refused(
    job: Path, monkeypatch: pytest.MonkeyPatch, changes: dict[str, object]
) -> None:
    _closing(monkeypatch, {**_runtime_answer(), **changes})
    result = runner.invoke(app, _CLOSE)
    assert _code(result) == ExitCode.EVALUATOR_ERROR, result.output
    assert "lists the runtime stage only" in str(result.exception)


def test_a_malformed_answer_is_reported_against_its_own_form(job: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _closing(monkeypatch, close_answer(missing_documents_count=7))
    result = runner.invoke(app, ["run", "close", "--environment", "production"])
    assert _code(result) == ExitCode.EVALUATOR_ERROR, result.output
    assert "missing_documents_count counts" in str(result.exception)
    assert "type" not in str(result.exception) and "runtime" not in str(result.exception)


def test_the_answer_kept_and_printed_names_the_type(job: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _closing(monkeypatch, _runtime_answer())
    result = runner.invoke(app, [*_CLOSE, "--format", "json", "--out", str(tmp_path.resolve() / "out")])
    assert _code(result) == ExitCode.OK, result.output
    assert json.loads(result.stdout)["type"] == "runtime_check"
    assert json.loads((tmp_path.resolve() / "out" / "close.json").read_text())["type"] == "runtime_check"


def test_the_help_text_of_close_names_the_option(job: Path) -> None:
    result = runner.invoke(app, ["run", "close", "--help"])
    said = " ".join(result.output.replace("\u2502", " ").split())
    assert "--runtime-check" in said
    assert "also closed after a failed check, but not while a record has no answer." in said
