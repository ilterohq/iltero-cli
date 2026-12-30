"""``iltero run close``: the entries that name no unit, and the answer that the server will state nothing."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner, Result

from iltero.cli import app
from iltero.cloud.transport import Transport
from iltero.commands.platform import close as close_command
from iltero.core.exceptions import IlteroError
from tests.unit.cloud.conftest import RUN_ID, Recorder, json_response
from tests.unit.cloud.test_close import close_answer
from tests.unit.cloud.test_close_stage_gaps import gap, refused, with_gaps, with_no_unit

runner = CliRunner()
_CLOSE = ["run", "close", "--environment", "production"]
_NOT_STATED = {
    "apiVersion": "iltero.com/v1",
    "kind": "RunCloseNotStated",
    "run_id": RUN_ID,
    "reason": "statement_not_made",
}


def _code(result: Result) -> int:
    return int(result.exception.code) if isinstance(result.exception, IlteroError) else result.exit_code


def _closing(monkeypatch: pytest.MonkeyPatch, status: int, answer: dict[str, object]) -> Recorder:
    recorder = Recorder(json_response(status, answer))

    def transport(api_url: str, environ: object, *, sleep: object) -> Transport:
        return recorder.transport()

    monkeypatch.setattr(close_command, "Transport", transport)
    return recorder


def _text(result: Result) -> str:
    return " ".join(result.output.split())


def test_close_prints_the_entries_that_named_no_unit_under_every_unit_of_a_run_that_holds_units(
    job: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    shared = gap(None, "plan", refused_uploads=[refused("sha256:" + "4" * 64)])
    _closing(monkeypatch, 200, with_gaps(shared, gap("root", "plan")))
    result = runner.invoke(app, _CLOSE)
    assert result.exit_code == 0, result.output
    output = _text(result)
    assert "Stages the server accepted no record for: Uploads that named no unit: plan stage: Refused upload" in output
    assert "Unit root: plan stage: No record of it arrived" in output
    assert "The whole run (it named no unit)" not in output
    assert "The server accepted no record for 1 stage of the run's units." in output


def test_close_never_says_nothing_arrived_for_the_entries_that_named_no_unit(
    job: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    shared = gap(None, "plan", refused_uploads=[refused("sha256:" + "4" * 64)])
    _closing(monkeypatch, 200, with_gaps(shared, gap("root", "plan")))
    output = _text(runner.invoke(app, _CLOSE))
    before_unit = output.split("Unit root: plan stage:")[0]
    assert "No record of it arrived" not in before_unit.split("Uploads that named no unit")[1]


def test_close_still_names_the_whole_run_for_a_run_that_holds_no_unit(
    job: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _closing(monkeypatch, 200, with_no_unit(gap(None, "plan")))
    output = _text(runner.invoke(app, _CLOSE))
    assert "The whole run (it named no unit): plan stage: No record of it arrived" in output
    assert "Uploads that named no unit" not in output


def test_close_says_the_server_will_state_nothing_and_exits_with_not_persisted(
    job: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _closing(monkeypatch, 409, _NOT_STATED)
    result = runner.invoke(app, _CLOSE)
    assert _code(result) == 7
    assert _text(result) == f"Run {RUN_ID} is closed. The server does not state what it never received for this run."


def test_close_writes_nothing_under_out_when_the_server_will_state_nothing(
    job: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _closing(monkeypatch, 409, _NOT_STATED)
    out = job.parent / "closed"
    assert _code(runner.invoke(app, [*_CLOSE, "--out", str(out)])) == 7
    assert not (out / close_command.CLOSE_FILE).exists()


def test_close_with_format_json_prints_the_servers_answer_when_it_will_state_nothing(
    job: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _closing(monkeypatch, 409, _NOT_STATED)
    out = job.parent / "closed"
    result = runner.invoke(app, [*_CLOSE, "--format", "json", "--out", str(out)])
    assert _code(result) == 7
    assert json.loads(result.stdout) == _NOT_STATED
    assert not (out / close_command.CLOSE_FILE).exists()


def test_close_is_not_sent_again_when_the_server_will_state_nothing(job: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    recorder = _closing(monkeypatch, 409, _NOT_STATED)
    runner.invoke(app, _CLOSE)
    assert len(recorder.requests) == 1


def test_close_refuses_a_not_stated_answer_without_a_well_formed_run_id(
    job: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _closing(monkeypatch, 409, {**_NOT_STATED, "run_id": "not-an-id"})
    assert _code(runner.invoke(app, _CLOSE)) == 4


def test_close_still_exits_zero_for_an_answer_that_states_the_run(job: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _closing(monkeypatch, 200, close_answer())
    assert _code(runner.invoke(app, _CLOSE)) == 0
