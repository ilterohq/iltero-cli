"""The server's final answers to a runtime check's records: what is said of them, and what is kept on disk."""

from __future__ import annotations

import json
from itertools import combinations
from pathlib import Path
from typing import get_args

import httpx
import pytest

from iltero.cloud.iac import runtime_wait
from iltero.cloud.iac.runtime_answers import RuntimeUpload, UnitStatus
from iltero.cloud.iac.runtime_models import RuntimeRejectReason
from iltero.cloud.refusals import (
    INTEGRITY_REFUSALS,
    NOT_STORED_REFUSALS,
    RUNTIME_INTEGRITY_REFUSALS,
    RUNTIME_NOT_STORED_REFUSALS,
)
from iltero.core.exceptions import RecordNotSavedError
from iltero.core.exit_codes import ExitCode
from tests.unit.assurance.iac.runtime.check.conftest import as_the_tracked_samples  # noqa: F401 - a fixture
from tests.unit.cloud.conftest import json_response
from tests.unit.cloud.iac.runtime_server import Rig, rig, upload_id

pytestmark = pytest.mark.usefixtures("as_the_tracked_samples")


@pytest.fixture
def server_rig(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Rig:
    return rig(monkeypatch, tmp_path)


def _answering(given: Rig, **final: object) -> None:
    def answer(request: httpx.Request) -> httpx.Response:
        submission = request.url.path.rsplit("/", 1)[1]
        return json_response(200, given.server.final(submission, given.server.records[submission], **final))

    given.server.on_poll = answer


def _kept(given: Rig, unit: str) -> list[Path]:
    return sorted((given.tmp_path / "out" / "units" / unit / "runtime" / "uploads").glob("*.json"))


def _codes(result: RuntimeUpload) -> list[tuple[UnitStatus, ExitCode]]:
    return [(unit.status, unit.exit_code) for unit in result.units]


def test_a_conflict_is_a_refusal_without_advice(server_rig: Rig) -> None:
    _answering(
        server_rig,
        status="refused",
        outcome="conflict",
        result={"different_content_kept_in_this_attempt": True},
    )
    result = server_rig.upload()
    assert _codes(result) == [(UnitStatus.REFUSED, ExitCode.RECORD_NOT_SAVED)] * 2
    assert result.advice is None
    assert result.units[0].sentence == (
        "The server already holds a different record for this unit from this run. Re-run all jobs, including the scan "
        "job."
    )


@pytest.mark.parametrize("outcome", ["accepted", "duplicate"])
def test_an_accepted_record_beside_a_different_one_of_the_attempt_is_said_and_exits_7(
    server_rig: Rig, outcome: str
) -> None:
    _answering(server_rig, outcome=outcome, result={"different_content_kept_in_this_attempt": True})
    result = server_rig.upload()
    assert _codes(result) == [(UnitStatus.ACCEPTED, ExitCode.RECORD_NOT_SAVED)] * 2
    assert result.units[0].sentence.startswith(
        "The server accepted the record. This attempt also sent the server a different record of the unit."
    )


def test_two_results_are_an_answer_the_cli_cannot_read(server_rig: Rig) -> None:
    _answering(server_rig, results=2)
    result = server_rig.upload()
    assert _codes(result) == [(UnitStatus.NO_ANSWER, ExitCode.RECORD_NOT_SAVED)] * 2
    assert result.advice is not None and upload_id(1) in result.advice


def test_each_final_answer_is_kept_and_nothing_else(server_rig: Rig) -> None:
    server_rig.upload()
    [kept] = _kept(server_rig, "database")
    assert kept.name == f"{upload_id(1)}.json"
    document = json.loads(kept.read_bytes())
    assert (document["route"], document["kind"]) == ("get_runtime_record_answer", "RuntimeRecordAnswer")


def test_a_final_answer_to_the_record_itself_is_kept_under_its_route(server_rig: Rig) -> None:
    def at_once(request: httpx.Request) -> httpx.Response:
        return json_response(200, server_rig.server.final(upload_id(7), request.content))

    server_rig.server.on_record = at_once
    server_rig.upload()
    [kept] = _kept(server_rig, "database")
    assert json.loads(kept.read_bytes())["route"] == "upload_runtime_record"


def test_an_answer_that_does_not_fit_is_kept_too(server_rig: Rig) -> None:
    _answering(server_rig, result={"event_digest": "sha256:" + "0" * 64})
    result = server_rig.upload()
    assert [unit.exit_code for unit in result.units] == [ExitCode.INTEGRITY_FAILED] * 2
    assert len(_kept(server_rig, "database")) == 1


def test_no_answer_and_a_pending_answer_keep_no_file(server_rig: Rig) -> None:
    server_rig.server.on_poll = lambda request: json_response(404, {"detail": "x"})
    server_rig.upload()
    assert _kept(server_rig, "database") == []


@pytest.mark.parametrize("failure", [OSError(28, "No space left on device"), RecordNotSavedError("No space left.")])
def test_an_answer_that_cannot_be_kept_keeps_its_status_and_exits_7(
    server_rig: Rig, monkeypatch: pytest.MonkeyPatch, failure: Exception
) -> None:
    def fail(*args: object) -> None:
        raise failure

    monkeypatch.setattr(runtime_wait, "keep_answer", fail)
    result = server_rig.upload()
    assert _codes(result) == [(UnitStatus.ACCEPTED, ExitCode.RECORD_NOT_SAVED)] * 2
    assert "The CLI could not keep the server's answer in a file." in result.units[0].sentence


def test_no_reason_is_in_two_tables() -> None:
    tables = (INTEGRITY_REFUSALS, NOT_STORED_REFUSALS, RUNTIME_INTEGRITY_REFUSALS, RUNTIME_NOT_STORED_REFUSALS)
    for one, other in combinations(tables, 2):
        assert one.keys() & other.keys() == set()


def _reasons(annotation: object) -> set[str]:
    if isinstance(annotation, str):
        return {annotation}
    return {reason for each in get_args(annotation) for reason in _reasons(each)}


def test_every_reason_the_route_can_give_has_words() -> None:
    worded = (
        INTEGRITY_REFUSALS.keys()
        | RUNTIME_INTEGRITY_REFUSALS.keys()
        | NOT_STORED_REFUSALS.keys()
        | RUNTIME_NOT_STORED_REFUSALS.keys()
    )
    # ``schema_invalid`` is the reason of a result of its own kind, ``invalid``, which has its own sentence.
    assert _reasons(RuntimeRejectReason) - worded == {"schema_invalid"}
