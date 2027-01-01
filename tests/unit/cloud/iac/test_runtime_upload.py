"""Sending a runtime check's files and records, and waiting for the server's answers."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import httpx
import pytest
from iltero_schemas.canonical.common.encoding import digest

from iltero.cloud.iac.runtime_answers import RuntimeUpload, UnitStatus
from iltero.cloud.iac.runtime_time_and_tokens import (
    NO_NEW_ANSWER_DEADLINE_SECONDS,
    TOKEN_RENEWAL_MARGIN_SECONDS,
    UNAVAILABLE_RETRY_WAIT_SECONDS,
)
from iltero.cloud.status_answers import RETRY_JITTER_SECONDS
from iltero.core.exit_codes import ExitCode
from tests.unit.assurance.iac.runtime.check.conftest import as_the_tracked_samples  # noqa: F401 - a fixture
from tests.unit.assurance.iac.runtime.check.tracked_samples import MAIN
from tests.unit.cloud.conftest import json_response
from tests.unit.cloud.iac.runtime_server import LIFETIME_SECONDS, UNITS, Rig, rig, token_value, upload_id

pytestmark = pytest.mark.usefixtures("as_the_tracked_samples")

_BUSY = {"Retry-After": "5"}


@pytest.fixture
def server_rig(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Rig:
    return rig(monkeypatch, tmp_path)


def _busy(request: httpx.Request) -> httpx.Response:
    return json_response(503, {"detail": "busy"}, _BUSY)


def _statuses(result: RuntimeUpload) -> list[UnitStatus]:
    return [unit.status for unit in result.units]


def _files(given: Rig) -> list[httpx.Request]:
    return [r for r in given.server.requests if r.url.path.endswith("/files")]


def _records(given: Rig) -> list[httpx.Request]:
    return [r for r in given.server.requests if r.url.path.endswith("/records") and r.method == "POST"]


def _reference_time(record: bytes) -> str:
    return str(json.loads(record)["stages"]["runtime"]["reference_time"]["value"])


def test_each_unit_s_files_and_record_are_sent_and_every_record_before_the_first_poll(server_rig: Rig) -> None:
    result = server_rig.upload()
    assert (result.exit_code, result.advice) == (ExitCode.OK, None)
    assert _statuses(result) == [UnitStatus.ACCEPTED] * 2
    assert [unit.submission_id for unit in result.units] == [upload_id(1), upload_id(2)]
    assert server_rig.told == [(unit, UnitStatus.ACCEPTED) for unit in UNITS]
    asked = server_rig.server.asked
    assert asked.index("poll") > max(i for i, each in enumerate(asked) if each == "record")
    assert set(result.written) == set(UNITS)


def test_the_files_sent_are_exactly_the_ones_the_record_names(server_rig: Rig) -> None:
    server_rig.upload()
    record = json.loads(server_rig.record("database"))
    refs = {ref["digest"]: ref["path"] for ref in record["evidence_refs"]}
    sent = [r for r in _files(server_rig) if r.url.params["unit"] == "database"]
    assert [r.url.params["kind"] for r in sent] == [
        "runtime_report",
        "runtime_observations",
        "runtime_unresolved",
        "runtime_resolutions",
        "runtime_evaluations",
    ]
    for request in sent:
        assert refs[digest(request.content)].rsplit("/", 1)[1] == request.url.params["name"]
    assert all(r.headers["Content-Type"] == "application/octet-stream" for r in sent)


def test_each_record_goes_with_its_own_unit_s_token_and_time(server_rig: Rig) -> None:
    server_rig.upload()
    first, second = _records(server_rig)
    assert first.headers["Authorization"] == f"Bearer {token_value(1)}"
    assert second.headers["Authorization"] == f"Bearer {token_value(2)}"
    assert first.content == server_rig.record("database") and second.content == server_rig.record("left-out")
    assert (_reference_time(first.content), _reference_time(second.content)) == (
        "2026-12-04T21:00:00Z",
        "2026-12-04T21:00:01Z",
    )


def test_a_token_near_its_end_is_replaced_and_the_record_written_again(server_rig: Rig) -> None:
    server = server_rig.server

    def slow(request: httpx.Request) -> httpx.Response:
        if len(_files(server_rig)) == 2:
            server_rig.clock.now += LIFETIME_SECONDS - TOKEN_RENEWAL_MARGIN_SECONDS
        return server.receipt(request)

    server.on_file = slow
    result = server_rig.upload()
    assert result.exit_code == ExitCode.OK
    first = _records(server_rig)[0]
    renewed = first.headers["Authorization"].removeprefix("Bearer ")
    assert renewed != token_value(1) and server.tokens[renewed] == "database"
    assert _reference_time(first.content) != "2026-12-04T21:00:00Z"
    assert first.content == server_rig.record("database")
    # The files sent before and after the renewal are sent once each.
    assert len([r for r in _files(server_rig) if r.url.params["unit"] == "database"]) == 5


def test_a_busy_server_is_tried_again_beyond_the_transport_s_attempts(server_rig: Rig) -> None:
    server = server_rig.server
    left = [12]

    def busy_for_a_while(request: httpx.Request) -> httpx.Response:
        if left[0]:
            left[0] -= 1
            return _busy(request)
        return server.pending(request)

    server.on_record = busy_for_a_while
    assert server_rig.upload().exit_code == ExitCode.OK
    assert server.asked.count("record") == 14


@pytest.mark.parametrize("route", ["on_file", "on_record"])
def test_a_server_busy_until_the_deadline_ends_the_sending_by_the_deadline(server_rig: Rig, route: str) -> None:
    setattr(server_rig.server, route, _busy)
    start = server_rig.clock.now
    result = server_rig.upload()
    assert _statuses(result) == [UnitStatus.NOT_SENT] * 2 and result.exit_code == ExitCode.RECORD_NOT_SAVED
    assert (
        "The CLI stopped trying, because the server took nothing new for about 30 minutes." in result.units[0].sentence
    )
    assert result.units[1].sentence.startswith(
        "The record was not sent, because the CLI stopped sending after an earlier unit failed. "
    )
    # The CLI stops when the next wait would end after the deadline, so it stops up to one wait early.
    longest_wait = UNAVAILABLE_RETRY_WAIT_SECONDS + RETRY_JITTER_SECONDS
    waited = server_rig.clock.now - start
    assert NO_NEW_ANSWER_DEADLINE_SECONDS - longest_wait <= waited <= NO_NEW_ANSWER_DEADLINE_SECONDS
    assert set(result.written) == set(UNITS)


@pytest.mark.parametrize(
    "changes", [{"body_digest": "sha256:" + "0" * 64}, {"size": 1}], ids=["another digest", "another size"]
)
def test_a_receipt_of_other_bytes_is_an_integrity_failure_of_that_unit(
    server_rig: Rig, changes: dict[str, Any]
) -> None:
    server = server_rig.server

    def receipt(request: httpx.Request) -> httpx.Response:
        wrong = changes if request.url.params["unit"] == "database" else {}
        return json_response(200, server.receipt_of(request.content, **wrong))

    server.on_file = receipt
    result = server_rig.upload()
    assert _statuses(result) == [UnitStatus.NOT_SENT, UnitStatus.ACCEPTED]
    assert result.exit_code == ExitCode.INTEGRITY_FAILED and "receipt" in result.units[0].sentence


def test_a_refused_record_does_not_stop_the_other_units(server_rig: Rig) -> None:
    server = server_rig.server

    def refused_first(request: httpx.Request) -> httpx.Response:
        if not server.records:
            server.records[upload_id(1)] = request.content
            answer = server.final(
                upload_id(1), request.content, status="refused", outcome="rejected", reason="run_mismatch"
            )
            return json_response(200, answer)
        return server.pending(request)

    server.on_record = refused_first
    assert _statuses(server_rig.upload()) == [UnitStatus.REFUSED, UnitStatus.ACCEPTED]


# Each status a route handles: the code it ends with, and whether the next unit is still sent. A record not sent is
# at least a record not saved (7), and only a code that ranks above it shows instead.
_FILE_STATUSES = [
    (400, ExitCode.RECORD_NOT_SAVED, True, "could not read"),
    (401, ExitCode.RECORD_NOT_SAVED, False, "a newer attempt of the job replaced it"),
    (403, ExitCode.RECORD_NOT_SAVED, True, "could not read"),
    (404, ExitCode.RECORD_NOT_SAVED, False, "does not accept runtime checks"),
    (409, ExitCode.RECORD_NOT_SAVED, True, "Re-run all jobs, including the scan job."),
    (411, ExitCode.RECORD_NOT_SAVED, True, "could not read"),
    (413, ExitCode.INVALID_INPUT, True, "larger than it accepts"),
    (422, ExitCode.RECORD_NOT_SAVED, True, "could not read"),
    (429, ExitCode.RECORD_NOT_SAVED, False, "accepts no more requests"),
    (503, ExitCode.RECORD_NOT_SAVED, False, "took nothing new"),
]


@pytest.mark.parametrize(("status", "code", "goes_on", "said"), _FILE_STATUSES)
def test_each_status_of_the_file_route(server_rig: Rig, status: int, code: ExitCode, goes_on: bool, said: str) -> None:
    server = server_rig.server
    server.on_file = lambda request: (
        json_response(status, {"detail": "secret"})
        if request.url.params["unit"] == "database"
        else server.receipt(request)
    )
    result = server_rig.upload()
    assert result.units[0].exit_code == code and said in result.units[0].sentence
    assert result.units[0].status is UnitStatus.NOT_SENT and "secret" not in result.units[0].sentence
    assert result.units[1].status is (UnitStatus.ACCEPTED if goes_on else UnitStatus.NOT_SENT)


@pytest.mark.parametrize(
    ("status", "code", "goes_on"),
    [
        (400, ExitCode.RECORD_NOT_SAVED, True),
        (401, ExitCode.RECORD_NOT_SAVED, False),
        (404, ExitCode.RECORD_NOT_SAVED, False),
        (411, ExitCode.RECORD_NOT_SAVED, True),
        (413, ExitCode.INVALID_INPUT, True),
        (429, ExitCode.RECORD_NOT_SAVED, False),
    ],
)
def test_each_status_of_the_record_route(server_rig: Rig, status: int, code: ExitCode, goes_on: bool) -> None:
    server = server_rig.server
    server.on_record = lambda request: (
        json_response(status, {"detail": "secret"}) if not server.records else server.pending(request)
    )
    if goes_on:
        refused = [True]
        server.on_record = lambda request: (
            json_response(status, {"detail": "secret"}) if refused and refused.pop() else server.pending(request)
        )
    result = server_rig.upload()
    assert result.units[0].exit_code == code and result.units[0].status is UnitStatus.NOT_SENT
    assert result.units[0].sentence.startswith("The record was not sent. ")
    assert result.units[1].status is (UnitStatus.ACCEPTED if goes_on else UnitStatus.NOT_SENT)


def test_a_halfway_failure_still_waits_for_the_records_already_sent(server_rig: Rig) -> None:
    server = server_rig.server

    def refused_token(request: httpx.Request) -> httpx.Response:
        return json_response(401, {"detail": "no"})

    server.on_token = refused_token
    result = server_rig.upload()
    assert _statuses(result) == [UnitStatus.ACCEPTED, UnitStatus.NOT_SENT]
    assert result.exit_code == ExitCode.RECORD_NOT_SAVED and set(result.written) == set(UNITS)
    assert server_rig.told == [("left-out", UnitStatus.NOT_SENT), ("database", UnitStatus.ACCEPTED)]


def test_a_server_never_reached_stops_the_sending_at_the_deadline(server_rig: Rig) -> None:
    def gone(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("gone")

    server_rig.server.on_file = gone
    result = server_rig.upload()
    assert _statuses(result) == [UnitStatus.NOT_SENT] * 2 and "took nothing new" in result.units[0].sentence
    assert server_rig.clock.now - 1000.0 > NO_NEW_ANSWER_DEADLINE_SECONDS - 100


def test_a_file_changed_after_the_record_was_written_is_not_sent(server_rig: Rig) -> None:
    server = server_rig.server

    def change_the_next(request: httpx.Request) -> httpx.Response:
        unresolved = server_rig.tmp_path / "out" / "units" / "database" / "runtime" / "unresolved-resources.json"
        unresolved.write_bytes(b"{}")
        return server.receipt(request)

    server.on_file = change_the_next
    result = server_rig.upload()
    assert result.units[0].exit_code == ExitCode.INTEGRITY_FAILED and "changed after" in result.units[0].sentence
    assert "runtime_unresolved" not in [r.url.params["kind"] for r in _files(server_rig) if "database" in str(r.url)]


def test_no_token_key_or_resource_shows_in_what_the_upload_says(
    server_rig: Rig, caplog: pytest.LogCaptureFixture
) -> None:
    server = server_rig.server
    server.on_record = lambda request: json_response(200, {"run_token": token_value(1), "unexpected": "resource-x"})
    with caplog.at_level(logging.DEBUG):
        result = server_rig.upload()
    shown = repr(result) + caplog.text + "".join(unit.sentence for unit in result.units)
    for secret in (token_value(1), token_value(2), "irk_", "resource-x", "runtime-check-vector", "arn:"):
        assert secret not in shown


def test_a_reading_with_no_report_sends_no_report_and_no_observations(server_rig: Rig) -> None:
    server_rig.sample = f"{MAIN}_empty_reading"
    result = server_rig.upload()
    assert _statuses(result) == [UnitStatus.ACCEPTED] * 2
    kinds = {r.url.params["kind"] for r in _files(server_rig)}
    assert kinds >= {"runtime_unresolved"} and not kinds & {"runtime_report", "runtime_observations"}


def test_a_token_that_nears_its_end_while_the_record_is_busy_is_replaced_and_the_record_written_again(
    server_rig: Rig,
) -> None:
    server = server_rig.server
    # The five files of the first unit take the token to ten seconds short of its margin.
    each = (LIFETIME_SECONDS - TOKEN_RENEWAL_MARGIN_SECONDS - 10) / 5

    def slow(request: httpx.Request) -> httpx.Response:
        if request.url.params["unit"] == "database":
            server_rig.clock.now += each
        return server.receipt(request)

    server.on_file = slow
    server.on_record = lambda request: _busy(request) if len(_records(server_rig)) <= 4 else server.pending(request)
    result = server_rig.upload()
    assert result.units[0].status is UnitStatus.ACCEPTED
    sent = _records(server_rig)
    assert sent[0].content != sent[4].content
    assert sent[0].headers["Authorization"] != sent[4].headers["Authorization"]
    assert sent[4].content == server_rig.record("database")


def test_each_accepted_file_starts_the_deadline_again(server_rig: Rig) -> None:
    server = server_rig.server

    def slow(request: httpx.Request) -> httpx.Response:
        server_rig.clock.now += NO_NEW_ANSWER_DEADLINE_SECONDS - 100
        return server.receipt(request)

    server.on_file = slow
    left = [1]

    def busy_once(request: httpx.Request) -> httpx.Response:
        if left.pop() if left else 0:
            return _busy(request)
        return server.pending(request)

    server.on_record = busy_once
    assert server_rig.upload().exit_code == ExitCode.OK


def test_a_record_sent_before_the_deadline_passed_is_still_asked_for_once(server_rig: Rig) -> None:
    server = server_rig.server
    server.on_file = lambda request: (
        _busy(request) if request.url.params["unit"] == "left-out" else server.receipt(request)
    )
    result = server_rig.upload()
    assert _statuses(result) == [UnitStatus.ACCEPTED, UnitStatus.NOT_SENT]
    assert server.asked.count("poll") == 1
