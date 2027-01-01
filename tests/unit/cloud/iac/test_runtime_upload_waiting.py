"""Waiting for the answers to a runtime check's records: what each answer means, and how long the CLI waits."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest

from iltero.cloud.iac.runtime_answers import RuntimeUpload, UnitStatus
from iltero.core.exit_codes import ExitCode
from tests.unit.assurance.iac.runtime.check.conftest import as_the_tracked_samples  # noqa: F401 - a fixture
from tests.unit.cloud.conftest import json_response
from tests.unit.cloud.iac.runtime_server import LIFETIME_SECONDS, UNITS, Rig, rig, upload_id

pytestmark = pytest.mark.usefixtures("as_the_tracked_samples")


@pytest.fixture
def server_rig(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Rig:
    return rig(monkeypatch, tmp_path)


def _busy(request: httpx.Request) -> httpx.Response:
    return json_response(503, {"detail": "busy"}, {"Retry-After": "5"})


def _statuses(result: RuntimeUpload) -> list[UnitStatus]:
    return [unit.status for unit in result.units]


def test_a_token_renewed_while_polling_does_not_rewrite_the_record(server_rig: Rig) -> None:
    server = server_rig.server
    written: list[bytes] = []

    def later(request: httpx.Request) -> httpx.Response:
        if not written:
            written.extend(server_rig.record(unit) for unit in UNITS)
            server_rig.clock.now += LIFETIME_SECONDS
            submission = request.url.path.rsplit("/", 1)[1]
            return json_response(202, server.pending_of(submission, server.records[submission]))
        return server.accepted(request)

    server.on_poll = later
    result = server_rig.upload()
    assert result.exit_code == ExitCode.OK
    assert [server_rig.record(unit) for unit in UNITS] == written
    assert server.asked.count("token") >= 3 and server.asked.count("record") == 2


def test_each_answer_starts_the_deadline_again(server_rig: Rig) -> None:
    server = server_rig.server
    start = server_rig.clock.now

    def one_after_the_other(request: httpx.Request) -> httpx.Response:
        submission = request.url.path.rsplit("/", 1)[1]
        after = 1500 if submission == upload_id(1) else 3000
        if server_rig.clock.now - start >= after:
            return server.accepted(request)
        return json_response(202, server.pending_of(submission, server.records[submission]))

    server.on_poll = one_after_the_other
    result = server_rig.upload()
    assert _statuses(result) == [UnitStatus.ACCEPTED] * 2
    assert server_rig.clock.now - start >= 3000


def test_no_answer_by_the_deadline_names_the_uploads_and_says_not_to_close(server_rig: Rig) -> None:
    server = server_rig.server
    server.on_poll = lambda request: json_response(
        202, server.pending_of(request.url.path.rsplit("/", 1)[1], server.records[request.url.path.rsplit("/", 1)[1]])
    )
    result = server_rig.upload()
    assert _statuses(result) == [UnitStatus.NO_ANSWER] * 2 and result.exit_code == ExitCode.RECORD_NOT_SAVED
    assert result.advice is not None and "Do not close the run yet" in result.advice
    assert upload_id(1) in result.advice and "may still accept" in result.units[0].sentence


@pytest.mark.parametrize(("asked", "waited"), [(1, 1.0), (30, 30.0), (100_000, 60.0)])
def test_a_round_waits_what_the_server_asks_within_the_cap(server_rig: Rig, asked: int, waited: float) -> None:
    server = server_rig.server

    def pending(request: httpx.Request) -> httpx.Response:
        submission = upload_id(len(server.records) + 1)
        server.records[submission] = request.content
        return json_response(202, server.pending_of(submission, request.content, retry_after_seconds=asked))

    server.on_record = pending
    assert server_rig.upload().exit_code == ExitCode.OK
    assert server_rig.clock.waits == [waited]
    assert server.asked.count("poll") == 2


def test_an_answer_at_once_is_read_like_a_polled_one(server_rig: Rig) -> None:
    server = server_rig.server
    server.on_record = lambda request: json_response(
        200, server.final(upload_id(len(server.records) + 1), request.content)
    )
    assert server_rig.upload().exit_code == ExitCode.OK
    assert "poll" not in server.asked


@pytest.mark.parametrize(
    "changes",
    [
        {"body_digest": "sha256:" + "0" * 64},
        {"status": "accepted", "outcome": "rejected", "reason": "run_mismatch"},
        {"status": "refused"},
        {"result": {"event_digest": "sha256:" + "0" * 64}},
        {"not_checked": "check_did_not_finish"},
        {"status": "not_checked"},
        {"submission_id": upload_id(77)},
    ],
    ids=[
        "another pending digest",
        "accepted but rejected",
        "refused but accepted",
        "another record",
        "accepted and not checked",
        "not checked without a reason",
        "another submission id",
    ],
)
def test_an_answer_that_does_not_fit_what_was_sent_is_an_integrity_failure(
    server_rig: Rig, changes: dict[str, Any]
) -> None:
    server = server_rig.server
    if "body_digest" in changes:
        server.on_record = lambda request: json_response(
            202, server.pending_of(upload_id(1), request.content, **changes)
        )
    else:
        server.on_poll = lambda request: json_response(
            200,
            server.final(
                request.url.path.rsplit("/", 1)[1], server.records[request.url.path.rsplit("/", 1)[1]], **changes
            ),
        )
    result = server_rig.upload()
    assert _statuses(result) == [UnitStatus.NO_ANSWER] * 2
    assert result.exit_code == ExitCode.INTEGRITY_FAILED
    assert result.advice is not None and "Do not close the run yet" in result.advice


def test_a_pending_answer_naming_another_upload_later_is_an_integrity_failure(server_rig: Rig) -> None:
    server = server_rig.server
    server.on_poll = lambda request: json_response(
        202, server.pending_of(upload_id(88), server.records[request.url.path.rsplit("/", 1)[1]])
    )
    assert server_rig.upload().exit_code == ExitCode.INTEGRITY_FAILED


def test_the_location_header_is_never_followed(server_rig: Rig) -> None:
    server_rig.upload()
    polls = [r for r in server_rig.server.requests if r.method == "GET"]
    assert [r.url.path for r in polls] == [f"/v1/assurance/runtime/records/{upload_id(n)}" for n in (1, 2)]
    assert {r.url.host for r in polls} == {"api.example.test"}


@pytest.mark.parametrize(
    ("answer", "status", "code", "said"),
    [
        (
            {"status": "refused", "outcome": "rejected", "reason": "scanner_report_refused"},
            UnitStatus.REFUSED,
            ExitCode.RECORD_NOT_SAVED,
            "Re-run all jobs, including the scan job",
        ),
        (
            {"status": "refused", "outcome": "rejected", "reason": "kept_files_do_not_match"},
            UnitStatus.REFUSED,
            ExitCode.INTEGRITY_FAILED,
            "do not match",
        ),
        (
            {
                "status": "refused",
                "outcome": "conflict",
                "result": {"different_content_kept_in_this_attempt": True},
            },
            UnitStatus.REFUSED,
            ExitCode.RECORD_NOT_SAVED,
            "a different record",
        ),
        (
            {"status": "refused", "outcome": "invalid", "reason": "schema_invalid"},
            UnitStatus.REFUSED,
            ExitCode.EVALUATOR_ERROR,
            "not valid",
        ),
        (
            {"status": "not_checked", "not_checked": "check_did_not_finish"},
            UnitStatus.NOT_CHECKED,
            ExitCode.RECORD_NOT_SAVED,
            "Re-run all jobs, including the scan job",
        ),
        (
            {"status": "not_checked", "not_checked": "run_ended_before_check"},
            UnitStatus.NOT_CHECKED,
            ExitCode.RECORD_NOT_SAVED,
            "run ended",
        ),
        ({"outcome": "duplicate"}, UnitStatus.ACCEPTED, ExitCode.OK, "accepted"),
    ],
)
def test_each_final_answer_has_its_status_code_and_words(
    server_rig: Rig, answer: dict[str, Any], status: UnitStatus, code: ExitCode, said: str
) -> None:
    server = server_rig.server
    server.on_poll = lambda request: json_response(
        200,
        server.final(request.url.path.rsplit("/", 1)[1], server.records[request.url.path.rsplit("/", 1)[1]], **answer),
    )
    result = server_rig.upload()
    assert _statuses(result) == [status] * 2 and result.exit_code == code
    assert said in result.units[0].sentence and result.advice is None


@pytest.mark.parametrize("status", [401, 404, 429])
def test_each_status_of_the_answer_route_ends_that_unit_s_wait(server_rig: Rig, status: int) -> None:
    server = server_rig.server
    server.on_poll = lambda request: (
        json_response(status, {"detail": "no"}) if request.url.path.endswith(upload_id(1)) else server.accepted(request)
    )
    result = server_rig.upload()
    assert _statuses(result) == [UnitStatus.NO_ANSWER, UnitStatus.ACCEPTED]
    assert result.exit_code == ExitCode.RECORD_NOT_SAVED


def test_a_busy_answer_route_is_asked_again(server_rig: Rig) -> None:
    server = server_rig.server
    left = [6]

    def busy_for_a_while(request: httpx.Request) -> httpx.Response:
        if left[0]:
            left[0] -= 1
            return _busy(request)
        return server.accepted(request)

    server.on_poll = busy_for_a_while
    assert server_rig.upload().exit_code == ExitCode.OK
