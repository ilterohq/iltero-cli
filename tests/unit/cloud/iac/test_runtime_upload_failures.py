"""What becomes of a runtime check's upload when the server, the network or a local file fails."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import httpx
import pytest
from iltero_schemas.canonical.common.encoding import canonical_bytes
from iltero_schemas.models.common.sent_documents import SentDocumentLimits

from iltero.assurance.iac.runtime.check import tracked_unit
from iltero.assurance.iac.runtime.check.tracked import PreparedRuntimeCheck
from iltero.cloud.credentials import IdentityToken
from iltero.cloud.iac import runtime_upload
from iltero.cloud.iac.runtime_answers import RuntimeUpload, UnitStatus
from iltero.cloud.iac.runtime_time_and_tokens import (
    NO_NEW_ANSWER_DEADLINE_SECONDS,
    TOKEN_RENEWAL_MARGIN_SECONDS,
    UNAVAILABLE_RETRY_WAIT_SECONDS,
)
from iltero.cloud.identity import github
from iltero.cloud.identity.github import GITHUB_ACTIONS
from iltero.cloud.status_answers import MAX_RETRY_WAIT_SECONDS
from iltero.cloud.transport import Transport
from iltero.core.exceptions import InvalidInputError, RecordNotSavedError
from iltero.core.exit_codes import ExitCode
from tests.unit.assurance.iac.runtime.check.conftest import as_the_tracked_samples  # noqa: F401 - a fixture
from tests.unit.cloud.conftest import json_response
from tests.unit.cloud.iac.runtime_server import LIFETIME_SECONDS, Answer, Rig, rig, upload_id

pytestmark = pytest.mark.usefixtures("as_the_tracked_samples")

_BUSY = {"Retry-After": "5"}
_MAY = "The server may still accept it, or may have accepted it already."
_NO_ANSWERS = [UnitStatus.NO_ANSWER] * 2
_ACCEPTED = [UnitStatus.ACCEPTED] * 2


@pytest.fixture
def server_rig(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Rig:
    return rig(monkeypatch, tmp_path)


def _statuses(result: RuntimeUpload) -> list[UnitStatus]:
    return [unit.status for unit in result.units]


def _lost(request: httpx.Request) -> httpx.Response:
    raise httpx.ReadTimeout("no answer", request=request)


def _unreached(request: httpx.Request) -> httpx.Response:
    raise httpx.ConnectError("refused", request=request)


def _status(status: int, headers: dict[str, str] | None = None) -> Answer:
    return lambda request: json_response(status, {"detail": "x"}, headers)


def _first(times: int, then_fails: Answer, after: Answer) -> Answer:
    """``then_fails`` for the first ``times`` requests, and ``after`` for the rest."""
    seen: list[httpx.Request] = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return then_fails(request) if len(seen) <= times else after(request)

    return answer


def _busy_after_lost() -> Answer:
    return _first(1, _lost, _status(503, _BUSY))


_UNSURE: list[tuple[Callable[[], Answer], ExitCode]] = [
    (lambda: _lost, ExitCode.RECORD_NOT_SAVED),
    (_busy_after_lost, ExitCode.RECORD_NOT_SAVED),
    (lambda: _first(1, _lost, _status(503)), ExitCode.RECORD_NOT_SAVED),
    (lambda: _first(1, _lost, _unreached), ExitCode.RECORD_NOT_SAVED),
    (lambda: _status(500), ExitCode.RECORD_NOT_SAVED),
    (lambda: _status(502), ExitCode.RECORD_NOT_SAVED),
    (lambda: _status(504), ExitCode.RECORD_NOT_SAVED),
    (lambda: _status(200), ExitCode.RECORD_NOT_SAVED),
    (lambda: _status(202), ExitCode.RECORD_NOT_SAVED),
]


@pytest.mark.parametrize(("answers", "code"), _UNSURE)
def test_a_record_that_may_have_arrived_has_no_answer_and_the_run_is_not_to_be_closed(
    server_rig: Rig, answers: Callable[[], Answer], code: ExitCode
) -> None:
    server_rig.server.on_record = answers()
    result = server_rig.upload()
    first = result.units[0]
    assert (first.status, first.submission_id, first.exit_code) == (UnitStatus.NO_ANSWER, None, code)
    assert first.sentence.startswith(f"The CLI has no answer it can rely on for the record. {_MAY} ")
    assert result.advice is not None and "the upload of unit database" in result.advice
    assert "Do not close the run yet" in result.advice


def _posted(given: Rig) -> list[httpx.Request]:
    return [r for r in given.server.requests if r.url.path.endswith("/records") and r.method == "POST"]


@pytest.mark.parametrize("failure", [_lost, _status(502), _status(503), _status(201)])
def test_a_record_with_an_unknown_outcome_is_sent_again_byte_for_byte(server_rig: Rig, failure: Answer) -> None:
    server_rig.server.on_record = _first(3, failure, server_rig.server.pending)
    result = server_rig.upload()
    assert (_statuses(result), result.advice) == (_ACCEPTED, None)
    first = _posted(server_rig)[:4]
    assert len({(r.content, r.headers["Authorization"]) for r in first}) == 1


def test_a_record_that_may_have_arrived_is_not_written_again_for_a_new_token(server_rig: Rig) -> None:
    # The five files of the first unit take its token to ten seconds short of the margin.
    each = (LIFETIME_SECONDS - TOKEN_RENEWAL_MARGIN_SECONDS - 10) / 5

    def slow(request: httpx.Request) -> httpx.Response:
        if request.url.params["unit"] == "database":
            server_rig.clock.now += each
        return server_rig.server.receipt(request)

    server_rig.server.on_file = slow
    server_rig.server.on_record = _first(1, _status(502), server_rig.server.pending)
    result = server_rig.upload()
    assert _statuses(result) == [UnitStatus.NO_ANSWER, UnitStatus.ACCEPTED]
    assert len(_posted(server_rig)) == 2
    assert server_rig.record("database") == _posted(server_rig)[0].content


_AFTER_A_LOST_ANSWER = [
    (401, {}, False),
    (400, {}, True),
    (404, {}, False),
    (429, {}, False),
    (429, {"Retry-After": "600"}, False),
    (429, {"Retry-After": "1"}, False),
]


@pytest.mark.parametrize(("status", "headers", "goes_on"), _AFTER_A_LOST_ANSWER)
def test_a_lost_answer_then_a_final_status_is_no_answer(
    server_rig: Rig, status: int, headers: dict[str, str], goes_on: bool
) -> None:
    def database(request: httpx.Request) -> httpx.Response:
        return _status(status, headers)(request)

    refused = _first(1, _lost, database)

    def on_record(request: httpx.Request) -> httpx.Response:
        unit = server_rig.server.tokens[request.headers["Authorization"].removeprefix("Bearer ")]
        return refused(request) if unit == "database" else server_rig.server.pending(request)

    server_rig.server.on_record = on_record
    result = server_rig.upload()
    first, second = result.units
    assert (first.status, first.may_still_be_accepted) == (UnitStatus.NO_ANSWER, True)
    assert result.advice is not None and "the upload of unit database" in result.advice
    assert second.status is (UnitStatus.ACCEPTED if goes_on else UnitStatus.NOT_SENT)


@pytest.mark.parametrize("failure", [_status(503), _unreached, _lost])
def test_a_token_that_cannot_be_had_for_now_is_asked_for_again_while_sending(server_rig: Rig, failure: Answer) -> None:
    server_rig.server.on_token = _first(5, failure, server_rig.server.token)
    result = server_rig.upload()
    assert (_statuses(result), result.exit_code) == (_ACCEPTED, ExitCode.OK)


def test_an_identity_token_service_that_is_out_is_asked_again_while_sending(
    server_rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    _identity_service_out(monkeypatch, 5)
    assert _statuses(server_rig.upload()) == _ACCEPTED


def test_an_identity_token_service_that_is_out_keeps_a_polled_record_waiting(
    server_rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    def late(request: httpx.Request) -> httpx.Response:
        answer = server_rig.server.pending(request)
        if len(server_rig.server.records) == 2:
            server_rig.clock.now += LIFETIME_SECONDS
            _identity_service_out(monkeypatch, 2)
        return answer

    server_rig.server.on_record = late
    result = server_rig.upload()
    assert _statuses(result) == _ACCEPTED, [unit.sentence for unit in result.units]


def _identity_service_out(monkeypatch: pytest.MonkeyPatch, times: int) -> None:
    """The CI system's token service answers 503, a status its route does not list, ``times`` times."""
    given = GITHUB_ACTIONS.request
    left = [times]

    def request(environ: dict[str, str], audience: str, *, sleep: Callable[[float], None]) -> IdentityToken:
        if not left[0]:
            return given(environ, audience, sleep=sleep)
        left[0] -= 1
        return type(GITHUB_ACTIONS).request(GITHUB_ACTIONS, environ, audience, sleep=sleep)

    def transport(url: str, environ: object, *, sleep: Callable[[float], None]) -> Transport:
        return Transport(url, {}, sleep=sleep, mock=httpx.MockTransport(_status(503)))

    monkeypatch.setattr(github, "Transport", transport)
    monkeypatch.setattr(GITHUB_ACTIONS, "request", request)


def test_the_cli_waits_at_least_its_own_wait_whatever_the_server_asks(server_rig: Rig) -> None:
    server_rig.server.on_file = _first(4, _status(503, {"Retry-After": "0"}), server_rig.server.receipt)
    assert _statuses(server_rig.upload()) == _ACCEPTED
    assert UNAVAILABLE_RETRY_WAIT_SECONDS in server_rig.clock.waits


def test_a_busy_server_s_longer_wait_is_used_up_to_the_cap_while_polling(server_rig: Rig) -> None:
    server_rig.server.on_poll = _first(1, _status(503, {"Retry-After": "300"}), server_rig.server.accepted)
    assert _statuses(server_rig.upload()) == _ACCEPTED
    assert MAX_RETRY_WAIT_SECONDS in server_rig.clock.waits


@pytest.mark.parametrize("route", ["on_file", "on_record", "on_poll"])
def test_a_429_with_a_wait_is_tried_again(server_rig: Rig, route: str) -> None:
    after = {
        "on_file": server_rig.server.receipt,
        "on_record": server_rig.server.pending,
        "on_poll": server_rig.server.accepted,
    }[route]
    setattr(server_rig.server, route, _first(6, _status(429, {"Retry-After": "1"}), after))
    assert _statuses(server_rig.upload()) == _ACCEPTED


@pytest.mark.parametrize("route", ["on_file", "on_record", "on_poll"])
def test_the_words_of_the_deadline_hold_the_last_failure(server_rig: Rig, route: str) -> None:
    setattr(server_rig.server, route, _status(503, _BUSY))
    assert "the server was busy" in server_rig.upload().units[0].sentence


def test_an_error_of_the_system_while_polling_is_of_that_unit(server_rig: Rig) -> None:
    def fails(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith(upload_id(1)):
            raise OSError(5, "Input/output error")
        return server_rig.server.accepted(request)

    server_rig.server.on_poll = fails
    result = server_rig.upload()
    assert _statuses(result) == [UnitStatus.NO_ANSWER, UnitStatus.ACCEPTED]
    assert (result.units[0].exit_code, "Input/output error" in result.units[0].sentence) == (
        ExitCode.RECORD_NOT_SAVED,
        True,
    )


def test_a_lost_answer_at_the_deadline_is_no_answer(server_rig: Rig) -> None:
    def at_the_deadline(request: httpx.Request) -> httpx.Response:
        server_rig.clock.now += NO_NEW_ANSWER_DEADLINE_SECONDS
        return _lost(request)

    server_rig.server.on_record = at_the_deadline
    assert server_rig.upload().units[0].status is UnitStatus.NO_ANSWER


@pytest.mark.parametrize("failure", [_unreached, _status(503)])
@pytest.mark.parametrize("route", ["on_file", "on_record"])
def test_a_server_unavailable_for_now_is_tried_again(server_rig: Rig, route: str, failure: Answer) -> None:
    after = server_rig.server.receipt if route == "on_file" else server_rig.server.pending
    setattr(server_rig.server, route, _first(6, failure, after))
    result = server_rig.upload()
    assert (_statuses(result), result.exit_code) == (_ACCEPTED, ExitCode.OK)


@pytest.mark.parametrize("failure", [_lost, _status(502)])
def test_a_file_with_an_unknown_outcome_is_sent_again(server_rig: Rig, failure: Answer) -> None:
    server_rig.server.on_file = _first(3, failure, server_rig.server.receipt)
    assert _statuses(server_rig.upload()) == _ACCEPTED


@pytest.mark.parametrize("route", ["on_file", "on_record"])
def test_a_longer_wait_than_the_cli_waits_is_cut_to_the_cap_and_tried_again(server_rig: Rig, route: str) -> None:
    after = server_rig.server.receipt if route == "on_file" else server_rig.server.pending
    setattr(server_rig.server, route, _first(1, _status(503, {"Retry-After": "600"}), after))
    result = server_rig.upload()
    assert (_statuses(result), server_rig.clock.waits[0]) == (_ACCEPTED, 60.0)


@pytest.mark.parametrize("failure", [_lost, _unreached, _status(502), _status(503)])
def test_a_short_outage_while_polling_is_waited_out(server_rig: Rig, failure: Answer) -> None:
    server_rig.server.on_poll = _first(5, failure, server_rig.server.accepted)
    result = server_rig.upload()
    assert (_statuses(result), result.advice) == (_ACCEPTED, None)


def test_a_server_busy_while_polling_until_the_deadline_leaves_no_answer(server_rig: Rig) -> None:
    server_rig.server.on_poll = _status(503, _BUSY)
    result = server_rig.upload()
    assert _statuses(result) == _NO_ANSWERS
    assert "The CLI stopped waiting, because 30 minutes passed with no final answer." in result.units[0].sentence
    assert server_rig.clock.now - 1000.0 < NO_NEW_ANSWER_DEADLINE_SECONDS + 120


def test_a_round_does_not_go_on_past_the_deadline_for_records_already_asked_for(server_rig: Rig) -> None:
    polls: list[str] = []

    def still_waiting(request: httpx.Request) -> httpx.Response:
        submission = request.url.path.rsplit("/", 1)[1]
        polls.append(submission)
        if len(polls) > 2:
            server_rig.clock.now += NO_NEW_ANSWER_DEADLINE_SECONDS
        return json_response(202, server_rig.server.pending_of(submission, server_rig.server.records[submission]))

    server_rig.server.on_poll = still_waiting
    assert _statuses(server_rig.upload()) == _NO_ANSWERS
    assert len(polls) == 3


def test_a_record_the_server_does_not_know_is_not_said_to_be_acceptable(server_rig: Rig) -> None:
    server_rig.server.on_poll = _status(404)
    result = server_rig.upload()
    assert _statuses(result) == _NO_ANSWERS and result.advice is None
    sentence = result.units[0].sentence
    assert "may still accept" not in sentence
    assert "answered that it has no such record for this unit. Report it to whoever runs the server." in sentence


def test_a_token_that_cannot_be_renewed_for_now_keeps_the_record_waiting(server_rig: Rig) -> None:
    given = server_rig.server.token

    def late(request: httpx.Request) -> httpx.Response:
        answer = server_rig.server.pending(request)
        if len(server_rig.server.records) == 2:
            # Both tokens are now at their end, and the token route is out for a while.
            server_rig.clock.now += LIFETIME_SECONDS
            server_rig.server.on_token = _first(2, _status(503), given)
        return answer

    server_rig.server.on_record = late
    result = server_rig.upload()
    assert _statuses(result) == _ACCEPTED, [unit.sentence for unit in result.units]
    assert server_rig.server.asked.count("token") > 3


def test_a_token_of_another_run_stops_the_sending(server_rig: Rig) -> None:
    def other_run(request: httpx.Request) -> httpx.Response:
        answer = json.loads(server_rig.server.token(request).read())
        return json_response(200, answer | {"run_id": "00000000-0000-4000-8000-00000000000a"})

    def then_the_token_ends(request: httpx.Request) -> httpx.Response:
        server_rig.clock.now += LIFETIME_SECONDS
        server_rig.server.on_token = other_run
        return server_rig.server.receipt(request)

    server_rig.server.on_file = then_the_token_ends
    result = server_rig.upload()
    first, second = result.units
    assert (first.status, first.exit_code) == (UnitStatus.NOT_SENT, ExitCode.INTEGRITY_FAILED)
    assert second.sentence.startswith(
        "The record was not sent, because the CLI stopped sending after an earlier unit failed. "
    )
    assert server_rig.server.asked.count("file") == 1 and "record" not in server_rig.server.asked


@pytest.mark.parametrize("limit", ["RECORD_LIMITS", "READ_DOCUMENT_LIMITS"])
def test_a_document_over_the_server_s_limit_is_refused_before_anything_is_sent(
    server_rig: Rig, monkeypatch: pytest.MonkeyPatch, limit: str
) -> None:
    small = SentDocumentLimits(max_bytes=10, max_values=10)
    monkeypatch.setattr(tracked_unit, limit, small if limit == "RECORD_LIMITS" else {"unresolved_resources": small})
    with pytest.raises(InvalidInputError, match="is too large to send"):
        server_rig.upload()
    assert server_rig.server.requests == []


@pytest.mark.parametrize("failure", [OSError(28, "No space left on device"), RecordNotSavedError("No space left.")])
def test_a_record_that_cannot_be_written_does_not_lose_the_other_results(
    server_rig: Rig, monkeypatch: pytest.MonkeyPatch, failure: Exception
) -> None:
    real = PreparedRuntimeCheck._write

    def write(check: PreparedRuntimeCheck, given):  # type: ignore[no-untyped-def]
        if given.unit == "database":
            raise failure
        return real(check, given)

    monkeypatch.setattr(PreparedRuntimeCheck, "_write", write)
    result = server_rig.upload()
    assert _statuses(result) == [UnitStatus.NOT_SENT, UnitStatus.ACCEPTED]
    assert (result.units[0].exit_code, "No space left" in result.units[0].sentence) == (ExitCode.RECORD_NOT_SAVED, True)


@pytest.mark.parametrize(("field", "said"), [("unit", "of the unit database"), ("run", "of this job's run")])
def test_a_record_of_another_run_or_unit_is_not_sent(
    server_rig: Rig, monkeypatch: pytest.MonkeyPatch, field: str, said: str
) -> None:
    real = runtime_upload.read_record

    def other(path: Path):  # type: ignore[no-untyped-def]
        car, document = real(path)
        changed = car.run.model_copy(update={"id": "another"}) if field == "run" else "another"
        return car.model_copy(update={field: changed}), document

    monkeypatch.setattr(runtime_upload, "read_record", other)
    monkeypatch.setattr(runtime_upload, "read_capped", lambda path, cap: _canonical(other(path)[0]))
    result = server_rig.upload()
    assert [unit.exit_code for unit in result.units] == [ExitCode.INTEGRITY_FAILED] * 2
    assert said in result.units[0].sentence
    assert "record" not in server_rig.server.asked


def _canonical(car) -> bytes:  # type: ignore[no-untyped-def]
    return canonical_bytes(car.model_dump(mode="json", by_alias=True))


def test_an_error_of_the_caller_s_own_is_not_caught(server_rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(self: list[object], item: object) -> None:
        raise OSError("the caller's own")

    server_rig.told = type("Told", (list,), {"append": fail})()
    with pytest.raises(OSError, match="the caller's own"):
        server_rig.upload()


@pytest.mark.parametrize("failure", [OSError(28, "No space left on device"), RecordNotSavedError("No space left.")])
def test_an_unsent_record_that_cannot_be_written_says_both_failures(
    server_rig: Rig, monkeypatch: pytest.MonkeyPatch, failure: Exception
) -> None:
    real = PreparedRuntimeCheck._write

    def write(check: PreparedRuntimeCheck, given):  # type: ignore[no-untyped-def]
        if given.unit == "left-out":
            raise failure
        return real(check, given)

    monkeypatch.setattr(PreparedRuntimeCheck, "_write", write)
    server_rig.server.on_file = _status(401)
    second = server_rig.upload().units[1]
    assert second.status is UnitStatus.NOT_SENT
    assert "stopped sending after an earlier unit failed" in second.sentence and "No space left" in second.sentence
