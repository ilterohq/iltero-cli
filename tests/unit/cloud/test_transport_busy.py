"""The typed errors of the transport that a caller can act on."""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from iltero.cloud.credentials import RunToken
from iltero.cloud.iac.runtime_models import RuntimeFileQuery
from iltero.cloud.iac.runtime_routes import UPLOAD_RUNTIME_FILE
from iltero.cloud.status_answers import MAX_RETRY_WAIT_SECONDS
from iltero.cloud.transport import Transport
from iltero.cloud.transport_errors import (
    ConflictError,
    NotFoundError,
    NotStoredError,
    OutcomeUnknownError,
    RefusedError,
    ServerBusyError,
    ServerDefectError,
    UnavailableError,
    UnreadableAnswerError,
)
from iltero.core.exceptions import IlteroError
from tests.unit.cloud.conftest import RUN_TOKEN_VALUE, Recorder, json_response

_QUERY = RuntimeFileQuery(kind="runtime_report", unit="database", name="report.json")


def _send(recorder: Recorder) -> None:
    transport: Transport = recorder.transport()
    with transport:
        transport.exchange(UPLOAD_RUNTIME_FILE, RunToken(RUN_TOKEN_VALUE), query=_QUERY, file=b"[]")


def test_a_server_busy_on_every_attempt_is_a_typed_error_with_the_wait() -> None:
    recorder = Recorder(*[json_response(503, {}, {"Retry-After": "5"}) for _ in range(4)])
    with pytest.raises(ServerBusyError, match="was busy") as caught:
        _send(recorder)
    assert 5 <= caught.value.wait <= 6 and len(recorder.requests) == 4


def test_a_429_with_a_wait_on_every_attempt_is_a_busy_server_too() -> None:
    recorder = Recorder(*[json_response(429, {}, {"Retry-After": "5"}) for _ in range(4)])
    with pytest.raises(ServerBusyError, match="was busy"):
        _send(recorder)


@pytest.mark.parametrize(("status", "headers"), [(503, {}), (429, {})])
def test_an_answer_with_no_wait_is_not_a_busy_server(status: int, headers: dict[str, str]) -> None:
    recorder = Recorder(*[json_response(status, {}, headers) for _ in range(4)])
    with pytest.raises(NotStoredError) as caught:
        _send(recorder)
    assert not isinstance(caught.value, ServerBusyError)


def test_a_conflict_is_a_typed_error() -> None:
    recorder = Recorder(json_response(409, {}))
    with pytest.raises(ConflictError, match="different report"):
        _send(recorder)


_GONE = httpx.ReadTimeout("failed")
_REFUSED = httpx.ConnectError("failed")
_WAIT = json_response(503, {}, {"Retry-After": "5"})


@pytest.mark.parametrize(
    "answers",
    [
        [_GONE, _GONE],
        [json_response(500, {})],
        [json_response(502, {})],
        [json_response(504, {})],
        [json_response(201, {})],
        [json_response(503, {})],
    ],
)
def test_a_request_that_may_have_been_acted_on_has_an_unknown_outcome(answers: list[Any]) -> None:
    with pytest.raises(OutcomeUnknownError):
        _send(Recorder(*answers))


@pytest.mark.parametrize(
    ("after", "kind"),
    [
        ([_WAIT] * 3, ServerBusyError),
        ([_REFUSED] * 3, UnavailableError),
        ([json_response(503, {}, {"Retry-After": "600"})], ServerBusyError),
        ([json_response(401, {})], RefusedError),
        ([json_response(400, {})], ServerDefectError),
        ([json_response(404, {})], NotFoundError),
        ([json_response(429, {})], NotStoredError),
    ],
)
def test_a_failure_after_an_attempt_with_no_answer_says_so_and_keeps_its_kind(
    after: list[Any], kind: type[IlteroError]
) -> None:
    with pytest.raises(kind) as caught:
        _send(Recorder(_GONE, *after))
    assert type(caught.value) is kind and caught.value.an_earlier_attempt_may_have_arrived


def test_a_failure_with_no_earlier_attempt_does_not_say_so() -> None:
    with pytest.raises(RefusedError) as caught:
        _send(Recorder(json_response(401, {})))
    assert not caught.value.an_earlier_attempt_may_have_arrived


def test_a_server_never_reached_is_unavailable_with_no_unknown_outcome() -> None:
    with pytest.raises(UnavailableError) as caught:
        _send(Recorder(*[_REFUSED] * 4))
    assert not isinstance(caught.value, OutcomeUnknownError)


def test_a_wait_longer_than_the_cap_is_a_busy_server_with_the_cap() -> None:
    recorder = Recorder(json_response(503, {}, {"Retry-After": "600"}))
    with pytest.raises(ServerBusyError, match="asked the CLI to wait 600 seconds") as caught:
        _send(recorder)
    assert (caught.value.wait, len(recorder.requests)) == (MAX_RETRY_WAIT_SECONDS, 1)


def test_an_answer_that_cannot_be_read_is_its_own_kind_of_defect() -> None:
    with pytest.raises(UnreadableAnswerError, match="does not have the expected format"):
        _send(Recorder(json_response(200, {})))
