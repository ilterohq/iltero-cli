"""Asking for a build run's statement: a new token for each request, and every wait and count limited."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Final, get_args

import httpx
import pytest
from iltero_schemas.statement import MAX_RUN_STATEMENT_BYTES

from iltero.cloud.credentials import IdentityToken
from iltero.cloud.identity.github import GITHUB_ACTIONS
from iltero.cloud.image import build_statement
from iltero.cloud.image.build_statement import (
    STATEMENT_POLL_FLOOR_SECONDS,
    STATEMENT_WAIT_SECONDS,
    StatementFound,
    StatementMissing,
    StatementOutcome,
    fetch_run_statement,
)
from iltero.cloud.models.runs import RunStatementNotMade, RunStatementPending
from iltero.cloud.runs.statement import GET_RUN_STATEMENT
from iltero.cloud.status_answers import MAX_RETRY_WAIT_SECONDS
from iltero.cloud.transport_errors import NotStoredError, RefusedError, ServerDefectError
from iltero.core.exceptions import InvalidInputError
from tests.unit.cloud.conftest import (
    API_URL,
    IDENTITY_TOKEN_VALUE,
    JOB_ID,
    RUN_ID,
    Recorder,
    identity_token_with,
    json_response,
    raw_response,
)

_GITHUB_JOB: Final = {"GITHUB_ACTIONS": "true"}
_ENVELOPE: Final = b'{"payload":  "x",\n "signatures": []}\n'


class Clock:
    """A clock that only moves when the CLI sleeps."""

    def __init__(self) -> None:
        self.now = 1000.0
        self.slept: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


@pytest.fixture
def issued(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The runner issues a new identity token on each request, and keeps each one it issued."""
    tokens: list[str] = []

    def request(environ: Mapping[str, str], audience: str, *, sleep: Callable[[float], None]) -> IdentityToken:
        tokens.append(identity_token_with({"check_run_id": int(JOB_ID), "n": len(tokens)}))
        return IdentityToken(tokens[-1])

    monkeypatch.setattr(GITHUB_ACTIONS, "request", request)
    monkeypatch.setattr(GITHUB_ACTIONS, "available", lambda environ: True)
    return tokens


def _pending(seconds: int = 30, header: str | None = None, run_id: str = RUN_ID) -> httpx.Response:
    body = {
        "apiVersion": "iltero.com/v1",
        "kind": "RunStatementPending",
        "run_id": run_id,
        "retry_after_seconds": seconds,
    }
    return json_response(202, body, None if header is None else {"Retry-After": header})


def _not_made(reason: str = "statement_not_made", run_id: str = RUN_ID) -> httpx.Response:
    body = {"apiVersion": "iltero.com/v1", "kind": "RunStatementNotMade", "run_id": run_id, "reason": reason}
    return json_response(409, body)


def _statement() -> httpx.Response:
    return raw_response(200, _ENVELOPE, {"Content-Type": "application/json"})


def _fetch(
    recorder: Recorder, clock: Clock, environ: Mapping[str, str] = _GITHUB_JOB, run_id: str = RUN_ID
) -> StatementOutcome:
    with recorder.transport() as transport:
        return fetch_run_statement(transport, environ, API_URL, run_id, clock=clock, sleep=clock.sleep)


class TestAnswers:
    def test_the_statement_is_returned_as_the_exact_bytes_the_server_sent(self, issued: list[str]) -> None:
        recorder = Recorder(_statement())
        assert _fetch(recorder, Clock()) == StatementFound(_ENVELOPE)
        assert str(recorder.requests[0].url) == f"{API_URL}/runs/{RUN_ID}/statement"

    @pytest.mark.parametrize("reason", ["statement_not_made", "deployment_does_not_sign"])
    def test_each_final_reason_of_a_409_is_returned(self, issued: list[str], reason: str) -> None:
        recorder = Recorder(_not_made(reason))
        assert _fetch(recorder, Clock()) == StatementMissing(reason)  # type: ignore[arg-type]
        assert len(recorder.requests) == 1

    def test_a_refusal_is_the_existing_refused_error(self, issued: list[str]) -> None:
        with pytest.raises(RefusedError):
            _fetch(Recorder(json_response(401, {})), Clock())

    def test_a_limit_after_the_resends_is_the_existing_not_stored_error(self, issued: list[str]) -> None:
        busy = json_response
        recorder = Recorder(*[busy(429, {}, {"Retry-After": "1"}) for _ in range(3)])
        with pytest.raises(NotStoredError):
            _fetch(recorder, Clock())

    def test_a_202_or_409_for_another_run_is_a_server_defect(self, issued: list[str]) -> None:
        other = "11111111-1111-4111-8111-11111111111a"
        for answer in (_pending(run_id=other), _not_made(run_id=other)):
            with pytest.raises(ServerDefectError, match="a different run"):
                _fetch(Recorder(answer), Clock())

    def test_the_two_notice_models_refuse_an_unknown_member_and_a_missing_one(self) -> None:
        with pytest.raises(ValueError):
            RunStatementNotMade.model_validate(
                {"apiVersion": "iltero.com/v1", "kind": "RunStatementNotMade", "run_id": RUN_ID, "reason": "other"}
            )
        with pytest.raises(ValueError):
            RunStatementPending.model_validate(
                {"apiVersion": "iltero.com/v1", "kind": "RunStatementPending", "run_id": RUN_ID}
            )

    @pytest.mark.parametrize("seconds", [0, -1, 3601])
    def test_a_wait_outside_the_allowed_range_is_a_server_defect(self, issued: list[str], seconds: int) -> None:
        with pytest.raises(ServerDefectError, match="does not have the expected format"):
            _fetch(Recorder(_pending(seconds)), Clock())


class TestRunId:
    @pytest.mark.parametrize("run_id", ["", "not-a-uuid", RUN_ID.upper(), f"{RUN_ID}/../x", RUN_ID + "0"])
    def test_a_run_id_that_is_not_a_lowercase_uuid_is_refused_before_any_request(
        self, issued: list[str], run_id: str
    ) -> None:
        recorder = Recorder()
        with pytest.raises(InvalidInputError, match="UUID"):
            _fetch(recorder, Clock(), run_id=run_id)
        assert recorder.requests == [] and issued == []


class TestPolling:
    def test_each_request_is_sent_with_its_own_new_identity_token(self, issued: list[str]) -> None:
        recorder = Recorder(_pending(), _pending(), _statement())
        assert isinstance(_fetch(recorder, Clock()), StatementFound)
        sent = [request.headers["Authorization"].removeprefix("Bearer ") for request in recorder.requests]
        assert sent == issued and len(set(sent)) == 3

    @pytest.mark.parametrize(
        ("seconds", "header", "waited"),
        [
            (1, None, STATEMENT_POLL_FLOOR_SECONDS),
            (1, "2", STATEMENT_POLL_FLOOR_SECONDS),
            (30, None, 30.0),
            (20, "40", 40.0),
            (3600, None, MAX_RETRY_WAIT_SECONDS),
            (30, "9999", MAX_RETRY_WAIT_SECONDS),
        ],
        ids=["floor", "floor over a small header", "the body", "the larger header", "ceiling", "ceiling over header"],
    )
    def test_the_wait_follows_the_larger_ask_between_the_floor_and_the_ceiling(
        self, issued: list[str], seconds: int, header: str | None, waited: float
    ) -> None:
        clock = Clock()
        _fetch(Recorder(_pending(seconds, header), _statement()), clock)
        assert clock.slept == [waited]

    def test_the_wait_never_runs_past_the_deadline_and_the_last_wait_ends_it(self, issued: list[str]) -> None:
        clock = Clock()
        recorder = Recorder(*[_pending(60) for _ in range(100)])
        assert _fetch(recorder, clock) == StatementMissing("timed_out")
        assert sum(clock.slept) == STATEMENT_WAIT_SECONDS and max(clock.slept) <= MAX_RETRY_WAIT_SECONDS
        assert len(recorder.requests) == 30

    def test_a_pending_answer_after_the_deadline_is_final(self, issued: list[str]) -> None:
        clock = Clock()

        class Slow(Recorder):
            def handle(self, request: httpx.Request) -> httpx.Response:
                clock.now += STATEMENT_WAIT_SECONDS + 1
                return super().handle(request)

        assert _fetch(Slow(_pending()), clock) == StatementMissing("timed_out")
        assert clock.slept == []

    def test_no_token_is_fetched_once_the_request_limit_is_reached(
        self, issued: list[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(build_statement, "MAX_STATEMENT_REQUESTS", 2)
        recorder = Recorder(_pending(), _pending())
        assert _fetch(recorder, Clock()) == StatementMissing("timed_out")
        assert len(recorder.requests) == 2 and len(issued) == 2

    def test_the_request_limit_counts_every_request_sent_including_resends(
        self, issued: list[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(build_statement, "MAX_STATEMENT_REQUESTS", 4)
        busy = json_response(503, {}, {"Retry-After": "1"})
        recorder = Recorder(busy, json_response(503, {}, {"Retry-After": "1"}), _pending(), _pending(), _pending())
        assert _fetch(recorder, Clock()) == StatementMissing("timed_out")
        assert len(recorder.requests) == 4


class TestOneTokenFromTheEnvironment:
    _ENVIRON: Final = {"ILTERO_ID_TOKEN": IDENTITY_TOKEN_VALUE}

    def test_a_statement_is_fetched_with_one_request(self) -> None:
        recorder = Recorder(_statement())
        assert _fetch(recorder, Clock(), self._ENVIRON) == StatementFound(_ENVELOPE)
        assert len(recorder.requests) == 1

    def test_a_pending_answer_stops_with_statement_not_ready_and_no_wait(self) -> None:
        clock, recorder = Clock(), Recorder(_pending(), _statement())
        assert _fetch(recorder, clock, self._ENVIRON) == StatementMissing("statement_not_ready")
        assert len(recorder.requests) == 1 and clock.slept == []

    def test_a_busy_server_is_not_asked_again(self) -> None:
        recorder = Recorder(json_response(503, {}, {"Retry-After": "1"}), _statement())
        with pytest.raises(NotStoredError):
            _fetch(recorder, Clock(), self._ENVIRON)
        assert len(recorder.requests) == 1


def test_the_route_answer_is_capped_at_the_largest_statement() -> None:
    assert GET_RUN_STATEMENT.answer_cap == MAX_RUN_STATEMENT_BYTES
    assert GET_RUN_STATEMENT.answer_is_file
    assert set(GET_RUN_STATEMENT.other_answers) == {202, 409}


def test_every_reason_the_route_gives_has_a_sentence() -> None:
    assert set(build_statement.STATEMENT_SENTENCES) == set(get_args(build_statement.StatementReason))
