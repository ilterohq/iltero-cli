"""A route's other answers and file answer: typed, checked like any answer, and never sent again."""

from __future__ import annotations

import dataclasses
import gzip
from typing import Any, Final

import pytest
from iltero_schemas.models.common.base import StrictModel

from iltero.cloud.credentials import IdentityToken, RunToken
from iltero.cloud.file_answers import FileAnswer
from iltero.cloud.route import Route
from iltero.cloud.transport import SERVER
from iltero.cloud.transport_errors import NotStoredError, ServerDefectError
from tests.unit.cloud.conftest import Recorder, json_response, raw_response


class Waiting(StrictModel):
    seconds: int


class Gone(StrictModel):
    why: str


_CAP: Final = 64
# The statuses this test route handles, so a refusal test can name any of them.
_STATUSES: Final = frozenset({100, 101, 200, 202, 204, 207, 302, 400, 401, 409, 429, 500, 502, 503})
ROUTE: Final = Route(
    name="wait",
    purpose="waiting",
    peer=SERVER,
    method="GET",
    path="things",
    credential=IdentityToken,
    query=None,
    request=None,
    answer=Waiting,
    success=200,
    statuses=_STATUSES,
    answer_cap=_CAP,
    idempotent=True,
    body_is_file=False,
    other_answers={202: Waiting, 409: Gone},
    request_cap=None,
)
FILE_ROUTE: Final = dataclasses.replace(ROUTE, answer=FileAnswer)


def _refused(**changes: Any) -> None:
    dataclasses.replace(ROUTE, **changes)


class TestRouteRules:
    @pytest.mark.parametrize("status", [418, 208])
    def test_an_other_answer_must_be_a_status_the_route_handles(self, status: int) -> None:
        with pytest.raises(ValueError, match="one of the statuses it handles"):
            _refused(other_answers={status: Waiting})

    def test_an_other_answer_cannot_be_the_success_status(self) -> None:
        with pytest.raises(ValueError, match="is the success status"):
            _refused(other_answers={200: Waiting})

    @pytest.mark.parametrize("status", [401, 429, 503, 400, 302, 204, 100, 101, 500, 502])
    def test_an_other_answer_cannot_be_a_refusal_a_limit_a_client_defect_or_a_redirect(self, status: int) -> None:
        with pytest.raises(ValueError, match="cannot be an other answer"):
            _refused(other_answers={status: Waiting})

    def test_a_route_answers_a_file_exactly_when_its_answer_is_file_answer(self) -> None:
        assert FILE_ROUTE.answer_is_file and not ROUTE.answer_is_file

    def test_other_answers_cannot_be_changed_after_the_checks(self) -> None:
        with pytest.raises(TypeError):
            ROUTE.other_answers[418] = Waiting  # type: ignore[index]

    def test_other_answers_are_a_copy_so_changing_the_given_mapping_changes_nothing(self) -> None:
        given: dict[int, type[StrictModel]] = {202: Waiting}
        route = dataclasses.replace(ROUTE, other_answers=given)
        given[401] = Waiting
        assert dict(route.other_answers) == {202: Waiting}

    def test_a_route_has_no_other_answers_unless_it_names_them(self) -> None:
        assert dataclasses.replace(ROUTE, other_answers={}).other_answers == {}


class TestExistingCallers:
    def test_a_route_with_no_other_answers_still_raises_on_an_answer_that_is_not_its_success(
        self, identity_token: IdentityToken
    ) -> None:
        plain = dataclasses.replace(ROUTE, other_answers={}, statuses=frozenset({200, 202, 409, 401}))
        for status in (202, 409):
            recorder = Recorder(json_response(status, {"seconds": 1}))
            with pytest.raises(NotStoredError, match=f"answered with status {status}"):
                recorder.transport().call(plain, identity_token)

    def test_exchange_refuses_a_route_with_other_answers_or_a_file_answer(self, identity_token: IdentityToken) -> None:
        for route in (ROUTE, FILE_ROUTE):
            with pytest.raises(TypeError, match="answered"):
                Recorder().transport().exchange(route, identity_token)


class TestFileAnswer:
    def test_the_file_comes_back_as_the_exact_bytes(self, identity_token: IdentityToken) -> None:
        content = b'{"b": 1,  "a": 2}\n'
        recorder = Recorder(raw_response(200, content, {"Content-Type": "application/json"}))
        got = recorder.transport().answered(FILE_ROUTE, identity_token)
        assert got.file == content and got.answer is None and got.other is None

    def test_a_file_over_the_cap_is_refused(self, identity_token: IdentityToken) -> None:
        recorder = Recorder(raw_response(200, b" " * (_CAP + 1), {"Content-Type": "application/json"}))
        with pytest.raises(ServerDefectError, match="larger than"):
            recorder.transport().answered(FILE_ROUTE, identity_token)

    def test_a_file_exactly_at_the_cap_is_kept(self, identity_token: IdentityToken) -> None:
        recorder = Recorder(raw_response(200, b" " * _CAP, {"Content-Type": "application/json"}))
        assert recorder.transport().answered(FILE_ROUTE, identity_token).file == b" " * _CAP

    def test_a_file_that_is_not_served_as_json_is_refused(self, identity_token: IdentityToken) -> None:
        recorder = Recorder(raw_response(200, b"{}", {"Content-Type": "application/octet-stream"}))
        with pytest.raises(ServerDefectError, match="not JSON"):
            recorder.transport().answered(FILE_ROUTE, identity_token)

    def test_a_compressed_file_is_refused(self, identity_token: IdentityToken) -> None:
        headers = {"Content-Type": "application/json", "Content-Encoding": "gzip"}
        recorder = Recorder(raw_response(200, gzip.compress(b"{}"), headers))
        with pytest.raises(ServerDefectError, match="compressed"):
            recorder.transport().answered(FILE_ROUTE, identity_token)


class TestOtherAnswers:
    def test_an_other_answer_comes_back_typed_with_the_wait_the_server_asked_for(
        self, identity_token: IdentityToken
    ) -> None:
        recorder = Recorder(json_response(202, {"seconds": 30}, {"Retry-After": "45"}))
        got = recorder.transport().answered(ROUTE, identity_token)
        assert got.status == 202 and got.other == Waiting(seconds=30) and got.retry_after == 45.0
        assert got.file is None and got.answer is None

    def test_each_other_status_is_read_with_its_own_model(self, identity_token: IdentityToken) -> None:
        recorder = Recorder(json_response(409, {"why": "never"}))
        assert recorder.transport().answered(ROUTE, identity_token).other == Gone(why="never")

    def test_the_success_answer_of_such_a_route_is_typed_as_before(self, identity_token: IdentityToken) -> None:
        recorder = Recorder(json_response(200, {"seconds": 3}))
        got = recorder.transport().answered(ROUTE, identity_token)
        assert got.answer == Waiting(seconds=3) and got.other is None

    def test_an_other_answer_that_breaks_its_model_is_a_server_defect(self, identity_token: IdentityToken) -> None:
        recorder = Recorder(json_response(202, {"seconds": 1, "extra": True}))
        with pytest.raises(ServerDefectError, match="does not have the expected format"):
            recorder.transport().answered(ROUTE, identity_token)

    @pytest.mark.parametrize(
        ("response", "message"),
        [
            (raw_response(202, b'{"seconds": 1}', {"Content-Type": "text/html"}), "not JSON"),
            (
                raw_response(
                    202,
                    gzip.compress(b'{"seconds": 1}'),
                    {"Content-Type": "application/json", "Content-Encoding": "gzip"},
                ),
                "compressed",
            ),
            (raw_response(202, b'{"seconds": 1, "seconds": 2}', {"Content-Type": "application/json"}), "strict JSON"),
            (json_response(202, {"seconds": 1, "pad": "x" * 5000}), "larger than"),
        ],
        ids=["content type", "compression", "strict JSON", "size cap"],
    )
    def test_an_other_answer_goes_through_the_same_checks_as_a_success(
        self, identity_token: IdentityToken, response: Any, message: str
    ) -> None:
        with pytest.raises(ServerDefectError, match=message):
            Recorder(response).transport().answered(ROUTE, identity_token)

    def test_an_other_answer_is_never_sent_again(self, run_token: RunToken) -> None:
        repeatable = dataclasses.replace(ROUTE, credential=RunToken)
        assert repeatable.repeatable
        recorder = Recorder(json_response(202, {"seconds": 1}), json_response(200, {"seconds": 2}))
        recorder.transport().answered(repeatable, run_token)
        assert len(recorder.requests) == 1 and recorder.waits == []

    def test_a_status_the_route_does_not_list_as_an_other_answer_is_still_an_error(
        self, identity_token: IdentityToken
    ) -> None:
        recorder = Recorder(json_response(500, {"seconds": 1}))
        with pytest.raises(NotStoredError, match="status 500"):
            recorder.transport().answered(ROUTE, identity_token)

    def test_a_transport_checks_the_credential_for_other_answers_too(self) -> None:
        with pytest.raises(TypeError):
            Recorder().transport().answered(ROUTE, "token")  # type: ignore[arg-type]
