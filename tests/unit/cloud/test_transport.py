"""The transport: every connection rule, each with a named test, over a transport that records what it sends."""

from __future__ import annotations

import dataclasses
import gzip
import json
from typing import Any, Final
from uuid import uuid4

import httpx
import pytest
from iltero_schemas.canonical.common.encoding import canonical_bytes
from iltero_schemas.models.common.base import StrictModel

from iltero.cloud.credentials import IdentityToken, RunToken
from iltero.cloud.retry_after import retry_after_seconds
from iltero.cloud.route import Route
from iltero.cloud.status_answers import MAX_RETRY_WAIT_SECONDS, RETRY_JITTER_SECONDS
from iltero.cloud.transport import (
    MAX_ATTEMPTS,
    SERVER,
    Transport,
    linked_server_url,
)
from iltero.cloud.transport_errors import NotStoredError, RetryLaterError, ServerDefectError
from iltero.config.schema import PlatformConfig
from iltero.core.exceptions import UsageError
from tests.unit.cloud.conftest import API_URL, RUN_TOKEN_VALUE, Recorder, json_response, raw_response


class Probe(StrictModel):
    value: int


class Ask(StrictModel):
    question: str


_CAP: Final = 256
# Every status the transport maps, so each mapping can be tested. 418 is left out, to test an unlisted status.
_HANDLED: Final = frozenset({200, 302, 400, 401, 403, 411, 413, 422, 429, 500, 503})
# A route a run token may call again, and one sent with a CI identity token, which never is.
RUN_ROUTE: Final = Route(
    name="probe",
    purpose="probing",
    peer=SERVER,
    method="GET",
    path="things/{thing_id}",
    credential=RunToken,
    query=None,
    request=None,
    answer=Probe,
    success=200,
    statuses=_HANDLED,
    answer_cap=_CAP,
    idempotent=True,
    body_is_file=False,
    other_answers={},
    request_cap=None,
)
IDENTITY_ROUTE: Final = Route(
    name="ask",
    purpose="probing",
    peer=SERVER,
    method="POST",
    path="asks",
    credential=IdentityToken,
    query=None,
    request=Ask,
    answer=Probe,
    success=200,
    statuses=_HANDLED,
    answer_cap=_CAP,
    idempotent=False,
    body_is_file=False,
    other_answers={},
    request_cap=None,
)
# A route that names its values in the URL's query.
QUERY_ROUTE: Final = Route(
    name="query",
    purpose="probing",
    peer=SERVER,
    method="GET",
    path="questions",
    credential=RunToken,
    query=Ask,
    request=None,
    answer=Probe,
    success=200,
    statuses=_HANDLED,
    answer_cap=_CAP,
    idempotent=True,
    body_is_file=False,
    other_answers={},
    request_cap=None,
)
_PATH = {"thing_id": "abc-1"}


def _probe(recorder: Recorder, run_token: RunToken) -> Probe:
    return recorder.transport().call(RUN_ROUTE, run_token, path=_PATH)


def test_a_route_lists_its_own_success_status() -> None:
    with pytest.raises(ValueError, match="success"):
        Route(
            name="bad",
            purpose="probing",
            peer=SERVER,
            method="GET",
            path="x",
            credential=RunToken,
            query=None,
            request=None,
            answer=Probe,
            success=201,
            statuses=frozenset({200}),
            answer_cap=_CAP,
            idempotent=False,
            body_is_file=False,
            other_answers={},
            request_cap=None,
        )


class TestRequest:
    def test_an_answer_is_returned_as_the_routes_model(self, run_token: RunToken) -> None:
        recorder = Recorder(json_response(200, {"value": 7}))
        assert _probe(recorder, run_token) == Probe(value=7)
        assert recorder.requests[0].url == httpx.URL(f"{API_URL}/things/abc-1")

    def test_the_credential_goes_only_in_the_authorization_header(self, run_token: RunToken) -> None:
        recorder = Recorder(json_response(200, {"value": 1}))
        _probe(recorder, run_token)
        request = recorder.requests[0]
        assert request.headers["Authorization"] == f"Bearer {RUN_TOKEN_VALUE}"
        assert RUN_TOKEN_VALUE not in str(request.url)

    def test_a_body_is_canonical_json_with_its_length(self, identity_token: IdentityToken) -> None:
        recorder = Recorder(json_response(200, {"value": 1}))
        recorder.transport().call(IDENTITY_ROUTE, identity_token, body=Ask(question="why"))
        request = recorder.requests[0]
        assert request.content == canonical_bytes({"question": "why"})
        assert request.headers["Content-Length"] == str(len(request.content))
        assert request.headers["Content-Type"] == "application/json"

    def test_a_plain_http_address_is_refused(self) -> None:
        with pytest.raises(UsageError):
            Transport("http://api.example.test/v1", {}, sleep=lambda _: None)

    def test_a_path_value_outside_the_safe_characters_is_refused_before_any_request(self, run_token: RunToken) -> None:
        recorder = Recorder()
        with pytest.raises(UsageError):
            recorder.transport().call(RUN_ROUTE, run_token, path={"thing_id": "../admin"})
        assert recorder.requests == []

    def test_another_kind_of_credential_is_refused(self, identity_token: IdentityToken) -> None:
        with pytest.raises(TypeError):
            Recorder().transport().call(RUN_ROUTE, identity_token, path=_PATH)  # type: ignore[arg-type]

    def test_a_query_is_sent_as_its_model_s_values(self, run_token: RunToken) -> None:
        recorder = Recorder(json_response(200, {"value": 1}))
        recorder.transport().call(QUERY_ROUTE, run_token, query=Ask(question="why not"))
        assert dict(recorder.requests[0].url.params) == {"question": "why not"}

    @pytest.mark.parametrize(
        ("route", "query"),
        [(RUN_ROUTE, Ask(question="why")), (QUERY_ROUTE, None), (QUERY_ROUTE, Probe(value=1))],
        ids=["a query to a route that takes none", "no query", "another model"],
    )
    def test_a_query_other_than_the_route_s_is_refused_before_any_request(
        self, run_token: RunToken, route: Route[Any, Probe, RunToken, Any], query: Any
    ) -> None:
        recorder = Recorder()
        with pytest.raises(TypeError):
            recorder.transport().call(route, run_token, path=_PATH, query=query)
        assert recorder.requests == []


# A route whose body is a file's exact bytes, named by its query.
FILE_ROUTE: Final = dataclasses.replace(QUERY_ROUTE, name="file", method="POST", path="files", body_is_file=True)


class TestFileBody:
    def test_a_file_is_sent_byte_for_byte_as_an_octet_stream(self, run_token: RunToken) -> None:
        content = b'{"b": 1,  "a": 2}\n'
        recorder = Recorder(json_response(200, {"value": 1}))
        exchange = recorder.transport().exchange(FILE_ROUTE, run_token, query=Ask(question="which"), file=content)
        (sent,) = recorder.requests
        assert sent.content == content and exchange.sent == content
        assert sent.headers["Content-Type"] == "application/octet-stream"
        assert sent.headers["Content-Length"] == str(len(content))
        assert dict(sent.url.params) == {"question": "which"}

    @pytest.mark.parametrize(
        ("route", "file"), [(FILE_ROUTE, None), (QUERY_ROUTE, b"x")], ids=["no file", "a file to a JSON route"]
    )
    def test_a_file_other_than_the_route_takes_is_refused_before_any_request(
        self, run_token: RunToken, route: Route[Any, Probe, RunToken, Any], file: bytes | None
    ) -> None:
        recorder = Recorder()
        with pytest.raises(TypeError, match="file"):
            recorder.transport().exchange(route, run_token, query=Ask(question="which"), file=file)
        assert recorder.requests == []

    def test_a_route_whose_body_is_a_file_has_no_request_model(self) -> None:
        with pytest.raises(ValueError, match="no request model"):
            dataclasses.replace(FILE_ROUTE, request=Ask)


class TestAnswer:
    def test_a_redirect_is_an_error_and_is_not_followed(self, run_token: RunToken) -> None:
        recorder = Recorder(raw_response(302, b"", {"Location": "https://elsewhere.test/"}))
        with pytest.raises(NotStoredError):
            _probe(recorder, run_token)
        assert len(recorder.requests) == 1

    def test_an_answer_over_the_cap_is_refused(self, run_token: RunToken) -> None:
        recorder = Recorder(json_response(200, {"value": 1, "pad": "x" * _CAP}))
        with pytest.raises(ServerDefectError, match="larger than"):
            _probe(recorder, run_token)

    def test_answers_are_asked_for_without_compression(self, run_token: RunToken) -> None:
        recorder = Recorder(json_response(200, {"value": 1}))
        _probe(recorder, run_token)
        assert recorder.requests[0].headers["Accept-Encoding"] == "identity"

    def test_a_compressed_answer_is_refused_before_it_is_read(self, run_token: RunToken) -> None:
        compressed = gzip.compress(json.dumps({"value": 1, "pad": " " * (_CAP * 4)}).encode())
        headers = {"Content-Type": "application/json", "Content-Encoding": "gzip"}
        recorder = Recorder(raw_response(200, compressed, headers))
        with pytest.raises(ServerDefectError, match="compressed"):
            _probe(recorder, run_token)

    @pytest.mark.parametrize(
        "content",
        [b'{"value": 1, "value": 2}', b'{"value": NaN}', b'{"value": Infinity}', b'{"value": 1, "x": "\xff"}'],
        ids=["repeated key", "NaN", "Infinity", "not UTF-8"],
    )
    def test_an_answer_that_is_not_strict_json_is_refused(self, content: bytes, run_token: RunToken) -> None:
        recorder = Recorder(raw_response(200, content, {"Content-Type": "application/json"}))
        with pytest.raises(ServerDefectError, match="strict JSON"):
            _probe(recorder, run_token)

    def test_an_answer_that_is_not_json_is_refused(self, run_token: RunToken) -> None:
        recorder = Recorder(raw_response(200, b'{"value": 1}', {"Content-Type": "text/html"}))
        with pytest.raises(ServerDefectError, match="not JSON"):
            _probe(recorder, run_token)

    def test_an_answer_that_breaks_the_model_is_refused(self, run_token: RunToken) -> None:
        recorder = Recorder(json_response(200, {"value": 1, "extra": True}))
        with pytest.raises(ServerDefectError, match="does not have the expected format"):
            _probe(recorder, run_token)


class TestRetry:
    def test_a_busy_server_is_asked_again_after_the_wait_it_asks_for(self, run_token: RunToken) -> None:
        recorder = Recorder(json_response(503, {}, {"Retry-After": "5"}), json_response(200, {"value": 3}))
        assert _probe(recorder, run_token) == Probe(value=3)
        assert len(recorder.waits) == 1 and 5.0 <= recorder.waits[0] <= 5.0 + RETRY_JITTER_SECONDS

    def test_retry_after_is_honoured_with_a_little_jitter(self, run_token: RunToken) -> None:
        recorder = Recorder(json_response(429, {}, {"Retry-After": "2"}), json_response(200, {"value": 3}))
        _probe(recorder, run_token)
        assert len(recorder.waits) == 1 and 2.0 <= recorder.waits[0] <= 2.0 + RETRY_JITTER_SECONDS

    def test_an_outage_without_retry_after_is_final(self, run_token: RunToken) -> None:
        recorder = Recorder(json_response(503, {}))
        with pytest.raises(NotStoredError, match="unavailable"):
            _probe(recorder, run_token)
        assert len(recorder.requests) == 1

    def test_a_limit_without_retry_after_is_final(self, run_token: RunToken) -> None:
        recorder = Recorder(json_response(429, {}))
        with pytest.raises(NotStoredError, match="accepts no more requests for this run"):
            _probe(recorder, run_token)
        assert len(recorder.requests) == 1

    def test_a_wait_longer_than_the_cap_is_not_waited_for(self, run_token: RunToken) -> None:
        recorder = Recorder(json_response(503, {}, {"Retry-After": str(int(MAX_RETRY_WAIT_SECONDS) + 1)}))
        with pytest.raises(NotStoredError, match="wait"):
            _probe(recorder, run_token)
        assert recorder.waits == []

    def test_the_cli_stops_after_the_last_attempt(self, run_token: RunToken) -> None:
        recorder = Recorder(*[json_response(503, {}, {"Retry-After": "0"}) for _ in range(MAX_ATTEMPTS)])
        with pytest.raises(NotStoredError, match="busy"):
            _probe(recorder, run_token)
        assert len(recorder.requests) == MAX_ATTEMPTS

    def test_a_connection_failure_is_tried_again_with_a_run_token(self, run_token: RunToken) -> None:
        recorder = Recorder(httpx.ConnectError("down"), json_response(200, {"value": 3}))
        assert _probe(recorder, run_token) == Probe(value=3)

    @pytest.mark.parametrize(
        ("failure", "message"),
        [
            (httpx.ReadTimeout("slow"), "did not answer in time"),
            (httpx.RemoteProtocolError("cut"), "connection failed"),
        ],
        ids=["read timeout", "connection cut"],
    )
    def test_a_failure_after_the_request_went_out_is_sent_again_once(
        self, failure: Exception, message: str, run_token: RunToken
    ) -> None:
        recorder = Recorder(failure, failure, json_response(200, {"value": 3}))
        with pytest.raises(NotStoredError, match=message):
            _probe(recorder, run_token)
        assert len(recorder.requests) == 2

    def test_a_route_that_is_not_idempotent_is_never_sent_again(self, run_token: RunToken) -> None:
        route = dataclasses.replace(RUN_ROUTE, idempotent=False)
        recorder = Recorder(httpx.ConnectError("down"), json_response(200, {"value": 3}))
        with pytest.raises(NotStoredError):
            recorder.transport().call(route, run_token, path=_PATH)
        assert len(recorder.requests) == 1

    def test_a_post_with_a_run_token_is_not_retried(self, run_token: RunToken) -> None:
        route = Route(
            name="post",
            purpose="probing",
            peer=SERVER,
            method="POST",
            path="things",
            credential=RunToken,
            query=None,
            request=Ask,
            answer=Probe,
            success=200,
            statuses=_HANDLED,
            answer_cap=_CAP,
            idempotent=False,
            body_is_file=False,
            other_answers={},
            request_cap=None,
        )
        recorder = Recorder(json_response(503, {}), json_response(200, {"value": 3}))
        with pytest.raises(NotStoredError):
            recorder.transport().call(route, run_token, body=Ask(question="why"))
        assert len(recorder.requests) == 1

    @pytest.mark.parametrize(("value", "seconds"), [("5", 5.0), ("²", None), ("-1", None), ("soon", None)])
    def test_retry_after_is_read_as_plain_seconds(self, value: str, seconds: float | None) -> None:
        assert retry_after_seconds(value) == seconds

    def test_retry_after_may_be_a_date(self) -> None:
        assert retry_after_seconds("Wed, 21 Oct 2015 07:28:00 GMT") == 0.0

    def test_a_wait_over_the_cap_on_an_identity_route_is_final(self, identity_token: IdentityToken) -> None:
        recorder = Recorder(json_response(429, {}, {"Retry-After": str(int(MAX_RETRY_WAIT_SECONDS) + 1)}))
        with pytest.raises(NotStoredError, match="wait") as refused:
            recorder.transport().call(IDENTITY_ROUTE, identity_token, body=Ask(question="why"))
        assert not isinstance(refused.value, RetryLaterError)

    def test_a_repeatable_route_still_busy_at_its_last_attempt_is_busy(self, run_token: RunToken) -> None:
        recorder = Recorder(*[json_response(429, {}, {"Retry-After": "0"}) for _ in range(MAX_ATTEMPTS)])
        with pytest.raises(NotStoredError, match="busy") as refused:
            _probe(recorder, run_token)
        assert not isinstance(refused.value, RetryLaterError)

    def test_a_request_with_an_identity_token_says_when_to_send_it_again(self, identity_token: IdentityToken) -> None:
        recorder = Recorder(json_response(429, {}, {"Retry-After": "3"}), json_response(200, {"value": 3}))
        with pytest.raises(RetryLaterError) as later:
            recorder.transport().call(IDENTITY_ROUTE, identity_token, body=Ask(question="why"))
        assert len(recorder.requests) == 1 and 3.0 <= later.value.wait <= 3.0 + RETRY_JITTER_SECONDS

    @pytest.mark.parametrize(
        "first",
        [json_response(503, {}, {"Retry-After": "1"}), httpx.ConnectError("down")],
        ids=["busy", "down"],
    )
    def test_a_request_with_an_identity_token_is_sent_exactly_once(
        self, first: httpx.Response | Exception, identity_token: IdentityToken
    ) -> None:
        recorder = Recorder(first, json_response(200, {"value": 3}))
        with pytest.raises(NotStoredError):
            recorder.transport().call(IDENTITY_ROUTE, identity_token, body=Ask(question="why"))
        assert len(recorder.requests) == 1


class TestIdempotentUploads:
    ROUTE: Final = Route(
        name="upload",
        purpose="probing",
        peer=SERVER,
        method="POST",
        path="uploads",
        credential=RunToken,
        query=None,
        request=Ask,
        answer=Probe,
        success=200,
        statuses=_HANDLED,
        answer_cap=_CAP,
        idempotent=True,
        body_is_file=False,
        other_answers={},
        request_cap=None,
    )

    def test_an_upload_the_server_keeps_once_is_sent_again_after_no_answer(self, run_token: RunToken) -> None:
        recorder = Recorder(httpx.ReadTimeout("slow"), json_response(200, {"value": 1}))
        recorder.transport().call(self.ROUTE, run_token, body=Ask(question="why"))
        assert len(recorder.requests) == 2

    def test_the_exchange_holds_the_exact_body_sent(self, run_token: RunToken) -> None:
        recorder = Recorder(json_response(200, {"value": 1}))
        exchange = recorder.transport().exchange(self.ROUTE, run_token, body=Ask(question="why"))
        assert exchange.sent == recorder.requests[0].content == canonical_bytes({"question": "why"})

    def test_the_exchange_holds_the_answer_as_parsed_not_as_the_model_wrote_it_back(self, run_token: RunToken) -> None:
        """A digest of what the server sent is taken from here, never from a model, which may rename or drop."""
        recorder = Recorder(json_response(200, {"value": 1}))
        exchange = recorder.transport().exchange(self.ROUTE, run_token, body=Ask(question="why"))
        assert exchange.received == {"value": 1}


@pytest.mark.parametrize("path", ["//evil.example/x", "http://evil.example/x", "https://evil.example/x"])
def test_a_request_that_would_leave_the_server_s_host_is_refused_before_it_is_sent(
    path: str, run_token: RunToken
) -> None:
    recorder = Recorder()
    route = dataclasses.replace(RUN_ROUTE, path=path)
    with pytest.raises(UsageError, match="would leave"):
        recorder.transport().call(route, run_token)
    assert recorder.requests == []


class TestLinkedServer:
    """The address comes from ILTERO_API_URL, and the project's file has to name the same server."""

    @staticmethod
    def _link(api_url: str) -> PlatformConfig:
        return PlatformConfig.model_validate(
            {"api_url": api_url, "organization_id": str(uuid4()), "stack_id": str(uuid4())}
        )

    @pytest.mark.parametrize(
        ("setting", "named"),
        [
            ("https://api.example.test", "https://api.example.test"),
            ("https://API.example.test/", "https://api.example.test"),
            ("https://api.example.test:443/v1/", "https://api.example.test/v1"),
        ],
    )
    def test_the_setting_is_used_when_the_file_names_the_same_server(self, setting: str, named: str) -> None:
        assert linked_server_url(setting, self._link(named)) == setting

    @pytest.mark.parametrize(
        "named", ["https://other.example.test", "https://api.example.test:8443", "https://api.example.test/v2"]
    )
    def test_a_file_that_names_another_server_is_refused(self, named: str) -> None:
        with pytest.raises(UsageError, match="the project's configuration is linked to"):
            linked_server_url("https://api.example.test", self._link(named))

    def test_a_port_that_is_not_a_number_is_a_usage_error(self) -> None:
        with pytest.raises(UsageError, match="names a port that is not a number"):
            linked_server_url("https://api.example.test:abc", self._link("https://api.example.test"))

    def test_the_refusal_shows_no_query(self) -> None:
        with pytest.raises(UsageError) as refused:
            linked_server_url("https://other.example.test/v1?key=secret", self._link("https://api.example.test"))
        assert "secret" not in refused.value.message and "https://other.example.test/v1" in refused.value.message

    def test_without_the_setting_nothing_is_sent(self) -> None:
        with pytest.raises(UsageError, match="ILTERO_API_URL is not set"):
            linked_server_url(None, self._link("https://api.example.test"))


def test_the_cli_waits_up_to_100_seconds_for_an_answer() -> None:
    with Transport("https://api.example.test/v1", {}, sleep=lambda _: None) as transport:
        assert transport._client.timeout.read == 100
