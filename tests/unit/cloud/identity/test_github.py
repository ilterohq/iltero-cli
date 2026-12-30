"""Asking the GitHub Actions runner for the job's identity token, and reading the job's number from it."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

import httpx
import pytest

from iltero.cloud.credentials import IdentityToken
from iltero.cloud.identity import github
from iltero.cloud.identity.github import GITHUB_ACTIONS
from iltero.cloud.transport import Transport
from iltero.cloud.transport_errors import NotStoredError, ServerDefectError
from iltero.core.exceptions import UsageError, sanitize_error_message
from tests.unit.cloud.conftest import IDENTITY_TOKEN_VALUE, identity_token_with, json_response

_SERVICE = "https://token.actions.example.test"
# Built from parts, so no file holds a whole credential.
_REQUEST_CREDENTIAL = "r" * 12 + "." + "q" * 30
_JOB = {
    "ACTIONS_ID_TOKEN_REQUEST_URL": f"{_SERVICE}/_apis/token?api-version=2.0",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN": _REQUEST_CREDENTIAL,
}
_AUDIENCE = "https://api.example.test/runs"


def _runner(monkeypatch: pytest.MonkeyPatch, answer: Callable[[httpx.Request], httpx.Response]) -> list[Any]:
    """Send the token request to ``answer`` instead of the network. Returns the requests and the addresses used."""
    seen: list[Any] = []

    def transport(base_url: str, environ: Mapping[str, str], *, sleep: Callable[[float], None]) -> Transport:
        seen.append(base_url)

        def handle(request: httpx.Request) -> httpx.Response:
            seen.append(request)
            return answer(request)

        return Transport(base_url, environ, sleep=sleep, mock=httpx.MockTransport(handle))

    monkeypatch.setattr(github, "Transport", transport)
    return seen


def test_a_job_with_the_permission_may_ask() -> None:
    assert GITHUB_ACTIONS.available(_JOB)
    assert not GITHUB_ACTIONS.available({"ACTIONS_ID_TOKEN_REQUEST_URL": _JOB["ACTIONS_ID_TOKEN_REQUEST_URL"]})
    assert not GITHUB_ACTIONS.available({})


def test_the_token_is_asked_for_the_server_s_audience_with_the_runner_s_credential(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen = _runner(monkeypatch, lambda request: json_response(200, {"count": 1, "value": IDENTITY_TOKEN_VALUE}))
    token = GITHUB_ACTIONS.request(_JOB, _AUDIENCE, sleep=lambda _: None)
    base, request = seen
    assert base == _SERVICE and token == IdentityToken(IDENTITY_TOKEN_VALUE)
    assert request.url.path == "/_apis/token"
    assert dict(request.url.params) == {"api-version": "2.0", "audience": _AUDIENCE}
    assert request.headers["Authorization"] == f"Bearer {_REQUEST_CREDENTIAL}"


def test_a_refusal_by_the_runner_is_not_retried(monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _runner(monkeypatch, lambda request: json_response(403, {"message": "no"}))
    with pytest.raises(NotStoredError):
        GITHUB_ACTIONS.request(_JOB, _AUDIENCE, sleep=lambda _: None)
    assert len([item for item in seen if isinstance(item, httpx.Request)]) == 1


def test_an_answer_without_a_token_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    _runner(monkeypatch, lambda request: json_response(200, {"count": 1}))
    with pytest.raises(ServerDefectError):
        GITHUB_ACTIONS.request(_JOB, _AUDIENCE, sleep=lambda _: None)


def test_an_answer_that_is_not_a_token_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    _runner(monkeypatch, lambda request: json_response(200, {"value": "not a token"}))
    with pytest.raises(UsageError, match="CI identity token"):
        GITHUB_ACTIONS.request(_JOB, _AUDIENCE, sleep=lambda _: None)


def test_a_token_service_address_without_a_query_is_asked_with_the_audience_alone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen = _runner(monkeypatch, lambda request: json_response(200, {"value": IDENTITY_TOKEN_VALUE}))
    GITHUB_ACTIONS.request(
        {**_JOB, "ACTIONS_ID_TOKEN_REQUEST_URL": f"{_SERVICE}/_apis/token"}, _AUDIENCE, sleep=lambda _: None
    )
    assert dict(seen[1].url.params) == {"audience": _AUDIENCE}


@pytest.mark.parametrize(
    "address",
    [
        f"{_SERVICE}/http://evil.example/x",
        f"{_SERVICE}//evil.example/x",
        f"{_SERVICE}/_apis/token?x={{y}}",
        f"{_SERVICE}/_apis/token#fragment",
        "https://user:pass@token.actions.example.test/_apis/token",
    ],
    ids=["absolute url in the path", "network path", "braces in the query", "fragment", "credentials in the url"],
)
def test_a_token_service_address_that_could_send_the_credential_elsewhere_is_refused(
    address: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = _runner(monkeypatch, lambda request: json_response(200, {"value": IDENTITY_TOKEN_VALUE}))
    with pytest.raises(UsageError):
        GITHUB_ACTIONS.request({**_JOB, "ACTIONS_ID_TOKEN_REQUEST_URL": address}, _AUDIENCE, sleep=lambda _: None)
    assert seen == []


def test_the_token_the_runner_gives_is_hidden_in_logs(monkeypatch: pytest.MonkeyPatch) -> None:
    _runner(monkeypatch, lambda request: json_response(200, {"value": IDENTITY_TOKEN_VALUE}))
    GITHUB_ACTIONS.request(_JOB, _AUDIENCE, sleep=lambda _: None)
    assert IDENTITY_TOKEN_VALUE not in sanitize_error_message(f"token {IDENTITY_TOKEN_VALUE}")


def test_a_token_service_reached_without_https_is_refused() -> None:
    job = {**_JOB, "ACTIONS_ID_TOKEN_REQUEST_URL": "http://token.actions.example.test/_apis/token"}
    with pytest.raises(UsageError):
        GITHUB_ACTIONS.request(job, _AUDIENCE, sleep=lambda _: None)


@pytest.mark.parametrize(
    ("claims", "job_id"),
    [
        ({"check_run_id": 51234567890}, "51234567890"),
        ({"check_run_id": "51234567890"}, "51234567890"),
        ({}, None),
        ({"check_run_id": 0}, None),
        ({"check_run_id": True}, None),
        ({"check_run_id": "0123"}, None),
    ],
)
def test_the_job_s_number_is_its_check_run_id_claim(claims: dict[str, Any], job_id: str | None) -> None:
    assert GITHUB_ACTIONS.job_id(IdentityToken(identity_token_with(claims))) == job_id


def test_a_token_whose_payload_is_not_json_names_no_job() -> None:
    assert GITHUB_ACTIONS.job_id(IdentityToken(IDENTITY_TOKEN_VALUE)) is None
