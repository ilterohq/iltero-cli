"""Sending a request made with an identity token again: only when the server asks, only with a new token."""

from __future__ import annotations

from collections.abc import Callable, Mapping

import pytest

from iltero.cloud.credentials import IdentityToken
from iltero.cloud.identity.github import GITHUB_ACTIONS
from iltero.cloud.identity.job_identity import JobIdentity
from iltero.cloud.runs.identity_call import IDENTITY_ATTEMPTS, with_job_identity
from iltero.cloud.transport_errors import NotStoredError, RetryLaterError, ServerDefectError
from tests.unit.cloud.conftest import JOB_ID, identity_token_with

_API = "https://api.example.test/v1"
_GITHUB_JOB = {"GITHUB_ACTIONS": "true"}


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


def test_the_request_is_sent_again_after_the_wait_with_a_new_token(issued: list[str]) -> None:
    sent: list[str] = []
    waits: list[float] = []

    def send(identity: JobIdentity) -> str:
        sent.append(identity.token.reveal())
        if len(sent) == 1:
            raise RetryLaterError("busy", 4.0)
        return "answer"

    answer, identity = with_job_identity(_GITHUB_JOB, _API, send, sleep=waits.append)
    assert answer == "answer" and waits == [4.0]
    assert sent == issued and len(set(sent)) == 2 and identity.token.reveal() == issued[-1]


def test_the_request_is_sent_at_most_the_set_number_of_times_with_no_wait_after_the_last(issued: list[str]) -> None:
    sent: list[JobIdentity] = []
    waits: list[float] = []

    def send(identity: JobIdentity) -> str:
        sent.append(identity)
        raise RetryLaterError("busy", 1.0)

    with pytest.raises(RetryLaterError):
        with_job_identity(_GITHUB_JOB, _API, send, sleep=waits.append)
    assert len(sent) == IDENTITY_ATTEMPTS and len(waits) == IDENTITY_ATTEMPTS - 1


@pytest.mark.parametrize("failure", [NotStoredError("refused"), ServerDefectError("malformed")], ids=type)
def test_any_other_failure_is_not_sent_again(failure: Exception, issued: list[str]) -> None:
    def send(identity: JobIdentity) -> str:
        raise failure

    with pytest.raises(type(failure)):
        with_job_identity(_GITHUB_JOB, _API, send, sleep=lambda _: None)
    assert len(issued) == 1


def test_a_token_from_the_variable_is_not_sent_again() -> None:
    sent: list[JobIdentity] = []

    def send(identity: JobIdentity) -> str:
        sent.append(identity)
        raise RetryLaterError("busy", 1.0)

    environ = {**_GITHUB_JOB, "ILTERO_ID_TOKEN": identity_token_with({})}
    with pytest.raises(RetryLaterError):
        with_job_identity(environ, _API, send, sleep=lambda _: None)
    assert len(sent) == 1
