"""Asking the linked server for a build run's statement: the bytes, or the reason there are none."""

from __future__ import annotations

import pytest

from iltero.cloud.image import build_statement
from iltero.cloud.image.build_statement import (
    STATEMENT_SENTENCES,
    NoStatement,
    StatementFound,
    StatementMissing,
    StatementOutcome,
    fetch_statement,
)
from iltero.cloud.transport_errors import NotStoredError, RefusedError, RetryLaterError
from iltero.config.schema import PlatformConfig
from iltero.core.exceptions import UsageError
from tests.unit.cloud.conftest import API_URL, RUN_ID

LINK = PlatformConfig.model_validate(
    {
        "api_url": API_URL,
        "organization_id": "0f6e4c3a-1b2c-4d5e-8f90-abcdef123456",
        "stack_id": "5d2c8a10-3f4b-4e6a-8c7d-9b0e1f2a3c4d",
    }
)


@pytest.fixture(autouse=True)
def _linked_server(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ILTERO_API_URL", API_URL)


def _answers(monkeypatch: pytest.MonkeyPatch, outcome: StatementOutcome | Exception) -> None:
    def fetch(*args: object, **kwargs: object) -> StatementOutcome:
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    monkeypatch.setattr(build_statement, "fetch_run_statement", fetch)


def test_the_statement_is_returned_as_the_server_sent_it(monkeypatch: pytest.MonkeyPatch) -> None:
    _answers(monkeypatch, StatementFound(b"{}"))
    assert fetch_statement(LINK, RUN_ID) == b"{}"


def test_a_missing_statement_is_returned_with_its_reason_and_sentence(monkeypatch: pytest.MonkeyPatch) -> None:
    _answers(monkeypatch, StatementMissing("statement_not_made"))
    assert fetch_statement(LINK, RUN_ID) == NoStatement("statement_not_made", STATEMENT_SENTENCES["statement_not_made"])


def test_a_refusal_is_returned_as_refused_with_the_servers_message(monkeypatch: pytest.MonkeyPatch) -> None:
    _answers(monkeypatch, RefusedError("The server refused the request."))
    assert fetch_statement(LINK, RUN_ID) == NoStatement("refused", "The server refused the request.")


@pytest.mark.parametrize("failure", [NotStoredError("no answer"), RetryLaterError("wait", 30.0)])
def test_a_failure_to_get_an_answer_is_returned_as_not_reached(
    failure: NotStoredError, monkeypatch: pytest.MonkeyPatch
) -> None:
    _answers(monkeypatch, failure)
    assert fetch_statement(LINK, RUN_ID) == NoStatement("not_reached", failure.message)


def test_a_server_other_than_the_linked_one_is_a_usage_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ILTERO_API_URL", "https://other.example.test/v1")
    with pytest.raises(UsageError):
        fetch_statement(LINK, RUN_ID)
