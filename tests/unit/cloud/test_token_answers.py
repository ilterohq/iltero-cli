"""What the CLI makes of a token answer it cannot use: a run that needs a newer CLI, or a limit that was reached."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import httpx
import pytest
from iltero_schemas.models.common.assertion import Stage

from iltero.cloud import cli_version
from iltero.cloud.credentials import IdentityToken
from iltero.cloud.runs.token import deploy_token_request, run_token, token_request
from iltero.cloud.transport_errors import NotStoredError, RetryLaterError, ServerDefectError
from iltero.core.exceptions import EvaluatorError
from iltero.core.exit_codes import ExitCode
from tests.unit.cloud.conftest import RUN_TOKEN_VALUE, STACK_ID, Server, json_response, run_answer

_TOKENS = ("POST", "/v1/runs/tokens")
RESETS_AT = "2027-01-01T00:00:00.000000Z"


def _asked(identity_token: IdentityToken, answer: Callable[[httpx.Request], httpx.Response]) -> Server:
    """The server after it answered one token request with ``answer``."""
    server = Server({_TOKENS: answer})
    request = token_request(stack_id=STACK_ID, environment="production", unit="root", stage="plan")
    run_token(server.transport(), identity_token, request)
    return server


def _limit(**changes: Any) -> dict[str, Any]:
    return {
        "apiVersion": "iltero.com/v1",
        "kind": "RunLimitReached",
        "limit": "recorded_changes",
        "resets_at": RESETS_AT,
        **changes,
    }


def _answer_with_settings(**changes: Any) -> dict[str, Any]:
    answer = run_answer()
    answer["run_settings"] |= changes
    return answer


@pytest.mark.parametrize("changes", [{}, {"a_later_setting": True}], ids=["known_settings", "a_later_setting"])
def test_a_run_that_needs_a_newer_cli_says_so_before_the_settings_are_read(
    changes: dict[str, Any], identity_token: IdentityToken, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cli_version, "__version__", "0.1.0")
    answer = _answer_with_settings(minimum_cli_version="0.2.0", **changes)
    with pytest.raises(EvaluatorError) as refused:
        _asked(identity_token, lambda _: json_response(200, answer))
    assert refused.value.message == "This CLI is version 0.1.0, and the run requires at least 0.2.0. Upgrade the CLI."
    assert not isinstance(refused.value, ServerDefectError)
    assert refused.value.code is ExitCode.EVALUATOR_ERROR


def test_a_setting_a_recent_enough_cli_does_not_know_is_a_malformed_answer(
    identity_token: IdentityToken, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cli_version, "__version__", "0.2.0")
    answer = _answer_with_settings(minimum_cli_version="0.2.0", a_later_setting=True)
    with pytest.raises(ServerDefectError, match="does not have the expected format"):
        _asked(identity_token, lambda _: json_response(200, answer))


@pytest.mark.parametrize("minimum", [None, 9, "9.0.0\n", "9.0", "9" * 40 + ".0.0", ["9.0.0"]])
def test_a_minimum_version_the_cli_cannot_read_is_a_malformed_answer_and_is_not_printed(
    minimum: Any, identity_token: IdentityToken
) -> None:
    answer = _answer_with_settings(minimum_cli_version=minimum)
    with pytest.raises(ServerDefectError, match="does not have the expected format") as refused:
        _asked(identity_token, lambda _: json_response(200, answer))
    assert "older" not in refused.value.message and "9" * 40 not in refused.value.message


@pytest.mark.parametrize("answer", [[], "text", {"run_settings": []}, {"kind": "RunToken"}])
def test_an_answer_with_no_run_settings_is_a_malformed_answer(answer: Any, identity_token: IdentityToken) -> None:
    with pytest.raises(ServerDefectError, match="does not have the expected format"):
        _asked(identity_token, lambda _: json_response(200, answer))


@pytest.mark.parametrize(
    ("limit", "named"),
    [
        ("recorded_changes", "its Iltero plan's limit on recorded changes."),
        ("runtime_checks", "its Iltero plan's limit on runtime checks."),
        ("stored_bytes", "its Iltero plan's limit on stored data."),
        ("a_later_limit", "a limit of its Iltero plan."),
    ],
)
def test_a_reached_limit_says_which_one_and_what_still_works(
    limit: str, named: str, identity_token: IdentityToken
) -> None:
    with pytest.raises(NotStoredError) as refused:
        _asked(identity_token, lambda _: json_response(402, _limit(limit=limit)))
    message = refused.value.message
    assert f"opened no run. The organization has reached {named}" in message
    assert f"The limit resets at {RESETS_AT}." in message
    assert "An owner or admin of the organization can see the plan's usage in Iltero." in message
    assert "A check with --local still works on a developer's machine." in message
    assert "a_later_limit" not in message
    assert refused.value.code is ExitCode.RECORD_NOT_SAVED


def test_a_limit_reached_at_another_stage_than_the_plan_does_not_suggest_local(identity_token: IdentityToken) -> None:
    server = Server({_TOKENS: lambda _: json_response(402, _limit())})
    request = deploy_token_request(application="api", environment="production", stage=Stage.PRE_DEPLOY)
    with pytest.raises(NotStoredError) as refused:
        run_token(server.transport(), identity_token, request)
    assert "--local" not in refused.value.message
    assert f"The limit resets at {RESETS_AT}." in refused.value.message


def test_a_limit_that_does_not_reset_names_no_date(identity_token: IdentityToken) -> None:
    with pytest.raises(NotStoredError) as refused:
        _asked(identity_token, lambda _: json_response(402, _limit(limit="stored_bytes", resets_at=None)))
    assert "resets" not in refused.value.message


def test_a_reached_limit_is_never_asked_again(identity_token: IdentityToken) -> None:
    asked: list[httpx.Request] = []

    def answer(request: httpx.Request) -> httpx.Response:
        asked.append(request)
        response = json_response(402, _limit())
        response.headers["Retry-After"] = "1"
        return response

    with pytest.raises(NotStoredError) as refused:
        _asked(identity_token, answer)
    assert len(asked) == 1 and not isinstance(refused.value, RetryLaterError)


@pytest.mark.parametrize(
    "answer",
    [
        {key: value for key, value in _limit().items() if key != "resets_at"},
        _limit(resets_at="tomorrow"),
        _limit(plan="a plan's name"),
        _limit(kind="RunToken", run_token=RUN_TOKEN_VALUE),
    ],
    ids=["no_reset", "not_a_time", "another_field", "another_kind"],
)
def test_a_limit_answer_of_another_shape_is_malformed_and_shows_none_of_its_values(
    answer: dict[str, Any], identity_token: IdentityToken
) -> None:
    with pytest.raises(ServerDefectError, match="does not have the expected format") as refused:
        _asked(identity_token, lambda _: json_response(402, answer))
    assert "a plan's name" not in refused.value.message and RUN_TOKEN_VALUE not in refused.value.message
