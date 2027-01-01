"""The messages of a runtime check run: its request forms, its run settings and its token answer."""

from __future__ import annotations

from typing import Any

import pytest
from iltero_schemas.change_types import IAC_CHANGE, IAC_RUNTIME_CHECK
from pydantic import ValidationError

from iltero.cloud.models.runs import RunCloseRequest, RunTokenRequest, RunTokenResponse
from iltero.cloud.runs.token import runtime_token_request, token_request
from iltero.core.exceptions import UsageError
from tests.unit.cloud.conftest import RUN_DIGEST_KEY_VALUE, RUN_TOKEN_VALUE, STACK_ID, run_answer
from tests.unit.cloud.runtime_answers import entry, identities_bytes, runtime_terms

_ROOT = entry("root", identities_bytes("root"))
_UNITS_RECORD = "sha256:" + "a" * 64


def _answer(*, units: list[str] | None = None, known: str | None = "applied_documents_only", **settings: Any) -> Any:
    """A token answer of a runtime check run, with ``settings`` applied to its run settings."""
    return {
        **runtime_terms(_ROOT, **settings),
        "opened": True,
        "run_token": RUN_TOKEN_VALUE,
        "run_digest_key": RUN_DIGEST_KEY_VALUE,
        "served_exceptions": None,
        "units_without_applied_identities": units or [],
        "current_units_known_from": known,
    }


def test_a_runtime_check_answer_is_read_as_one_and_keeps_its_units() -> None:
    answer = RunTokenResponse.model_validate(
        _answer(units=["network"], known="units_file", current_units_record_digest=_UNITS_RECORD)
    )
    assert answer.run_settings.type == "runtime_check"
    assert answer.units_without_applied_identities == ["network"]
    assert answer.current_units_known_from == "units_file"


def test_the_run_s_type_tells_a_runtime_check_from_a_change_of_the_same_stack() -> None:
    runtime = RunTokenResponse.model_validate(_answer()).run_settings
    change = RunTokenResponse.model_validate(run_answer()).run_settings
    assert (runtime.stack_id, runtime.environment_key) == (change.stack_id, change.environment_key)
    assert (runtime.activity, change.activity) == (IAC_RUNTIME_CHECK, IAC_CHANGE)


# An account number, built from parts.
_ACCOUNT = "0" * 11 + "1"
_AWS = {"provider": "aws", "accounts": [_ACCOUNT]}


@pytest.mark.parametrize(
    ("settings", "rule"),
    [
        ({"expected_stages": ["plan", "runtime"]}, "expects only the runtime stage"),
        (
            {"stack_id": None, "application_key": "payments", "scanner_check_mapping": None},
            "a runtime check run names its stack",
        ),
        ({"scanner_pin_digest": "sha256:" + "1" * 64}, "scanner_pin_digest is set for a change of a stack"),
        ({"scanner_requirements": [{"any_of": ["prowler"]}]}, "names no scanner requirements"),
        ({"scanner_check_mapping": None}, "scanner_check_mapping is set for a run of a stack"),
        ({"exceptions_approved_by_the_run_starter": "recorded"}, "exceptions_approved_by_the_run_starter is set"),
        ({"change_author_approvals": "not_counted"}, "change_author_approvals is set exactly"),
        ({"applied_identities": [_ROOT, _ROOT]}, "sorted by unit, one for each unit"),
        ({"units_no_longer_current": ["network"]}, "only when a units file decided"),
        (
            {"units_no_longer_current": ["root"], "current_units_record_digest": _UNITS_RECORD},
            "names no unit whose document the run is served",
        ),
        ({"expected_cloud_accounts": [_AWS, _AWS]}, "sorted by provider, one entry for each"),
    ],
    ids=[
        "another stage",
        "an application",
        "a scanner pin",
        "scanner requirements",
        "no mapping",
        "served exceptions",
        "approvals",
        "a unit twice",
        "gone without a units file",
        "a gone unit with a document",
        "a provider twice",
    ],
)
def test_a_runtime_check_run_setting_that_cannot_be_is_refused(settings: dict[str, Any], rule: str) -> None:
    with pytest.raises(ValidationError, match=rule):
        RunTokenResponse.model_validate(_answer(**settings))


def test_a_runtime_check_run_says_whether_its_environment_is_production() -> None:
    policy = {"digest": "sha256:" + "5" * 64, "enforcement_mode": "enforcing", "is_production": None}
    with pytest.raises(ValidationError, match="a runtime check run names its stack"):
        RunTokenResponse.model_validate(_answer(policy=policy))


def test_a_runtime_check_answer_with_everything_filled_is_read() -> None:
    withheld = {**_ROOT, "withheld_addresses": ["aws_db_instance.withheld"]}
    answer = RunTokenResponse.model_validate(
        _answer(
            units=["network"],
            known="units_file",
            applied_identities=[withheld],
            expected_cloud_accounts=[_AWS],
            current_units_record_digest=_UNITS_RECORD,
            units_no_longer_current=["old"],
        )
    )
    settings = answer.run_settings
    assert settings.expected_cloud_accounts[0].accounts == [_ACCOUNT]
    assert settings.applied_identities[0].withheld_addresses == ["aws_db_instance.withheld"]
    assert (settings.current_units_record_digest, settings.units_no_longer_current) == (_UNITS_RECORD, ["old"])


_DECIDED_BY_A_FILE: dict[str, Any] = {"known": "units_file", "current_units_record_digest": _UNITS_RECORD}


@pytest.mark.parametrize(
    ("answer", "rule"),
    [
        (_answer(known=None), "says how the server knew which units are current"),
        (_answer(known="units_file"), "is units_file exactly when"),
        (_answer(current_units_record_digest=_UNITS_RECORD), "is units_file exactly when"),
        (_answer(units=["network"]), "is empty when no units file decided"),
        (_answer(units=["root"], **_DECIDED_BY_A_FILE), "names no unit that has a document"),
        (_answer(units=["payments", "network"], **_DECIDED_BY_A_FILE), "sorted, each once"),
        (
            _answer(units=["old"], units_no_longer_current=["old"], **_DECIDED_BY_A_FILE),
            "names no unit that is no longer current",
        ),
    ],
    ids=[
        "does not say how units are known",
        "a units file with no record",
        "a record but no units file",
        "units without a document and no units file",
        "a unit with a document",
        "not sorted",
        "a unit no longer current",
    ],
)
def test_a_runtime_check_answer_with_units_that_cannot_be_is_refused(answer: dict[str, Any], rule: str) -> None:
    with pytest.raises(ValidationError, match=rule):
        RunTokenResponse.model_validate(answer)


@pytest.mark.parametrize(
    "changes",
    [{"units_without_applied_identities": ["network"]}, {"current_units_known_from": "units_file"}],
)
def test_only_a_runtime_check_answer_names_units(changes: dict[str, Any]) -> None:
    with pytest.raises(ValidationError, match="only a runtime check run names the units"):
        RunTokenResponse.model_validate(run_answer(**changes))


def test_a_runtime_check_asks_for_the_runtime_stage_of_one_unit() -> None:
    request = runtime_token_request(stack_id=STACK_ID, environment="production", unit="root")
    assert request.model_dump(mode="json") == {
        "stack_id": STACK_ID,
        "environment_key": "production",
        "unit": "root",
        "stage": "runtime",
    }
    assert request.names() == (STACK_ID, "production", None)


def test_a_change_run_s_request_never_asks_for_the_runtime_stage() -> None:
    with pytest.raises(UsageError):
        token_request(stack_id=STACK_ID, environment="production", unit="root", stage="runtime")
    with pytest.raises(ValidationError):
        RunTokenRequest.model_validate({"application_key": "payments", "stage": "runtime"})


def test_a_runtime_check_unit_the_server_cannot_accept_is_a_usage_error() -> None:
    with pytest.raises(UsageError):
        runtime_token_request(stack_id=STACK_ID, environment="production", unit="not a unit")


def test_a_runtime_check_run_is_closed_by_naming_its_type() -> None:
    sent = {"stack_id": STACK_ID, "environment_key": "production", "type": "runtime_check"}
    request = RunCloseRequest.model_validate(sent)
    assert request.model_dump(mode="json") == sent
    assert request.names() == (STACK_ID, "production", None)
    with pytest.raises(ValidationError):
        RunCloseRequest.model_validate({**sent, "type": "change"})
