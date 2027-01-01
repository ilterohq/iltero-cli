"""The run's digest key: read once from the answer to a token request, kept inside the run's digest rule, and never
printed, written or compared."""

from __future__ import annotations

import base64
import copy
import json
import urllib.parse
from typing import Any

import pytest
from iltero_schemas.change_types import IAC_CHANGE
from iltero_schemas.vectors.paths import VECTORS
from pydantic import ValidationError

from iltero.assurance.run.digest_rule import TOOL_RUN_DIGESTS, DigestRule
from iltero.cloud.credentials import IdentityToken
from iltero.cloud.digest_rule import KeyedDigests, keyed_digests
from iltero.cloud.models.runs import RunTokenResponse, StageNotExpectedResponse
from iltero.cloud.runs.token import run_token, token_request
from iltero.cloud.session import served_change_run
from iltero.cloud.transport_errors import ServerDefectError
from iltero.core.logging import get_sensitive_filter
from tests.conftest import TERRAFORM_FIXTURES
from tests.plan_digests import served_digests
from tests.unit.cloud.conftest import (
    RUN_DIGEST_KEY_VALUE,
    STACK_ID,
    Recorder,
    json_response,
    not_expected_answer,
    run_answer,
)

# The published test key, which a run never uses. It is read from the contract's vectors, never written here.
VECTOR_KEY_TEXT = (VECTORS / "run_digest_keys" / "development.txt").read_text(encoding="ascii").strip()


def _forms(text: str) -> tuple[str, ...]:
    """The forms a key's text could leak in: as it is, percent-encoded, and base64-encoded."""
    return (text, urllib.parse.quote(text, safe=""), base64.b64encode(text.encode()).decode())


def _ask(answer: dict[str, Any], identity_token: IdentityToken) -> RunTokenResponse:
    recorder = Recorder(json_response(200, answer))
    return run_token(
        recorder.transport(),
        identity_token,
        token_request(stack_id=STACK_ID, environment="production", unit="root", stage="plan"),
    )


def test_the_answer_reads_the_key_into_the_run_s_digest_rule(identity_token: IdentityToken) -> None:
    assert isinstance(_ask(run_answer(), identity_token).digests, KeyedDigests)


@pytest.mark.parametrize(
    "key",
    [
        None,
        RUN_DIGEST_KEY_VALUE + "\n",
        RUN_DIGEST_KEY_VALUE[:-1] + "B",
        RUN_DIGEST_KEY_VALUE[:-1],
        RUN_DIGEST_KEY_VALUE.replace("irk", "irt"),
        12345,
        VECTOR_KEY_TEXT,
    ],
    ids=["null", "a trailing newline", "spare bits set", "too short", "another prefix", "a number", "the vector key"],
)
def test_an_answer_whose_key_is_not_a_run_key_is_the_server_breaking_its_shape(
    identity_token: IdentityToken, key: object
) -> None:
    with pytest.raises(ServerDefectError) as raised:
        _ask(run_answer(run_digest_key=key), identity_token)
    if isinstance(key, str):
        assert all(form not in str(raised.value) for form in _forms(key))


def test_an_answer_without_a_key_is_the_server_breaking_its_shape(identity_token: IdentityToken) -> None:
    answer = run_answer()
    del answer["run_digest_key"]
    with pytest.raises(ServerDefectError, match="run_digest_key"):
        _ask(answer, identity_token)


def test_a_validation_error_never_holds_the_key() -> None:
    with pytest.raises(ValidationError) as raised:
        RunTokenResponse.model_validate(run_answer(run_digest_key=RUN_DIGEST_KEY_VALUE[:-1] + "B"))
    assert RUN_DIGEST_KEY_VALUE[:-2] not in str(raised.value)


def test_the_key_is_registered_with_the_log_filter(identity_token: IdentityToken) -> None:
    _ask(run_answer(), identity_token)
    assert all(form not in get_sensitive_filter().redact(f"key {form}") for form in _forms(RUN_DIGEST_KEY_VALUE))


def test_the_answer_never_prints_or_dumps_the_key(identity_token: IdentityToken) -> None:
    answer = _ask(run_answer(), identity_token)
    shown = (repr(answer), str(answer), json.dumps(answer.model_dump(mode="json")), answer.model_dump_json())
    assert all(RUN_DIGEST_KEY_VALUE not in text for text in shown)
    assert "run_digest_key" not in answer.model_dump(by_alias=True)


def test_a_served_run_compares_and_prints_without_its_key_and_cannot_be_copied(identity_token: IdentityToken) -> None:
    answer = _ask(run_answer(), identity_token)
    served = served_change_run(answer, scans_read_by=IAC_CHANGE, scanner_check_mapping=None)
    again = served_change_run(_ask(run_answer(), identity_token), scans_read_by=IAC_CHANGE, scanner_check_mapping=None)
    assert served == again
    assert "digests" not in repr(served) and repr(served.digests) == "<KeyedDigests>"
    with pytest.raises(TypeError):
        copy.deepcopy(served)


def test_an_answer_that_the_run_does_not_expect_the_stage_holds_no_key() -> None:
    with pytest.raises(ValidationError):
        StageNotExpectedResponse.model_validate(not_expected_answer(run_digest_key=RUN_DIGEST_KEY_VALUE))


def test_the_same_plan_has_another_digest_under_each_run_s_key() -> None:
    document = json.loads((TERRAFORM_FIXTURES / "plan-create.json").read_bytes())
    first, version = served_digests().plan("terraform", document, _never_kept)
    second, _ = served_digests("irk" + "_" + "Q" * 42 + "A").plan("terraform", document, _never_kept)
    assert first.startswith("hmac-sha256:") and second.startswith("hmac-sha256:") and first != second
    assert version == "1"


def _never_kept() -> Any:
    raise AssertionError("a keyed rule never asks for the kept copy")


def test_both_rules_satisfy_the_digest_rule_protocol() -> None:
    rules: tuple[DigestRule, ...] = (TOOL_RUN_DIGESTS, served_digests())
    assert all(callable(rule.plan) for rule in rules)


def test_a_given_file_is_keyed_in_a_run_the_server_opened_and_unnamed_in_a_run_of_the_cli_s_own() -> None:
    plain = "sha256:" + "c" * 64
    keyed = served_digests().given_file(plain)
    assert keyed is not None and keyed.startswith("hmac-sha256:")
    assert served_digests("irk" + "_" + "Q" * 42 + "A").given_file(plain) != keyed
    assert TOOL_RUN_DIGESTS.given_file(plain) is None


def test_two_answers_keys_are_told_apart_without_comparing_the_keys() -> None:
    other = "irk" + "_" + "L" * 42 + "A"
    first, same, another = (keyed_digests(text) for text in (RUN_DIGEST_KEY_VALUE, RUN_DIGEST_KEY_VALUE, other))
    assert first.has_same_key_as(same)
    assert not first.has_same_key_as(another)
