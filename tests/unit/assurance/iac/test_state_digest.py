"""How a run names the state by its digest: keyed in a run the server opened, redacted in a local run."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical.iac.state import redacted_state_digest_of_kept
from iltero_schemas.models.common.car import CAR
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.iac.adapters.terraform.refresh import load_refresh_plan
from iltero.assurance.iac.adapters.terraform.state import load_state, state_of
from iltero.assurance.iac.readings import DigestedState, StateDigest, StateReading, ValuesAfterApply
from iltero.assurance.iac.state_digest import state_digest
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.run.digest_rule import TOOL_RUN_DIGESTS
from iltero.core.exceptions import InvalidInputError
from tests.conftest import TERRAFORM_FIXTURES
from tests.plan_digests import served_digests

RAW_STATES = Path(str(VECTORS)) / "raw_states" / "iac"
POLICY = policy_from_config(None)
# The digest of an empty state, as a local run names it. A state that holds anything has another.
EMPTY_STATE_DIGEST = redacted_state_digest_of_kept("terraform", {"format_version": "1.0"})
# Every state Terraform wrote among the fixtures.
CAPTURED_STATES = sorted([*TERRAFORM_FIXTURES.rglob("*.state.json"), TERRAFORM_FIXTURES / "checks" / "state.json"])


def _cases() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = json.loads((RAW_STATES / "cases.json").read_bytes())
    return cases


def _reading(document: dict[str, Any]) -> StateReading:
    return state_of(document, "state.json", "sha256:" + "5" * 64)


@pytest.mark.parametrize("case", _cases(), ids=lambda case: case["record"])
def test_a_run_of_the_cli_s_own_names_a_state_as_the_contract_s_records_do(case: dict[str, Any]) -> None:
    car = CAR.model_validate(json.loads((Path(str(VECTORS)) / "records" / case["record"]).read_bytes()))
    named = state_digest(TOOL_RUN_DIGESTS, load_state(RAW_STATES / case["state"]), POLICY, named="state")
    recorded = car.change.deployment.apply.state  # type: ignore[union-attr]
    assert (named.value, named.version) == (recorded.digest, recorded.digest_version)


@pytest.mark.parametrize("path", CAPTURED_STATES, ids=lambda path: path.name)
def test_a_state_that_holds_anything_is_never_named_as_an_empty_one(path: Path) -> None:
    assert state_digest(TOOL_RUN_DIGESTS, load_state(path), POLICY, named="state").value != EMPTY_STATE_DIGEST


def test_a_run_the_server_opened_keys_the_state_s_bytes_and_never_redacts_it() -> None:
    state = load_state(TERRAFORM_FIXTURES / "apply" / "create.state.json")
    named = state_digest(served_digests(), state, POLICY, named="state")
    assert (named.value, named.version) == (served_digests().given_file(state.source_digest), "1")


def test_a_state_of_another_shape_is_refused_in_a_run_of_the_cli_s_own_and_keyed_in_a_server_run() -> None:
    """The contract redacts only the shape the tool writes. A run the server opened keys the bytes, whatever they
    hold."""
    document = json.loads((TERRAFORM_FIXTURES / "apply" / "create.state.json").read_bytes())
    document["another_key"] = True
    state = _reading(document)
    with pytest.raises(InvalidInputError, match="^state.json: "):
        state_digest(TOOL_RUN_DIGESTS, state, POLICY, named="state.json")
    assert state_digest(served_digests(), state, POLICY, named="state.json").version == "1"


def test_a_state_with_a_resource_that_names_no_sensitive_values_is_refused() -> None:
    document = json.loads((TERRAFORM_FIXTURES / "apply" / "create.state.json").read_bytes())
    del document["values"]["root_module"]["resources"][0]["sensitive_values"]
    with pytest.raises(InvalidInputError, match="names none"):
        state_digest(TOOL_RUN_DIGESTS, _reading(document), POLICY, named="state.json")


def test_a_state_that_nests_too_deep_is_an_input_error_not_an_evaluator_error() -> None:
    document = json.loads((TERRAFORM_FIXTURES / "apply" / "create.state.json").read_bytes())
    deep: dict[str, Any] = {}
    for _ in range(5000):
        deep = {"a": deep}
    document["values"]["root_module"]["resources"][0]["values"]["deep"] = deep
    with pytest.raises(InvalidInputError, match="^state.json: The JSON is nested deeper than"):
        state_digest(TOOL_RUN_DIGESTS, _reading(document), POLICY, named="state.json")


def test_no_reading_that_holds_a_state_shows_its_document() -> None:
    state = load_state(TERRAFORM_FIXTURES / "refresh" / "verified.state.json")
    digested_state = DigestedState(state, StateDigest("sha256:" + "0" * 64, "redacted-1"))
    values = ValuesAfterApply(resources={}, marks=(), shown_settings={}, state=state)
    for shown in (repr(state), repr(digested_state), repr(values)):
        assert "root_module" not in shown and "bcrypt" not in shown, shown
        assert "sensitive_values" not in shown, shown


def test_a_state_with_check_results_is_named_as_the_same_state_without_them() -> None:
    """Terraform writes check results into the state when a configuration has a condition or a check block. They are
    not what the state holds, so the digest leaves them out."""
    captured = TERRAFORM_FIXTURES / "checks" / "state.json"
    document = json.loads(captured.read_bytes())
    assert "checks" in document
    with_results = state_digest(TOOL_RUN_DIGESTS, load_state(captured), POLICY, named="state")
    without = state_digest(
        TOOL_RUN_DIGESTS,
        _reading({key: value for key, value in document.items() if key != "checks"}),
        POLICY,
        named="s",
    )
    assert with_results == without and with_results.value != EMPTY_STATE_DIGEST


def test_a_state_that_already_holds_a_redaction_marker_is_refused_in_a_run_of_the_cli_s_own() -> None:
    """A marker in place of a sensitive value would leave the digest unchanged, whatever the value had been."""
    document = json.loads((TERRAFORM_FIXTURES / "refresh" / "verified.state.json").read_bytes())
    (password,) = [e for e in document["values"]["root_module"]["resources"] if e["address"] == "random_password.db"]
    password["values"]["bcrypt_hash"] = {"__redacted": True, "reason": "sensitive", "present": True, "type": "string"}
    with pytest.raises(InvalidInputError, match="^state.json: This uses a key reserved for redaction markers"):
        state_digest(TOOL_RUN_DIGESTS, _reading(document), POLICY, named="state.json")
    # A run the server opened keys the bytes as given, so the marker changes the digest there.
    assert state_digest(served_digests(), _reading(document), POLICY, named="state.json").version == "1"


def test_a_state_with_a_key_shaped_like_a_credential_is_refused_naming_only_its_path() -> None:
    """No marker can stand for an object key, so the contract refuses a key shaped like a credential in a local
    run. A run the server opened keys the bytes as given."""
    document = json.loads((TERRAFORM_FIXTURES / "apply" / "create.state.json").read_bytes())
    document["values"]["root_module"]["resources"][0]["values"]["AKIAIOSFODNN7EXAMPLE"] = "x"
    with pytest.raises(InvalidInputError, match="shaped like a credential") as refused:
        state_digest(TOOL_RUN_DIGESTS, _reading(document), POLICY, named="state.json")
    assert "AKIA" not in str(refused.value)
    assert state_digest(served_digests(), _reading(document), POLICY, named="state.json").version == "1"


def test_the_state_a_refresh_only_plan_read_is_named_as_the_state_file_it_read() -> None:
    """The post-verify identities name the state the second reading read. For the same state, it equals the digest
    post-deploy gave the state file."""
    folder = TERRAFORM_FIXTURES / "checks"
    from_file = state_digest(TOOL_RUN_DIGESTS, load_state(folder / "state.json"), POLICY, named="state")
    from_plan = state_digest(TOOL_RUN_DIGESTS, load_refresh_plan(folder / "refresh.json").state, POLICY, named="plan")
    assert from_file == from_plan
