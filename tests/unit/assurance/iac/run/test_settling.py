"""What post-verify refuses before it checks again the checks the plan stage postponed."""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.iac.deployment import Deployment, StateSource
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.car.change import iac_change
from iltero.assurance.car.postponed import postponed_checks
from iltero.assurance.iac.adapters.terraform.state import load_state
from iltero.assurance.iac.readings import ValuesAfterApply
from iltero.assurance.iac.run.settling import _assertions, checked_state, settling_plan
from iltero.assurance.redaction.policy import policy_from_config
from iltero.core.exceptions import InvalidInputError
from tests.conftest import TERRAFORM, TERRAFORM_FIXTURES
from tests.plan_digests import served_digests

# The plain digest of the state the fake reader gives, and how the run the test server opened names it.
STATE_BYTES = "sha256:" + "b" * 64
KEYED_STATE = served_digests().given_file(STATE_BYTES)


def _keyed_deployment() -> Any:
    """The deployment as a run the server opened records it: its state named by the digest keyed for the run."""
    recorded = READ.apply.state
    assert isinstance(recorded, StateSource)
    keyed = recorded.model_copy(update={"digest": KEYED_STATE, "digest_version": "1"})
    return READ.model_copy(update={"apply": READ.apply.model_copy(update={"state": keyed})})


def _car(name: str) -> CAR:
    return CAR.model_validate(json.loads((VECTORS / "records" / "iac" / f"{name}.json").read_bytes()))


POSTPONED = _car("local_run_postponed")
CHECKS = postponed_checks(POSTPONED)
STATE = Path("state.json")


def _deployment(name: str) -> Deployment:
    deployment = iac_change(_car(name)).deployment
    assert deployment is not None
    return deployment


READ = _deployment("local_run_deployed")
NOT_READ = _deployment("local_run_state_not_read")


def test_postponed_checks_need_the_state() -> None:
    with pytest.raises(InvalidInputError, match="postponed 1 check until after the deployment. Give --state"):
        checked_state(None, READ, CHECKS)


def test_postponed_checks_cannot_be_checked_when_post_deploy_read_no_state() -> None:
    with pytest.raises(InvalidInputError, match="the post-deploy stage read no state after the apply, so post-verify"):
        checked_state(STATE, NOT_READ, CHECKS)


def test_a_state_given_when_post_deploy_read_none_is_refused() -> None:
    with pytest.raises(InvalidInputError, match="no state after the apply to check it against"):
        checked_state(STATE, NOT_READ, ())


def test_nothing_postponed_and_no_state_is_fine() -> None:
    checked_state(None, READ, ())


def test_an_assertion_the_project_no_longer_has_as_it_was_is_refused() -> None:
    with pytest.raises(InvalidInputError, match="no longer has it as it was"):
        _assertions(CHECKS, None)


@dataclass(frozen=True)
class _StateHolding:
    """A state with the recorded digest and tool version that holds none of the resources asked for."""

    digest: str

    def read_values_after_apply(self, path: Path, addresses: Iterable[str]) -> ValuesAfterApply:
        recorded = READ.apply.state
        assert isinstance(recorded, StateSource)
        state = dataclasses.replace(
            load_state(TERRAFORM_FIXTURES / "apply" / "create.state.json"),
            source_digest=self.digest,
            tool_version=recorded.tool_version,
        )
        return ValuesAfterApply(resources={}, marks=(), shown_settings={}, state=state)


def test_a_state_that_holds_no_resource_a_check_was_postponed_for_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    """In a run the server opened, the state given is the one post-deploy read, by its keyed digest, but it holds none
    of the resources a check was postponed for."""
    deployment = _keyed_deployment()
    monkeypatch.setattr(TERRAFORM, "read_values_after_apply", _StateHolding(STATE_BYTES).read_values_after_apply)
    with pytest.raises(InvalidInputError, match="The state after the apply holds no"):
        settling_plan(
            STATE,
            car=POSTPONED,
            deployment=deployment,
            iac_tool=TERRAFORM,
            plan_rules=None,
            policy=policy_from_config(None),
            digests=served_digests(),
        )


def test_the_same_state_bytes_under_another_run_s_key_are_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    """In a run the server opened, the state is held to the digest keyed for the run, so the same bytes keyed with
    another run's key are not the state post-deploy read."""
    deployment = _keyed_deployment()
    holding = _StateHolding(STATE_BYTES)
    monkeypatch.setattr(TERRAFORM, "read_values_after_apply", holding.read_values_after_apply)
    with pytest.raises(InvalidInputError, match="This is not the state after the apply that the post-deploy stage"):
        settling_plan(
            STATE,
            car=POSTPONED,
            deployment=deployment,
            iac_tool=TERRAFORM,
            plan_rules=None,
            policy=policy_from_config(None),
            digests=served_digests("irk" + "_" + "Q" * 42 + "A"),
        )


def test_a_state_named_under_another_digest_rule_is_refused_with_its_own_message(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The record names the state by the rule of a local run, and the rule of this run is another. The
    person is told to run both stages with one version, not that the file is wrong."""
    monkeypatch.setattr(TERRAFORM, "read_values_after_apply", _StateHolding(STATE_BYTES).read_values_after_apply)
    with pytest.raises(
        InvalidInputError, match="digest made under rule version redacted-1, and this CLI makes version 1"
    ):
        settling_plan(
            STATE,
            car=POSTPONED,
            deployment=READ,
            iac_tool=TERRAFORM,
            plan_rules=None,
            policy=policy_from_config(None),
            digests=served_digests(),
        )


@dataclass(frozen=True)
class _StateOfAnotherVersion(_StateHolding):
    """The recorded state's bytes, read back as written by another Terraform version."""

    def read_values_after_apply(self, path: Path, addresses: Iterable[str]) -> ValuesAfterApply:
        values = super().read_values_after_apply(path, addresses)
        return dataclasses.replace(values, state=dataclasses.replace(values.state, tool_version="1.13.0"))


def test_in_a_run_the_server_opened_a_state_of_another_terraform_version_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        TERRAFORM, "read_values_after_apply", _StateOfAnotherVersion(STATE_BYTES).read_values_after_apply
    )
    with pytest.raises(InvalidInputError, match="This is not the state after the apply that the post-deploy stage"):
        settling_plan(
            STATE,
            car=POSTPONED,
            deployment=_keyed_deployment(),
            iac_tool=TERRAFORM,
            plan_rules=None,
            policy=policy_from_config(None),
            digests=served_digests(),
        )
