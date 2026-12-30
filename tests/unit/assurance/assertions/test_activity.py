"""Which hand-written policies an activity evaluates."""

from __future__ import annotations

import pytest
from iltero_schemas.change_types import IAC_CHANGE, IAC_RUNTIME_CHECK, IMAGE_BUILD
from iltero_schemas.models.common.assertion import Stage, TargetKind

from iltero.assurance.assertions.activity import evaluates


@pytest.mark.parametrize("kind", [TargetKind.DEPLOYMENT, TargetKind.ASSURANCE])
def test_a_runtime_check_evaluates_no_policy_about_a_deployment_or_the_assurance_history(kind: TargetKind) -> None:
    assert not evaluates(IAC_RUNTIME_CHECK, IAC_CHANGE.change_type, Stage.RUNTIME, kind)


def test_a_runtime_check_evaluates_a_policy_about_a_resource() -> None:
    assert evaluates(IAC_RUNTIME_CHECK, IAC_CHANGE.change_type, Stage.RUNTIME, TargetKind.RESOURCE)


def test_an_activity_evaluates_a_policy_about_its_own_change_type_or_any_change() -> None:
    assert evaluates(IAC_CHANGE, IAC_CHANGE.change_type, Stage.PLAN, TargetKind.RESOURCE)
    assert evaluates(IAC_CHANGE, None, Stage.PLAN, TargetKind.RESOURCE)
    assert not evaluates(IAC_CHANGE, IMAGE_BUILD.change_type, Stage.PLAN, TargetKind.RESOURCE)
