"""How a stage is chosen for a change type."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field

import pytest
from iltero_schemas.models.common.assertion import Stage

from iltero.assurance.change_types.protocol import ChangeTypeAdapter, StageRunner, check_stage
from iltero.assurance.iac.change_type import IacChange
from iltero.assurance.iac.options import IacOptions
from iltero.assurance.image.deploy.change_type import ImageDeploymentChange
from iltero.assurance.image.deploy.options import DeployOptions
from iltero.assurance.run.request import AssureRequest
from iltero.assurance.run.stage import AssureOutcome
from iltero.core.exceptions import UsageError


@dataclass(frozen=True)
class _Fake:
    stages: Mapping[Stage, StageRunner[str]] = field(default_factory=dict)


def test_the_iac_change_satisfies_the_protocol_and_runs_every_stage_of_the_lifecycle() -> None:
    adapter: ChangeTypeAdapter[IacOptions] = IacChange()
    assert list(adapter.stages) == [Stage.PLAN, Stage.PRE_DEPLOY, Stage.POST_DEPLOY, Stage.POST_VERIFY]


def test_the_image_deployment_satisfies_the_protocol_and_runs_its_three_stages() -> None:
    adapter: ChangeTypeAdapter[DeployOptions] = ImageDeploymentChange()
    assert list(adapter.stages) == [Stage.PRE_DEPLOY, Stage.POST_DEPLOY, Stage.POST_VERIFY]


def test_a_stage_a_change_type_has_no_runner_for_is_a_usage_error() -> None:
    def never(request: AssureRequest, options: str) -> AssureOutcome:
        raise AssertionError("the wrong stage ran")

    adapter = _Fake(stages={Stage.PLAN: never})
    with pytest.raises(UsageError, match="does not evaluate the 'post_verify' stage. It evaluates: plan"):
        check_stage(adapter, Stage.POST_VERIFY, request=None, options="")  # type: ignore[arg-type]
