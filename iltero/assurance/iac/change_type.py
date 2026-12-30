"""An infrastructure-as-code (IaC) change. It has four stages: the plan, its approval, the deployment, and a reading of
the deployed resources after the deployment.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from iltero_schemas.models.common.assertion import Stage

from iltero.assurance.change_types.protocol import StageRunner
from iltero.assurance.iac.options import IacOptions
from iltero.assurance.iac.run.plan_inputs import plan_inputs
from iltero.assurance.iac.run.plan_stage import assure_plan
from iltero.assurance.iac.run.post_deploy_stage import assure_post_deploy
from iltero.assurance.iac.run.post_verify_stage import assure_post_verify
from iltero.assurance.iac.run.pre_deploy_stage import assure_pre_deploy
from iltero.assurance.run.request import AssureRequest
from iltero.assurance.run.stage import AssureOutcome


def _plan(request: AssureRequest, iac: IacOptions) -> AssureOutcome:
    return assure_plan(plan_inputs(request, iac))


class IacChange:
    """The adapter for an IaC change. It names the runner of each stage of the change."""

    stages: Final[Mapping[Stage, StageRunner[IacOptions]]] = MappingProxyType(
        {
            Stage.PLAN: _plan,
            Stage.PRE_DEPLOY: assure_pre_deploy,
            Stage.POST_DEPLOY: assure_post_deploy,
            Stage.POST_VERIFY: assure_post_verify,
        }
    )
