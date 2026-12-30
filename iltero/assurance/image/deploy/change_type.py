"""An image deployment: a built image deployed to one environment. It has three stages: the approval before the
deployment, the deployment the pipeline reports, and a reading of the workload after it."""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from iltero_schemas.models.common.assertion import Stage

from iltero.assurance.change_types.protocol import StageRunner
from iltero.assurance.image.deploy.options import DeployOptions
from iltero.assurance.image.deploy.run import (
    assure_image_post_deploy,
    assure_image_post_verify,
    assure_image_pre_deploy,
)


class ImageDeploymentChange:
    """The adapter for an image deployment. It names the runner of each stage of the deployment."""

    stages: Final[Mapping[Stage, StageRunner[DeployOptions]]] = MappingProxyType(
        {
            Stage.PRE_DEPLOY: assure_image_pre_deploy,
            Stage.POST_DEPLOY: assure_image_post_deploy,
            Stage.POST_VERIFY: assure_image_post_verify,
        }
    )
