"""The environment the server fixed for a change run."""

from __future__ import annotations

from dataclasses import dataclass

from iltero_schemas.models.common.pipeline_definitions import AllowedPipelineDefinition


@dataclass(frozen=True)
class ServedEnvironment:
    """The environment a change run deploys to, whether the server's policy treats it as production, and the pipeline
    definitions the environment allows a job to come from. An empty tuple allows none."""

    name: str
    production: bool
    allowed_pipeline_definitions: tuple[AllowedPipelineDefinition, ...]
