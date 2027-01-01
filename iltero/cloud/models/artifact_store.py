"""Where a run's artifacts go, as the server names it in each run answer. One variant per storage provider.

With ``--store``, the CLI stores a stage's record and the files it cites
there. Each variant is in its provider's own module, and checks the store's shape and no more.
"""

from __future__ import annotations

from typing import Annotated

from pydantic import Field

from iltero.cloud.models.aws_artifact_store import S3ArtifactStore

ArtifactStore = Annotated[S3ArtifactStore, Field(discriminator="provider")]
