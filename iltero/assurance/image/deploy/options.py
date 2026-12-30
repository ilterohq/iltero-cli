"""The options only an image deployment is checked with: the image, and the files the pipeline read the workload
from."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from iltero_schemas.models.common.assertion import Stage


@dataclass(frozen=True)
class DeployOptions:
    """The deployment options of ``image check`` as given. An option that was not given is ``None``."""

    # ``--image``, as given: ``repository@sha256:<digest>``.
    image: str | None
    # The id of the cluster the workload runs on, as the platform names it.
    cluster_id: str | None
    workload_before_pods_listing: Path | None
    workload_after_pods_listing: Path | None
    pods: Path | None
    pod_owners: Path | None
    # The scan files the accepted build cites, by digest, as the server sent them. No option gives them. Empty in a
    # local run, at a stage that does not read them, and when the build cites none.
    cited_scan_files: Mapping[str, bytes] = field(default_factory=dict, repr=False)

    def reading_options(self) -> Mapping[str, object]:
        """The options of the post-verify stage, by flag, as given."""
        return {
            "--cluster-id": self.cluster_id,
            "--workload-before-pods-listing": self.workload_before_pods_listing,
            "--workload-after-pods-listing": self.workload_after_pods_listing,
            "--pods": self.pods,
            "--pod-owners": self.pod_owners,
        }

    def unused_at(self, stage: Stage) -> Mapping[str, object]:
        """The options that have no meaning at ``stage``, by flag, as given. The post-verify stage reads the workload
        and takes no image. The earlier stages take the image and read no workload."""
        if stage is Stage.POST_VERIFY:
            return {"--image": self.image}
        return self.reading_options()
