"""What every platform that runs a workload gives the CLI, in terms that name no platform.

After a deployment, the pipeline reads the workload that runs the image, and
gives the CLI the files it read: the workload before and after its pods were
listed, the pod list, and the objects between the workload and its pods. The
CLI never talks to the platform. Each platform the CLI reads is one adapter
module that implements ``WorkloadReader``. The registry in
``assurance.image.deploy.workload_readers`` lists them.

The CLI redacts each file before it reads it, and reads only the redacted copy.
The record keeps that copy, so a reader of the record can read it again and
find the same reading.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from iltero_schemas.redaction.common.marks import Mark


@dataclass(frozen=True, repr=False)
class WorkloadFile:
    """One file the pipeline read the workload from, as the CLI reads it: where it was, and what it holds after
    redaction."""

    path: Path
    tree: Any


@dataclass(frozen=True, repr=False)
class WorkloadFiles:
    """The files one reading of the workload was taken from."""

    workload_before_pods_listing: WorkloadFile
    workload_after_pods_listing: WorkloadFile
    pods: WorkloadFile
    # The objects between the workload and its pods; ``None`` when the pipeline gave none.
    pod_owners: WorkloadFile | None


@dataclass(frozen=True)
class WorkloadReading:
    """What one reading found, each part in the contract's shape: the workload, its rollout, its pod template's
    containers and what every container of its pods ran."""

    workload: dict[str, Any]
    rollout: dict[str, Any]
    template_containers: list[dict[str, Any]]
    containers_read: list[dict[str, Any]]
    live_pods_read: int
    pods_resource_version: str


class WorkloadReader(Protocol):
    """One platform that runs workloads. It says what to hide in the files read from it, and how to read them."""

    @property
    def platform(self) -> str:
        """The platform's name, as the contract's workload names it. It is the platform's key in the registry."""
        ...

    def marks(self, document: Any) -> list[Mark]:
        """What redaction must hide in ``document``, one of the files read from the platform, whatever the values
        look like."""
        ...

    def sensitive_values(self, document: Any) -> set[str]:
        """The values in ``document`` that redaction must also hide wherever a copy of one appears, in any of the
        files of the reading."""
        ...

    def needs_pod_owners(self, workload: WorkloadFile) -> bool:
        """Whether a reading of ``workload`` needs the objects between it and its pods."""
        ...

    def read(self, files: WorkloadFiles, *, cluster_id: str, repository: str) -> WorkloadReading:
        """The reading the files show, on the cluster ``cluster_id``, of the containers that run images of
        ``repository``, the deployed one. A file the platform did not write, or files that do not describe one
        workload, raise ``InvalidInputError``."""
        ...
