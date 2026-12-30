"""The registry of platforms whose workloads the CLI reads. Adding a platform adds one module and one entry."""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from iltero.assurance.image.deploy.adapters.kubernetes import KubernetesReader
from iltero.assurance.image.deploy.workload_reader import WorkloadReader


def _registry(readers: tuple[WorkloadReader, ...]) -> Mapping[str, WorkloadReader]:
    """The readers by platform, read-only. Two readers for one platform stop the import."""
    registry: dict[str, WorkloadReader] = {}
    for reader in readers:
        if reader.platform in registry:
            raise ValueError(f"two workload readers read the platform {reader.platform!r}")
        registry[reader.platform] = reader
    return MappingProxyType(registry)


WORKLOAD_READERS: Mapping[str, WorkloadReader] = _registry((KubernetesReader(),))
# The platform a reading is of. Kubernetes is the only one the contract reads today.
DEFAULT_PLATFORM: Final = "kubernetes"
