"""The registry of platforms whose workloads the CLI reads: every entry has the interface, under its own name."""

from __future__ import annotations

import pytest

from iltero.assurance.image.deploy import workload_readers
from iltero.assurance.image.deploy.adapters.kubernetes import KubernetesReader
from iltero.assurance.image.deploy.workload_reader import WorkloadReader
from iltero.assurance.image.deploy.workload_readers import DEFAULT_PLATFORM, WORKLOAD_READERS


@pytest.mark.parametrize("name", sorted(WORKLOAD_READERS))
def test_every_reader_satisfies_the_protocol_under_its_own_platform_name(name: str) -> None:
    reader: WorkloadReader = WORKLOAD_READERS[name]
    assert reader.platform == name
    assert callable(reader.marks) and callable(reader.needs_pod_owners) and callable(reader.read)


def test_the_default_platform_has_a_reader() -> None:
    assert DEFAULT_PLATFORM in WORKLOAD_READERS


def test_two_readers_for_one_platform_are_refused() -> None:
    with pytest.raises(ValueError, match="two workload readers read the platform 'kubernetes'"):
        workload_readers._registry((KubernetesReader(), KubernetesReader()))
