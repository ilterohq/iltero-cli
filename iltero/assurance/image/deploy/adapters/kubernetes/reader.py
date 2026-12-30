"""The Kubernetes workload reader: what to hide in the files a pipeline read from a cluster, and the reading they show.

The pipeline reads, in this order, the workload, its pods, a Deployment's
ReplicaSets, and the workload again, each with ``kubectl get --raw`` so each
list names the version the cluster gave it. The CLI talks to no cluster.

The copy the record keeps holds only the fields the reading uses
(``kept_fields``). Every other field is hidden, and so is every copy of a
container's environment value.
"""

from __future__ import annotations

from typing import Any, Final

from iltero_schemas.redaction.common.marks import Mark

from iltero.assurance.image.deploy.adapters.kubernetes.containers import (
    containers_read,
    list_version,
    pods_of,
    template_containers,
)
from iltero.assurance.image.deploy.adapters.kubernetes.kept_fields import environment_values, field_not_read
from iltero.assurance.image.deploy.adapters.kubernetes.rollout import PLATFORM, rollout_of, workload_kind, workload_of
from iltero.assurance.image.deploy.workload_reader import WorkloadFile, WorkloadFiles, WorkloadReading


class KubernetesReader:
    """The reader of a workload a Kubernetes cluster runs: a Deployment, a StatefulSet or a DaemonSet."""

    platform: Final = PLATFORM

    def marks(self, document: Any) -> list[Mark]:
        return field_not_read(document)

    def sensitive_values(self, document: Any) -> set[str]:
        return environment_values(document)

    def needs_pod_owners(self, workload: WorkloadFile) -> bool:
        return workload_kind(workload) == "deployment"

    def read(self, files: WorkloadFiles, *, cluster_id: str, repository: str) -> WorkloadReading:
        before, after = files.workload_before_pods_listing, files.workload_after_pods_listing
        workload = workload_of(before, after, cluster_id)
        template = template_containers(after, repository)
        pods = pods_of(
            files.pods,
            files.pod_owners,
            kind=workload["kind"],
            namespace=workload["namespace"],
            name=workload["name"],
            uid=workload["uid"],
        )
        compared = {container["name"] for container in template if container["compared"]}
        read = containers_read(pods, files.pods.path, kind=workload["kind"], repository=repository, compared=compared)
        live = {name for entry in read if entry["pod_state"] == "live" for name in entry["pods"]}
        return WorkloadReading(
            workload=workload,
            rollout=rollout_of(after),
            template_containers=template,
            containers_read=read,
            live_pods_read=len(live),
            pods_resource_version=list_version(files.pods),
        )
