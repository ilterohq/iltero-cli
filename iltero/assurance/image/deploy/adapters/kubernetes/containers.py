"""The containers a reading lists: those of the workload's pod template, and what every container of its pods ran.

A reading lists only the pods the workload controls. Kubernetes names a pod's
controller in its owner references. A StatefulSet's or DaemonSet's pod names
the workload itself. A Deployment's pod names one of its ReplicaSets, which
names the Deployment. A pod with another controller, or none, is not listed.

A container is compared when its image is from the deployed repository, in
the repository's one spelling, and so is a pod's container whose template
container is compared. The image a container runs is the digest in its
status. A status that names no registry digest, as before the image is
pulled, is written as unknown.
"""

from __future__ import annotations

import re
from collections import defaultdict
from pathlib import Path
from typing import Any, Final

from iltero_schemas.models.common.fields import DIGEST_PATTERN
from iltero_schemas.models.common.unknown_markers import NotReported
from iltero_schemas.models.image.container_reads import ContainerRead
from iltero_schemas.models.image.naming import ImageReference, in_one_spelling, repository_of
from pydantic import TypeAdapter, ValidationError

from iltero.assurance.image.deploy.adapters.kubernetes.objects import count, flag, items, mapping, optional_text, text
from iltero.assurance.image.deploy.adapters.kubernetes.rollout import WORKLOAD_API_VERSION
from iltero.assurance.image.deploy.workload_reader import WorkloadFile
from iltero.core.exceptions import InvalidInputError

# Each list of containers a pod spec holds, the list of their statuses, and the role its containers have.
_POD_CONTAINERS: Final = (
    ("containers", "containerStatuses"),
    ("initContainers", "initContainerStatuses"),
    ("ephemeralContainers", "ephemeralContainerStatuses"),
)
# An init container whose restart policy is ``Always`` keeps running beside the pod's containers: a sidecar.
_SIDECAR_RESTART_POLICY: Final = "Always"
# The label each kind's controller puts on a pod to name the template revision the pod was made from.
REVISION_LABELS: Final = {
    "deployment": "pod-template-hash",
    "stateful_set": "controller-revision-hash",
    "daemon_set": "controller-revision-hash",
}
# The kind of object each workload kind's pods name as their controller.
POD_CONTROLLER_KINDS: Final = {"deployment": "ReplicaSet", "stateful_set": "StatefulSet", "daemon_set": "DaemonSet"}
# The list kinds the API server returns for pods and for ReplicaSets, read with ``kubectl get --raw``.
POD_LIST: Final = ("v1", "PodList")
REPLICA_SET_LIST: Final = ("apps/v1", "ReplicaSetList")
# The phases of a pod whose containers have all stopped.
_FINISHED_PHASES: Final = frozenset({"Succeeded", "Failed"})
_REFERENCE: Final = TypeAdapter[str](ImageReference)
_DIGEST: Final = re.compile(DIGEST_PATTERN)
_UNKNOWN: Final = NotReported.model_validate({"__unknown": True, "reason": "not_reported_by_tool"}).model_dump(
    mode="json"
)


def image_reference(image: str, path: Path) -> str:
    """``image`` as a workload names it, with its repository in its one spelling, such as ``nginx:1.27`` written
    ``docker.io/library/nginx:1.27``."""
    name, at, digest = image.partition("@")
    repository = repository_of(name)
    tag = name[len(repository) + 1 :] if repository != name else ""
    try:
        spelled = in_one_spelling(repository)
        return _REFERENCE.validate_python(f"{spelled}{':' + tag if tag else ''}{at}{digest}")
    except (ValueError, ValidationError):
        raise InvalidInputError(f"{path}: {image!r} is not an image reference.") from None


def _template_role(container: dict[str, Any], init: bool) -> str:
    if not init:
        return "app"
    return "sidecar" if container.get("restartPolicy") == _SIDECAR_RESTART_POLICY else "init"


def template_containers(workload: WorkloadFile, repository: str) -> list[dict[str, Any]]:
    """Every container of the workload's pod template, sorted by name, and whether the reading compares it."""
    document, path = workload.tree, workload.path
    spec = ["spec", "template", "spec"]
    listed = [(container, False) for container in items(document, [*spec, "containers"], path)] + [
        (container, True) for container in items(document, [*spec, "initContainers"], path)
    ]
    found = []
    for container, init in listed:
        reference = image_reference(text(container, ["image"], path), path)
        found.append(
            {
                "name": text(container, ["name"], path),
                "role": _template_role(container, init),
                "image_reference": reference,
                "compared": repository_of(reference) == repository,
            }
        )
    return sorted(found, key=lambda container: container["name"])


def _list_of(document: WorkloadFile, expected: tuple[str, str]) -> list[dict[str, Any]]:
    """The objects of a whole list the API server returned. Refuse another kind of list, such as the ``List`` that
    ``kubectl get -o json`` builds, which names no version of what it lists, and one page of a longer list."""
    path = document.path
    found = (text(document.tree, ["apiVersion"], path), text(document.tree, ["kind"], path))
    if found != expected:
        raise InvalidInputError(
            f"{path}: This is a {found[1]}, not the {expected[1]} the API server returns. Read it with "
            "`kubectl get --raw`, so the list names the version it was read at."
        )
    paged = optional_text(document.tree, ["metadata", "continue"], path) is not None
    if paged or count(document.tree, ["metadata", "remainingItemCount"], path) > 0:
        raise InvalidInputError(f"{path}: This is one page of a longer list. Read the whole list, without a limit.")
    return items(document.tree, ["items"], path)


def list_version(document: WorkloadFile) -> str:
    """The version the cluster gave the list read."""
    return text(document.tree, ["metadata", "resourceVersion"], document.path)


def _controller(item: dict[str, Any], path: Path) -> tuple[str, str, str] | None:
    """The kind, name and uid of the workload object that controls ``item``; ``None`` when no such object does."""
    for reference in items(item, ["metadata", "ownerReferences"], path):
        if flag(reference, ["controller"], path):
            if text(reference, ["apiVersion"], path) != WORKLOAD_API_VERSION:
                return None
            return (
                text(reference, ["kind"], path),
                text(reference, ["name"], path),
                text(reference, ["uid"], path),
            )
    return None


def _in_namespace(item: dict[str, Any], namespace: str, path: Path) -> None:
    if text(item, ["metadata", "namespace"], path) != namespace:
        raise InvalidInputError(f"{path}: The list holds an object from a different namespace from the workload's.")


def pods_of(
    pods: WorkloadFile, owners: WorkloadFile | None, *, kind: str, namespace: str, name: str, uid: str
) -> list[dict[str, Any]]:
    """The pods the workload controls, from the pod list read, and for a Deployment the ReplicaSets read.

    A pod is the workload's when its controller is the workload itself, or for a Deployment one of the Deployment's
    ReplicaSets, each named by its kind, its name and its uid.
    """
    listed = _list_of(pods, POD_LIST)
    if kind == "deployment":
        if owners is None:
            raise InvalidInputError(f"{pods.path}: The CLI requires the ReplicaSets to find a Deployment's pods.")
        controllers = set()
        for owner in _list_of(owners, REPLICA_SET_LIST):
            _in_namespace(owner, namespace, owners.path)
            if _controller(owner, owners.path) == ("Deployment", name, uid):
                metadata = ["metadata"]
                controllers.add(
                    (
                        POD_CONTROLLER_KINDS[kind],
                        text(owner, [*metadata, "name"], owners.path),
                        text(owner, [*metadata, "uid"], owners.path),
                    )
                )
    else:
        controllers = {(POD_CONTROLLER_KINDS[kind], name, uid)}
    owned = []
    for pod in listed:
        _in_namespace(pod, namespace, pods.path)
        if _controller(pod, pods.path) in controllers:
            owned.append(pod)
    return owned


def _pod_state(pod: dict[str, Any], path: Path) -> str:
    if optional_text(pod, ["metadata", "deletionTimestamp"], path) is not None:
        return "terminating"
    return "finished" if optional_text(pod, ["status", "phase"], path) in _FINISHED_PHASES else "live"


def running_digest(image_id: str | None) -> str | None:
    """The registry digest a container status names as the image it runs; ``None`` when it names none."""
    digest = image_id.rpartition("@")[2] if image_id and "@" in image_id else None
    return digest if digest is not None and _DIGEST.fullmatch(digest) else None


def _pod_role(field: str, container: dict[str, Any]) -> str:
    if field == "ephemeralContainers":
        return "ephemeral"
    return _template_role(container, field == "initContainers")


def containers_read(
    pods: list[dict[str, Any]], path: Path, *, kind: str, repository: str, compared: set[str]
) -> list[dict[str, Any]]:
    """What every container of ``pods`` ran, with pods that share every field in one entry, in the contract's
    order. ``compared`` names the template containers the reading compares. A digest the status does not name is
    written as unknown."""
    groups: dict[tuple[str, str, str, bool, str | None, str, str | None], list[str]] = defaultdict(list)
    for pod in pods:
        name = text(pod, ["metadata", "name"], path)
        state = _pod_state(pod, path)
        revision = optional_text(mapping(pod, ["metadata", "labels"], path), [REVISION_LABELS[kind]], path)
        for field, statuses_field in _POD_CONTAINERS:
            statuses = {text(status, ["name"], path): status for status in items(pod, ["status", statuses_field], path)}
            for container in items(pod, ["spec", field], path):
                container_name = text(container, ["name"], path)
                reference = image_reference(text(container, ["image"], path), path)
                digest = running_digest(optional_text(statuses.get(container_name, {}), ["imageID"], path))
                is_compared = repository_of(reference) == repository or container_name in compared
                role = _pod_role(field, container)
                groups[(container_name, role, reference, is_compared, digest, state, revision)].append(name)
    entries = [
        {
            "name": container_name,
            "role": role,
            "image_reference": reference,
            "compared": is_compared,
            "digest": _UNKNOWN if digest is None else digest,
            "pod_state": state,
            "revision": revision,
            "pods": sorted(names),
        }
        for (container_name, role, reference, is_compared, digest, state, revision), names in groups.items()
    ]
    # The contract's own order, by its own key.
    return sorted(entries, key=lambda entry: ContainerRead.model_construct(**entry).sort_key())
