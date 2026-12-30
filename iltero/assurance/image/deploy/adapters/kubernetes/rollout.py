"""The workload a reading is of, and the state of its rollout, from the workload object Kubernetes returned.

A reading reads the workload twice: before and after it lists the pods. Both
reads must be of one object, at one version. Otherwise the workload changed
while its pods were listed, and the pods may belong to another state of it.

The rollout copies the counts the workload's status reports. Whether the
rollout had finished, and how many live pods the workload has once it has,
are worked out with the contract's own test, which ``kubectl rollout status``
applies too.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Final

from iltero_schemas.models.image.kubernetes import DaemonSetRollout, DeploymentRollout, StatefulSetRollout

from iltero.assurance.image.deploy.adapters.kubernetes.objects import count, flag, optional_text, required_count, text
from iltero.assurance.image.deploy.workload_reader import WorkloadFile
from iltero.core.exceptions import InvalidInputError

# The platform's name, as the contract's workload names it.
PLATFORM: Final = "kubernetes"
# The workload kinds whose rollout a reading reads, by the kind Kubernetes names, as the contract names them.
WORKLOAD_KINDS: Final = {"Deployment": "deployment", "StatefulSet": "stateful_set", "DaemonSet": "daemon_set"}
# The API group and version every workload kind above belongs to.
WORKLOAD_API_VERSION: Final = "apps/v1"
# Kubernetes runs one pod when a Deployment's or StatefulSet's spec leaves its replicas out.
DEFAULT_REPLICAS: Final = 1
# How each kind rolls its pods out, by the name Kubernetes gives the strategy, as the contract names it.
_DEPLOYMENT_STRATEGIES: Final = {"RollingUpdate": "rolling_update", "Recreate": "recreate"}
_UPDATE_STRATEGIES: Final = {"RollingUpdate": "rolling_update", "OnDelete": "on_delete"}
# The strategy Kubernetes uses when a spec names none.
_DEFAULT_STRATEGY: Final = "RollingUpdate"


def workload_kind(workload: WorkloadFile) -> str:
    """The contract's name for the workload's kind. Refuse an object of another kind or API group."""
    document, path = workload.tree, workload.path
    kind = text(document, ["kind"], path)
    if kind not in WORKLOAD_KINDS or text(document, ["apiVersion"], path) != WORKLOAD_API_VERSION:
        raise InvalidInputError(
            f"{path}: This {kind} is not one of these kinds of {WORKLOAD_API_VERSION}: {', '.join(WORKLOAD_KINDS)}. "
            "Give a workload whose controller rolls out the pods that run the image."
        )
    return WORKLOAD_KINDS[kind]


def _identity(workload: WorkloadFile) -> tuple[str, str, str, str, str]:
    document, path = workload.tree, workload.path
    return (
        workload_kind(workload),
        text(document, ["metadata", "namespace"], path),
        text(document, ["metadata", "name"], path),
        text(document, ["metadata", "uid"], path),
        text(document, ["metadata", "resourceVersion"], path),
    )


def workload_of(before: WorkloadFile, after: WorkloadFile, cluster_id: str) -> dict[str, Any]:
    """The workload both reads are of, on the cluster ``cluster_id``. Refuse two reads of different objects, or of
    one object at two versions."""
    first, second = _identity(before), _identity(after)
    if first[:4] != second[:4]:
        raise InvalidInputError(f"{after.path}: This is a different workload from the one in {before.path}.")
    if first[4] != second[4]:
        raise InvalidInputError(
            f"{after.path}: The workload changed while its pods were listed. Read the workload, its pods and their "
            "owners again."
        )
    kind, namespace, name, uid, _ = first
    return {
        "platform": PLATFORM,
        "cluster_id": cluster_id,
        "kind": kind,
        "namespace": namespace,
        "name": name,
        "uid": uid,
    }


def _strategy(document: Any, keys: list[str], path: Path, names: dict[str, str]) -> str:
    strategy = optional_text(document, keys, path) or _DEFAULT_STRATEGY
    if strategy not in names:
        raise InvalidInputError(f"{path}: {'.'.join(keys)} is {strategy}, not one of {', '.join(names)}.")
    return names[strategy]


def _counts(workload: WorkloadFile, kind: str) -> dict[str, Any]:
    """The counts and settings the contract's rollout of ``kind`` copies from the workload object."""
    document, path = workload.tree, workload.path

    def status(field: str) -> int:
        return count(document, ["status", field], path)

    if kind == "deployment":
        return {
            "desired_replicas": count(document, ["spec", "replicas"], path, missing=DEFAULT_REPLICAS),
            "replicas": status("replicas"),
            "updated_replicas": status("updatedReplicas"),
            "available_replicas": status("availableReplicas"),
            "paused": flag(document, ["spec", "paused"], path),
            "strategy": _strategy(document, ["spec", "strategy", "type"], path, _DEPLOYMENT_STRATEGIES),
        }
    if kind == "stateful_set":
        return {
            "desired_replicas": count(document, ["spec", "replicas"], path, missing=DEFAULT_REPLICAS),
            "replicas": status("replicas"),
            "updated_replicas": status("updatedReplicas"),
            "available_replicas": status("availableReplicas"),
            "current_revision": optional_text(document, ["status", "currentRevision"], path),
            "update_revision": optional_text(document, ["status", "updateRevision"], path),
            "strategy": _strategy(document, ["spec", "updateStrategy", "type"], path, _UPDATE_STRATEGIES),
            "partition": count(document, ["spec", "updateStrategy", "rollingUpdate", "partition"], path),
        }
    return {
        "desired_number_scheduled": status("desiredNumberScheduled"),
        "current_number_scheduled": status("currentNumberScheduled"),
        "updated_number_scheduled": status("updatedNumberScheduled"),
        "number_available": status("numberAvailable"),
        "number_misscheduled": status("numberMisscheduled"),
        "strategy": _strategy(document, ["spec", "updateStrategy", "type"], path, _UPDATE_STRATEGIES),
    }


_ROLLOUTS: Final[dict[str, type[DeploymentRollout | StatefulSetRollout | DaemonSetRollout]]] = {
    "deployment": DeploymentRollout,
    "stateful_set": StatefulSetRollout,
    "daemon_set": DaemonSetRollout,
}


def rollout_of(workload: WorkloadFile) -> dict[str, Any]:
    """The state of the workload's rollout as the object read shows it, in the contract's shape."""
    document, path = workload.tree, workload.path
    kind = workload_kind(workload)
    generation = required_count(document, ["metadata", "generation"], path)
    observed_generation = count(document, ["status", "observedGeneration"], path)
    counts = {
        "kind": kind,
        "resource_version": text(document, ["metadata", "resourceVersion"], path),
        "generation": generation,
        "observed_generation": observed_generation,
        **_counts(workload, kind),
    }
    # The contract's own test, run over the counts before the rollout is built with its two derived values.
    shape = _ROLLOUTS[kind].model_construct(**counts)
    complete = observed_generation >= generation and shape.complete_by_counts()
    return {**counts, "complete": complete, "expected_live_pods": shape.expected_live_pods_by_counts()}
