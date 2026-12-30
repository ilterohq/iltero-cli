"""The fields of a Kubernetes object the reading uses. Every other field is hidden in the copy the record keeps.

A Kubernetes object holds much more than the reading needs, and some of it
can be secret: a container's environment values and arguments, annotations
other tools write, messages a container leaves when it stops. The record keeps
only what the reading reads: each object's identity and owners, each
container's name and image, the image each container runs, and the counts of
the rollout. A reader of the record can still take the same reading from the
copy it keeps.
"""

from __future__ import annotations

from typing import Any, Final

from iltero_schemas.redaction.common.marks import Mark
from iltero_schemas.redaction.common.paths import TreePath

# A field kept as it is, with everything under it.
_WHOLE: Final = True
# The key that stands for every item of a list.
_EVERY: Final = "*"

_CONTAINER: Final = {"name": _WHOLE, "image": _WHOLE, "restartPolicy": _WHOLE}
_CONTAINER_STATUS: Final = {"name": _WHOLE, "image": _WHOLE, "imageID": _WHOLE}
_OWNER: Final = {"apiVersion": _WHOLE, "kind": _WHOLE, "name": _WHOLE, "uid": _WHOLE, "controller": _WHOLE}
_METADATA: Final = {
    **dict.fromkeys(
        ("name", "namespace", "uid", "resourceVersion", "generation", "deletionTimestamp", "labels"), _WHOLE
    ),
    "ownerReferences": {_EVERY: _OWNER},
    # A list's paging fields: a list that is one page of a longer one is refused.
    "continue": _WHOLE,
    "remainingItemCount": _WHOLE,
}
_POD_SPEC: Final = {
    "containers": {_EVERY: _CONTAINER},
    "initContainers": {_EVERY: _CONTAINER},
    "ephemeralContainers": {_EVERY: _CONTAINER},
}
_SPEC: Final = {
    "replicas": _WHOLE,
    "paused": _WHOLE,
    "strategy": {"type": _WHOLE},
    "updateStrategy": {"type": _WHOLE, "rollingUpdate": {"partition": _WHOLE}},
    "template": {"spec": _POD_SPEC},
    **_POD_SPEC,
}
_STATUS: Final = {
    **dict.fromkeys(
        (
            "observedGeneration",
            "replicas",
            "updatedReplicas",
            "availableReplicas",
            "currentRevision",
            "updateRevision",
            "desiredNumberScheduled",
            "currentNumberScheduled",
            "updatedNumberScheduled",
            "numberAvailable",
            "numberMisscheduled",
            "phase",
        ),
        _WHOLE,
    ),
    "containerStatuses": {_EVERY: _CONTAINER_STATUS},
    "initContainerStatuses": {_EVERY: _CONTAINER_STATUS},
    "ephemeralContainerStatuses": {_EVERY: _CONTAINER_STATUS},
}
# An object: a workload, a pod, a ReplicaSet, or a list of them.
_OBJECT: dict[str, Any] = {
    "apiVersion": _WHOLE,
    "kind": _WHOLE,
    "metadata": _METADATA,
    "spec": _SPEC,
    "status": _STATUS,
}
_OBJECT["items"] = {_EVERY: _OBJECT}


def field_not_read(value: Any, kept: Any = None, path: TreePath = ()) -> list[Mark]:
    """A mark on each field of ``value``, which sits at ``path``, that the reading does not use."""
    shape = _OBJECT if kept is None else kept
    if shape is _WHOLE:
        return []
    found: list[Mark] = []
    if isinstance(value, dict) and isinstance(shape, dict):
        for key, child in value.items():
            inner = shape.get(key)
            if inner is None:
                found.append(Mark((*path, key), "field_not_read", declared_sensitive=False))
            else:
                found.extend(field_not_read(child, inner, (*path, key)))
    elif isinstance(value, list) and isinstance(shape, dict) and _EVERY in shape:
        for index, child in enumerate(value):
            found.extend(field_not_read(child, shape[_EVERY], (*path, index)))
    return found


def environment_values(value: Any) -> set[str]:
    """Every container environment value in ``value``, so that a copy of one is hidden wherever it appears."""
    found: set[str] = set()
    if isinstance(value, dict):
        for key, child in value.items():
            if key == "env" and isinstance(child, list):
                found.update(
                    variable["value"]
                    for variable in child
                    if isinstance(variable, dict) and isinstance(variable.get("value"), str)
                )
            else:
                found |= environment_values(child)
    elif isinstance(value, list):
        for child in value:
            found |= environment_values(child)
    return found
