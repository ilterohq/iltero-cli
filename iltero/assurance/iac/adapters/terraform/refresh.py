"""Read a refresh-only plan, as ``terraform show -json`` writes one, into the resources that drifted.

After an apply, ``terraform plan -refresh-only`` reads every resource the
state holds back from the cloud and changes nothing. Its plan lists, under
``resource_drift``, each resource whose values changed or that is gone since
the state last recorded it, and carries the state it read back as
``prior_state``. This reader keeps each drifted resource's address and how it
differs, the time Terraform wrote into the plan, and the state's identities.
A resource that differs only by empty tags is kept apart (``empty_tags``).
No attribute value is kept, and the plan itself is never stored.

A plan that would change a resource is not a refresh-only plan and is
refused. So is a plan Terraform marks errored or incomplete, because its
reading is not whole. A plan with no change at all reads the same as a
refresh-only plan, and is accepted: both read every resource back.

Marker keys are the keys redaction writes to say a value was hidden. They are
allowed here, as in a state, because they can only appear inside a resource's
values, which this reader never takes.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Final

from iltero_schemas.models.common.fields import Timestamp
from iltero_schemas.models.common.size_limits import MAX_RESOURCES
from iltero_schemas.models.iac.drift_check import Difference
from pydantic import TypeAdapter, ValidationError

from iltero.assurance.adapters._io import load_json, mapping, usable_version
from iltero.assurance.iac.adapters.terraform.empty_tags import differs_only_by_empty_tags
from iltero.assurance.iac.adapters.terraform.name import TOOL_NAME
from iltero.assurance.iac.adapters.terraform.state import MAX_STATE_BYTES, SUPPORTED_FORMAT_MAJOR, state_of
from iltero.assurance.iac.readings import RefreshReading
from iltero.core.exceptions import InvalidInputError

# A refresh-only plan carries the state, the configuration and each drifted resource's values: a few times the state.
MAX_REFRESH_PLAN_BYTES: Final = 3 * MAX_STATE_BYTES
REQUIRED_KEYS: Final = ("format_version", "terraform_version", "timestamp", "prior_state")
# How Terraform's actions on a drifted resource say it differs: its values changed, or it is gone.
_DIFFERENCES: Final[dict[tuple[str, ...], Difference]] = {("update",): "changed", ("delete",): "deleted"}
# The one action a refresh-only plan may list for a resource it does not change.
_NO_OP: Final = ["no-op"]
_MANAGED: Final = "managed"
# A data source is read, not managed, so its drift is not a resource of the state.
_DATA: Final = "data"
_TIMESTAMP = TypeAdapter(Timestamp)


def load_refresh_plan(path: Path) -> RefreshReading:
    """Read a refresh-only plan; a file that is not one is an input error naming the file."""
    loaded = load_json(path, max_bytes=MAX_REFRESH_PLAN_BYTES, required_keys=REQUIRED_KEYS, markers_allowed=True)
    document = loaded.document
    version = document["format_version"]
    if not isinstance(version, str) or version.split(".")[0] != SUPPORTED_FORMAT_MAJOR:
        raise InvalidInputError(
            f"{path}: The plan format version is not supported. The CLI requires major version "
            f"{SUPPORTED_FORMAT_MAJOR}."
        )
    tool_version = document["terraform_version"]
    if not (isinstance(tool_version, str) and usable_version(tool_version)):
        raise InvalidInputError(f"{path}: The Terraform version is not plain text.")
    if "errored" not in document or "complete" not in document:
        raise InvalidInputError(f"{path}: This Terraform version does not say whether the reading is complete.")
    if document["errored"] is not False or document["complete"] is not True:
        raise InvalidInputError(f"{path}: Terraform says this reading failed or is incomplete.")
    for position, entry in enumerate(_list(document.get("resource_changes", []), f"{path}: resource_changes")):
        change = mapping(mapping(entry, f"{path}: resource_changes[{position}]").get("change"), f"{path}: change")
        if change.get("actions") != _NO_OP:
            raise InvalidInputError(f"{path}: This plan changes resources. Give a refresh-only plan.")
    differences, empty_tags_only = _differences(document.get("resource_drift", []), path)
    return RefreshReading(
        tool=TOOL_NAME,
        tool_version=tool_version,
        taken_at=_taken_at(document["timestamp"], path),
        differences=differences,
        empty_tags_only=empty_tags_only,
        state=state_of(mapping(document["prior_state"], f"{path}: prior_state"), f"{path}: prior_state", loaded.digest),
        source_digest=loaded.digest,
    )


def _taken_at(value: Any, path: Path) -> str:
    try:
        return _TIMESTAMP.validate_python(value)
    except ValidationError:
        raise InvalidInputError(f"{path}: The timestamp is not a time Terraform writes.") from None


def _differences(entries: Any, path: Path) -> tuple[tuple[tuple[str, Difference], ...], tuple[str, ...]]:
    """Each managed resource that drifted, and the address of each that differs only by empty tags, both sorted by
    address. A data source is read, not managed, so it is skipped."""
    found: dict[str, Difference] = {}
    empty_tags_only: set[str] = set()
    for position, entry in enumerate(_list(entries, f"{path}: resource_drift")):
        what = f"{path}: resource_drift[{position}]"
        drift = mapping(entry, what)
        if drift.get("mode") == _DATA:
            continue
        if drift.get("mode") != _MANAGED:
            raise InvalidInputError(f"{what}: The mode is not one Terraform writes.")
        address = drift.get("address")
        if not isinstance(address, str) or not address:
            raise InvalidInputError(f"{what}: The address is missing.")
        actions = mapping(drift.get("change"), f"{what}: change").get("actions")
        difference = _DIFFERENCES.get(tuple(actions) if isinstance(actions, list) else ())
        if difference is None:
            raise InvalidInputError(f"{what}: A refresh-only plan does not write these actions.")
        if address in found or address in empty_tags_only:
            raise InvalidInputError(f"{what}: This is a second drift entry for one address.")
        if len(found) + len(empty_tags_only) >= MAX_RESOURCES:
            raise InvalidInputError(f"{path}: The plan lists more than {MAX_RESOURCES} drifted resources.")
        if difference == "changed" and differs_only_by_empty_tags(drift):
            empty_tags_only.add(address)
        else:
            found[address] = difference
    return tuple(sorted(found.items())), tuple(sorted(empty_tags_only))


def _list(value: Any, what: str) -> list[Any]:
    if not isinstance(value, list):
        raise InvalidInputError(f"{what}: This value is not a list.")
    return value
