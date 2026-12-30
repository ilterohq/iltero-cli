"""What the checked plan changes, read back from the plan the record keeps.

The plan stage keeps the redacted plan, named by its digest. The report reads
that file, holds it to the digest the record gives it, and lists each
resource the plan changes with its planned action. It is the same table of
contents the checks were given, so the list names the plan the record says
it checked. A kept plan that gives a managed resource an action the
contract does not define is not listed.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, get_args

from iltero_schemas.canonical import digest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.fields import Action

from iltero.assurance.adapters._io import parse_json
from iltero.assurance.artifacts.writer import artifact_name
from iltero.assurance.car.change import iac_change
from iltero.assurance.car.kept_files import record_kept_files
from iltero.assurance.car.loaded_record import Record, read_cited
from iltero.assurance.iac.context.plan import PlanEntry, index_plan, recorded_named_types, redacted_plan_ref
from iltero.assurance.iac.run.retained import RetainedPlan, kept_plan, record_tool
from iltero.core.exceptions import IntegrityError, InvalidInputError

ACTIONS = frozenset(get_args(Action))


@dataclass(frozen=True)
class PlannedChanges:
    """The resources the plan changes, how many it leaves as they are, and the record's file that holds the plan."""

    changed: tuple[PlanEntry, ...]
    unchanged: int
    path: str


def _indexable(tree: dict[str, Any]) -> bool:
    """Whether every resource has the address and the action the table of contents is read by."""
    resources = tree.get("resources")
    return isinstance(resources, list) and all(
        isinstance(resource, dict) and "address" in resource and "action" in resource for resource in resources
    )


def _kept(record: Record) -> tuple[RetainedPlan, str] | None:
    """The plan the record checked and its path, as its plan stage kept it. ``None`` when it cannot be read."""
    name = artifact_name(iac_change(record.car).plan.context_digest)
    ref = next((ref for ref in record.car.evidence_refs if ref.path.rsplit("/", 1)[-1] == name), None)
    data = None if ref is None else read_cited(record, ref.path)
    if ref is None or data is None or digest(data) != ref.digest:
        return None
    try:
        tree = parse_json(data, ref.path, markers_allowed=True)
        if not isinstance(tree, dict) or not _indexable(tree):
            return None
        redacted = _redacted_plan(record)
        if redacted is None:
            return None
        return kept_plan(tree, record.car, ref.path, redacted), ref.path
    except (InvalidInputError, IntegrityError):
        return None


def _redacted_plan(record: Record) -> Any:
    """The tool's own plan, redacted, as the plan stage kept it. ``None`` when it cannot be read."""
    ref = redacted_plan_ref(record.car, record_tool(record.car).plan_collector)
    data = None if ref is None else read_cited(record, ref.path)
    if ref is None or data is None or digest(data) != ref.digest:
        return None
    return parse_json(data, ref.path, markers_allowed=True)


def planned_changes(record: Record) -> PlannedChanges | None:
    """What the plan changes. ``None`` when the kept plan cannot be read; verification says why."""
    kept = _kept(record)
    if kept is None:
        return None
    plan, path = kept
    try:
        named_types = recorded_named_types(record.car, Stage.PLAN, record_kept_files(record), plan.iac_tool.name)
        index = index_plan(plan, named_types)
    except IntegrityError:
        return None
    # A data source is read, not managed, and is not indexed, so its action is not checked here.
    if not all(isinstance(entry.id, str) and entry.action in ACTIONS for entry in index.entries):
        return None
    changed = tuple(index.changed)
    return PlannedChanges(changed, len(index.entries) - len(changed), path)
