"""Which pinned scanners to install for a stage of a change type, from the registry of where the CLI runs them."""

from __future__ import annotations

from iltero_schemas.change_types import CHANGE_TYPES, Activity, ChangeTypeName
from iltero_schemas.models.common.assertion import Stage, stage_name

from iltero.assurance.scanners.pinned import PINNED_SCANNERS
from iltero.assurance.scanners.run_stages import WORD_OF, runs_pinned_scanners
from iltero.core.exceptions import UsageError


def scanners_to_install(activity: Activity, stage: Stage) -> tuple[str, ...]:
    """The pinned scanners the CLI runs at ``stage`` of ``activity``: those the contract allows the activity and the
    scanner pin holds, sorted. Empty when the CLI runs none there."""
    if not runs_pinned_scanners(activity, stage):
        return ()
    return tuple(sorted(activity.scanner_tools & PINNED_SCANNERS.keys()))


def scanners_at(change_type: ChangeTypeName, stage: Stage) -> tuple[str, ...]:
    """The pinned scanners the CLI runs at ``stage`` of ``change_type``, sorted: those of every activity of the change
    type that has the stage. Empty when the CLI runs none there. A stage no activity of the change type has is a usage
    error (exit 2)."""
    activities = [a for a in CHANGE_TYPES[change_type].activities if stage in a.stages]
    if not activities:
        raise UsageError(f"A change of type {WORD_OF[change_type]} has no {stage_name(stage).lower()} stage.")
    return tuple(sorted({tool for a in activities for tool in scanners_to_install(a, stage)}))


__all__ = ["scanners_at", "scanners_to_install"]
