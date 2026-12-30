"""The coverage of a runtime check run on a developer's machine: what its verdict is read against.

``unit_coverage`` counts one subject for the unit, and a runtime stage counts the resources of its reading instead.
The counts of the assertions, the statuses and the gaps in what ran are the ones every stage shares (``counted``). A
local run resolves no resource to a unit, so it counts none in scope. That zero means no resource was tied to the
unit. It does not mean the reading named none.

A local run lists no gap for the missing applied identities document. The contract asks for that gap only in a run the
server opened. The evaluations that could not be made already show as ``subject_unresolved``.
"""

from __future__ import annotations

from typing import Any

from iltero_schemas.change_types.common.activity import Activity
from iltero_schemas.models.common.assertion import Stage, TargetKind
from iltero_schemas.models.common.stages import scope_counted_from

from iltero.assurance.car.coverage import NO_SCANNER_REQUIREMENTS, counted, in_order
from iltero.assurance.evaluation.compile import CompiledSet
from iltero.assurance.evaluation.runner import StageRun
from iltero.assurance.run.origin import AssertionsOrigin
from iltero.core.exceptions import EvaluatorError


def local_runtime_coverage(
    activity: Activity, reading_digest: str, compiled: CompiledSet, run: StageRun, origin: AssertionsOrigin
) -> dict[str, Any]:
    """The coverage block of a runtime stage in a run the tool opened.

    ``reading_digest`` names the kept reading the stage counts its resources from. The gaps are in the order the
    contract fixes. No exception covers a runtime result, so none is passed on.
    """
    fields, gaps, evaluated = counted(
        compiled, run, origin, scanner_requirements=NO_SCANNER_REQUIREMENTS, excepted_failures=()
    )
    scope = scope_counted_from(activity, Stage.RUNTIME, {TargetKind(each.target.kind) for each in compiled.assertions})
    if scope is None:
        raise EvaluatorError(
            f"The installed iltero-schemas package defines no way to count the subjects of the runtime stage of "
            f"{activity.name}."
        )
    return {
        "subjects_in_scope": {
            "value": 0,
            "counted_from": scope,
            "source_digest": reading_digest,
            "removed_by_plan": 0,
            "excluded": [],
        },
        "subjects_evaluated": evaluated,
        **fields,
        "gaps": in_order(gaps),
    }
