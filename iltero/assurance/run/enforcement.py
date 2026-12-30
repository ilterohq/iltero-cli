"""When a stage's enforcement mode lets a failed or undecided check pass the step.

A stage runs in one of two enforcement modes. In ``enforcing`` mode a failed or undecided check fails the step. In
``advisory`` mode the CLI may lower such a stage's code to 0, but only at the stages that happen before anything is
deployed. It never lowers it when a check the stage names as enforced in advisory mode ended any other way than
passed or not applicable. The CLI's exit code and the reports that work a stage's code out from its record both use
this one rule, so they always agree.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping
from types import MappingProxyType
from typing import Final

from iltero_schemas.change_types.common.activity import Activity
from iltero_schemas.models.common.advisory_mode_checks import ADVISORY_STAGES
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.fields import EnforcementMode

from iltero.core.exit_codes import DOWNGRADEABLE, ExitCode, downgrade

ENFORCING: EnforcementMode = "enforcing"
ADVISORY: EnforcementMode = "advisory"
# The codes a waiver may turn into 0, per stage. Only the plan and pre-deploy stages happen before anything is
# deployed, so only there may a failed or undecided check be waived. A stage not listed waives nothing.
WAIVABLE: Final[Mapping[Stage, frozenset[ExitCode]]] = MappingProxyType(
    {Stage.PLAN: DOWNGRADEABLE, Stage.PRE_DEPLOY: DOWNGRADEABLE}
)
# The results of such a check that let advisory mode waive the stage's other checks.
LET_ADVISORY_WAIVE: Final[frozenset[str]] = frozenset({"pass", "not_applicable"})


def checks_enforced_in_advisory_mode(
    activity: Activity, stage: Stage, served: Collection[str] | None
) -> list[str] | None:
    """The checks a stage of ``activity`` names as stopping it in advisory mode, sorted. At a stage before the
    deployment, they are the activity's fixed list together with the list the server served the run (``served``), so
    the list is never shorter than the fixed one, whatever the server sent. A local run has no served list. At a stage
    after the deployment, the answer is ``None``."""
    if stage not in ADVISORY_STAGES:
        return None
    return sorted(activity.enforced_in_advisory_mode | set(served or ()))


def waivable(stage: Stage) -> frozenset[ExitCode]:
    """The codes a waiver may turn into 0 at ``stage``. A stage the table does not list waives none."""
    return WAIVABLE.get(stage, frozenset())


def advisory_may_waive(results: Iterable[tuple[str, str]], enforced: Collection[str]) -> bool:
    """Whether advisory mode may waive a stage whose checks ended as ``results``, each an assertion id and a status.

    It may not when a check in ``enforced``, the checks the stage enforces in advisory mode, ended any other way than
    passed or not applicable, undecided included.
    """
    return not blocking_checks(results, enforced)


def blocking_checks(results: Iterable[tuple[str, str]], enforced: Collection[str]) -> list[str]:
    """The checks among ``results`` that keep advisory mode from waiving the stage, in id order. ``enforced`` holds the
    checks the stage enforces in advisory mode."""
    return sorted(
        {
            assertion_id
            for assertion_id, status in results
            if assertion_id in enforced and status not in LET_ADVISORY_WAIVE
        }
    )


def waived_code(
    stage: Stage,
    enforcement_mode: str,
    code: ExitCode,
    results: Iterable[tuple[str, str]],
    enforced: Collection[str],
) -> ExitCode:
    """The code a stage exits with, given its own ``code``, its enforcement mode, how its checks ended and the checks
    it enforces in advisory mode (``enforced``).

    Advisory mode lowers a code it may waive at ``stage`` to 0, unless a check it never waives blocks it. Every other
    code is kept.
    """
    if enforcement_mode == ADVISORY and advisory_may_waive(results, enforced):
        return downgrade(code, waivable(stage))
    return code
