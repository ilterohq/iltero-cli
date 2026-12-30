"""What a record did not re-check, and the exit code that takes it into account.

A code-scanning service treats each upload as the full list of a category's
open findings. It closes every earlier alert that the upload no longer
lists, and shows it as fixed. A record lists no finding for a check that
never ran on a resource, so that check's earlier alert closes too. The SARIF
report therefore lists each reason the record did not re-check everything as
an error of its own. That error stays open until the reason is gone, so the
category is never clean while the record is partial, and a reader is told
that the alerts it closes may not be fixed.

The same list decides the exit code that ``record report --exit-with-record``
uses. So a step that fails on that code and the results the service shows
cannot disagree.
"""

from __future__ import annotations

from dataclasses import dataclass

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, StageRecord
from iltero_schemas.models.common.coverage import every_required_check_made
from iltero_schemas.models.common.evidence_status import PLAN_REASON, REQUIRED_CHECKS_REASON, STATE_REASON

from iltero.assurance.car.exit_code import stage_exit_code
from iltero.assurance.car.record_evaluations import stage_results
from iltero.assurance.car.report.words import DESCRIPTIVE_GAPS, gap_sentence, stage_name
from iltero.assurance.run.enforcement import waived_code
from iltero.assurance.run.explain import sentence
from iltero.core.exit_codes import ExitCode, highest

# The rule id of each reason. A rule id written this way can never be an assertion's id.
COVERAGE_GAP = "iltero/coverage-gap"
STAGE_EVIDENCE_HAS_GAPS = "iltero/stage-evidence-has-gaps"
COVERAGE_GAPS_NAMED = "iltero/coverage-gaps-named"
STAGE_MISSING = "iltero/stage-missing"
# The title of each reason's rule.
TITLES = {
    COVERAGE_GAP: "The stage did not run every required check",
    STAGE_EVIDENCE_HAS_GAPS: "The stage's evidence has gaps",
    COVERAGE_GAPS_NAMED: "The record names gaps in its coverage",
    STAGE_MISSING: "An expected stage did not run",
}
# The evidence-status reasons that say why a stage did not run every required check.
_NOT_MADE = frozenset({REQUIRED_CHECKS_REASON, STATE_REASON})
# The evidence-status reasons another rule already names.
_NAMED_ELSEWHERE = _NOT_MADE | {PLAN_REASON}
_NOT_FIXED = "So the record does not re-check everything, and an alert that this upload closes may not be fixed."


@dataclass(frozen=True)
class NotRechecked:
    """One reason a record did not re-check everything, at one stage, said in plain sentences.

    ``listed_at`` is the stage whose results list it. That is the stage itself when it ran, and otherwise the first
    later stage that ran.
    """

    rule_id: str
    stage: Stage
    message: str
    listed_at: Stage


def _has_gaps(entry: StageRecord, name: str) -> str | None:
    """Every reason the stage's evidence has gaps that no other rule names, in sentences, or None when there is none."""
    others = [gap.detail for gap in entry.evidence_status.reasons if gap.reason not in _NAMED_ELSEWHERE]
    if not others:
        return None
    reasons = " ".join(sentence(detail) for detail in others)
    return f"The evidence of the {name} stage has gaps. {reasons} {_NOT_FIXED}"


def _not_made(entry: StageRecord) -> str:
    """Why the stage did not run every required check, in sentences: the details its evidence status gives."""
    details = [gap.detail for gap in entry.evidence_status.reasons if gap.reason in _NOT_MADE]
    return " ".join(sentence(detail) for detail in details)


def _stage_reasons(stage: Stage, entry: StageRecord) -> list[NotRechecked]:
    name = stage_name(stage).lower()
    found: list[NotRechecked] = []
    if not every_required_check_made(entry.coverage):
        message = f"The {name} stage did not run every required check. {_not_made(entry)} {_NOT_FIXED}"
        found.append(NotRechecked(COVERAGE_GAP, stage, message, stage))
    # A plan that does not say it is complete is already named below, as one of the stage's gaps. A required check
    # not made, or a state not read, is already named above.
    if (has_gaps := _has_gaps(entry, name)) is not None:
        found.append(NotRechecked(STAGE_EVIDENCE_HAS_GAPS, stage, has_gaps, stage))
    shrinking = [gap for gap in entry.coverage.gaps if gap.kind not in DESCRIPTIVE_GAPS]
    if shrinking or entry.coverage.sampled:
        named = [gap_sentence(gap) for gap in shrinking]
        if entry.coverage.sampled:
            named.append("Only a sample of the resources was checked.")
        message = f"At the {name} stage, the record names gaps in what it checked. {' '.join(named)} {_NOT_FIXED}"
        found.append(NotRechecked(COVERAGE_GAPS_NAMED, stage, message, stage))
    return found


def _skipped(car: CAR) -> list[NotRechecked]:
    """The expected stages that did not run although a later stage did.

    A stage that has not run yet, with no later stage recorded, is the normal
    state of a record in the middle of a pipeline. It is not listed.
    """
    lifecycle = list(Stage)
    found: list[NotRechecked] = []
    for stage in car.expected_stages:
        later = [other for other in lifecycle[lifecycle.index(stage) + 1 :] if other in car.stages]
        if stage not in car.stages and later:
            message = (
                f"The record has no {stage_name(stage).lower()} stage, although a later stage is recorded. "
                "The checks of that stage did not run. Its earlier alerts stay open, and the record does not show "
                "that its gate was passed."
            )
            found.append(NotRechecked(STAGE_MISSING, Stage(stage), message, later[0]))
    return found


def not_rechecked(car: CAR) -> tuple[NotRechecked, ...]:
    """Every reason the record did not re-check everything, in the order of the stages."""
    found = _skipped(car)
    for stage in Stage:
        entry = car.stages.get(stage)
        if entry is not None:
            found.extend(_stage_reasons(stage, entry))
    order = list(Stage)
    return tuple(sorted(found, key=lambda reason: order.index(reason.stage)))


def stage_code(car: CAR, stage: Stage) -> ExitCode:
    """The code the stage's own run exited with: its verdict, waived only where its enforcement mode allows.

    Advisory mode waives nothing when a check the stage names as enforced in advisory mode did not pass or apply.
    """
    entry = car.stages[stage]
    code = stage_exit_code(entry.coverage)
    results = stage_results(car, stage)
    return waived_code(stage, entry.enforcement_mode, code, results, entry.checks_enforced_in_advisory_mode or ())


def record_exit_code(verified: ExitCode, car: CAR) -> ExitCode:
    """The verification's code, the record's own and the coverage gap code, whichever wins by precedence.

    The record's own code is the one each of its stages exited with. The coverage gap code takes part only when
    the record did not re-check everything.
    """
    codes = [verified, *(stage_code(car, stage) for stage in car.stages)]
    if not_rechecked(car):
        codes.append(ExitCode.COVERAGE_GAP)
    return highest(codes)
