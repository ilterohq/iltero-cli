"""What `record verify` says about the deployment: whether the checked plan was applied, and what the apply did.

The post-deploy stage runs one built-in check, the binding check: is the
plan that was applied the plan the plan stage checked? A record carries its
answer as one event. Verify reads that event and says what it found. It also
says, in one line, what the apply did to each change.

A record is not signed, so verify first makes sure the answer it reads is the
built-in check's own: exactly one binding event, at the post-deploy stage,
about the deployment of the record's unit. Anything else is a problem with
the record, never a line that reads like an answer.
"""

from __future__ import annotations

from collections import Counter
from typing import Literal

from iltero_schemas.assertions import APPLIED_PLAN_MATCHES_ID
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.event import AssuranceEvent, OpaEvaluator
from iltero_schemas.models.iac.deployment import Apply, ChangeOutcome
from iltero_schemas.models.iac.markers import ApplyLogIncomplete, OutcomeUnknown

from iltero.assurance.car.change import iac_change, not_shown_for
from iltero.assurance.context.subjects import recorded_name
from iltero.assurance.iac.tools import tool_named
from iltero.assurance.run.explain import plural

# Every answer keeps the same caveat: the pipeline supplied the files post-deploy read,
# and nothing observed the apply independently.
_CAVEAT = "by the files the pipeline supplied; nothing observed the apply independently"
BINDING_NOT_CHECKED = "NOT CHECKED — the record has no post-deploy stage yet"
BINDING_SAME = f"SAME PLAN — the applied plan is the checked plan, {_CAVEAT}"
# A local run that kept no saved plan file names each plan by the digest of its redacted copy, so the check
# compared only the values the record keeps.
BINDING_SAME_KEPT_VALUES = (
    "SAME PLAN IN EVERY VALUE THE RECORD KEEPS — the applied plan is the checked plan in every value the record "
    f"keeps, {_CAVEAT}. Hidden values, which include secrets, provider settings and the values given to "
    "variables, were not compared. Give --saved-plan at the plan and post-deploy stages to compare them too"
)
BINDING_OTHER = f"ANOTHER PLAN APPLIED — the applied plan is not the checked plan, {_CAVEAT}"
BINDING_UNDECIDED = (
    "NOT DECIDED — the check that compares the two plans {status} ({reason}). Whether the applied plan is the "
    "checked plan is unknown"
)
# How each status other than pass and fail reads in that line.
_UNDECIDED_WORDS = {
    "not_evaluated": "was not evaluated",
    "error": "ended in an error",
    "unknown": "could not decide",
    "not_applicable": "found nothing to check",
}
# What the binding check found: no post-deploy stage yet, the same plan, another plan, or no answer to trust.
BindingStatus = Literal["not_checked", "same", "other", "undecided"]
NO_DEPLOYMENT = "NONE — the record has no post-deploy stage yet"
# How each outcome of a change reads in the deployment line, in the order the line gives them.
_OUTCOME_WORDS = {
    "applied": "applied",
    "no_operation": "done without an operation",
    "errored": "failed",
    "not_attempted": "not attempted",
    "unknown": "unknown (the apply log lost messages)",
    "state_not_read": "unknown (the state after the apply was not read)",
}
# Said of an apply whose log ends with neither its counts nor an error.
LOG_CUT_SHORT = "the apply log was cut short, so it does not show whether the apply finished"
# What the deployment line adds when the state after the apply was not read.
STATE_NOT_READ_LINE = (
    "read from the apply log alone. The pipeline gave no state after the apply, so no "
    "outcome was checked against the state, and post-verify cannot run"
)


def _bindings(car: CAR) -> list[AssuranceEvent]:
    return [event for event in car.listed_events if event.assertion.id == APPLIED_PLAN_MATCHES_ID]


def _same_plan(car: CAR) -> bool | None:
    """Whether the record's own digests say the applied plan is the checked plan; ``None`` with no deployment."""
    change = iac_change(car)
    if change.deployment is None:
        return None
    applied = change.deployment.plan
    return (applied.digest, applied.artifact_digest) == (
        change.plan.digest,
        change.plan.artifact_digest,
    )


def binding_problems(car: CAR) -> list[tuple[str, str]]:
    """What is wrong with the record's binding check, as (where, what) pairs; empty when nothing is.

    The record is not signed, so the answer is also held to what the record
    says elsewhere: a pass must mean the two plans' digests agree, a fail
    that they differ, and either must come from the evaluator, not a scanner.
    A record of another activity than an IaC change has no plan binding check, so nothing is wrong with it here.
    """
    if not_shown_for(car) is not None:
        return []
    events = _bindings(car)
    if Stage.POST_DEPLOY not in car.stages:
        return [("events", "the record holds a binding check before the post-deploy stage")] if events else []
    about = recorded_name(events[0].subject) if len(events) == 1 else None
    if len(events) != 1 or events[0].evaluation.stage is not Stage.POST_DEPLOY or about != car.unit:
        where = "stages.post_deploy"
        return [(where, "this stage must carry exactly one binding check, about the deployment of the record's unit")]
    event = events[0]
    status = event.evaluation.status
    if status not in ("pass", "fail"):
        return []
    if not isinstance(event.provenance.evaluator, OpaEvaluator):
        return [(APPLIED_PLAN_MATCHES_ID, "the binding answer must come from the evaluator")]
    if (status == "pass") != _same_plan(car):
        return [(APPLIED_PLAN_MATCHES_ID, f"the check says {status}, but the record's own plan digests say otherwise")]
    return []


def _trusted(car: CAR) -> AssuranceEvent | None:
    """The one binding answer the record backs, or ``None`` when it backs none."""
    events = _bindings(car)
    return events[0] if len(events) == 1 and not binding_problems(car) else None


def binding_status(car: CAR) -> BindingStatus:
    """What the binding check found, in one word. An answer the record cannot back reads as ``undecided``."""
    if Stage.POST_DEPLOY not in car.stages:
        return "not_checked"
    event = _trusted(car)
    status = None if event is None else event.evaluation.status
    return "same" if status == "pass" else "other" if status == "fail" else "undecided"


def compared_kept_values_only(car: CAR) -> bool:
    """Whether the binding check compared only the values the record keeps: in a local run, with no
    saved plan file, each plan's digest is of its redacted copy, so a hidden value takes no part."""
    plan = iac_change(car).plan
    return car.run.opened_by == "local" and plan.artifact_digest_source == "not_provided"


# How the binding line reads for each answer but an undecided one.
_BINDING_LINES = {"not_checked": BINDING_NOT_CHECKED, "same": BINDING_SAME, "other": BINDING_OTHER}


def plan_binding(car: CAR) -> str:
    """What the binding check found. An answer the record cannot back reads as not decided."""
    not_shown = not_shown_for(car)
    if not_shown is not None:
        return not_shown
    found = binding_status(car)
    if found == "same" and compared_kept_values_only(car):
        return BINDING_SAME_KEPT_VALUES
    if found != "undecided":
        return _BINDING_LINES[found]
    event = _trusted(car)
    if event is None:
        return BINDING_UNDECIDED.format(status="does not agree with the record", reason="the list of problems says why")
    evaluation = event.evaluation
    words = _UNDECIDED_WORDS.get(evaluation.status, f"ended {evaluation.status}")
    reason = (evaluation.status_reason or "no reason given").replace("_", " ")
    return BINDING_UNDECIDED.format(status=words, reason=reason)


def _outcome_word(outcome: ChangeOutcome | OutcomeUnknown) -> str:
    """The key of ``outcome`` in the line's words: its own name, or why it is unknown."""
    if isinstance(outcome, str):
        return outcome
    return "unknown" if isinstance(outcome, ApplyLogIncomplete) else "state_not_read"


def counted_outcomes(outcomes: list[ChangeOutcome | OutcomeUnknown], one: str, many: str) -> str:
    counted = Counter(_outcome_word(outcome) for outcome in outcomes)
    parts = [f"{counted[outcome]} {words}" for outcome, words in _OUTCOME_WORDS.items() if counted[outcome]]
    what = plural(len(outcomes), one, many)
    return f"{what}: {', '.join(parts)}" if parts else what


def deposed_deletes(car: CAR) -> str | None:
    """How the deletes of old copies a replacement set aside (deposed objects) went; ``None`` when there are none."""
    deployment = iac_change(car).deployment
    if deployment is None:
        return None
    apply = deployment.apply
    deposed = [outcome for _, outcome in tool_named(apply.source.tool).set_aside_deletes(apply)]
    return counted_outcomes(deposed, "deposed object", "deposed objects") if deposed else None


def not_shown_to_finish(apply: Apply) -> str | None:
    """Why the apply log does not show that the apply finished; ``None`` when it does.

    The log reports errors, or it was cut short. The changes' outcomes alone can hide both, because an error can belong
    to no change, such as one in an output.
    """
    tool = tool_named(apply.source.tool)
    errors = tool.errors_reported(apply)
    if errors:
        return f"the apply failed: the apply log reports {plural(errors, 'error', 'errors')}"
    return LOG_CUT_SHORT if tool.log_cut_short(apply) else None


def deployment_line(car: CAR) -> str:
    """Whether the apply failed, how many changes it made, and what happened to them.

    The deletes of old copies a replacement set aside (deposed objects) are
    counted apart, so the first count stays one per resource.
    """
    not_shown = not_shown_for(car)
    if not_shown is not None:
        return not_shown
    recorded_change = iac_change(car)
    if recorded_change.deployment is None:
        return NO_DEPLOYMENT
    apply = recorded_change.deployment.apply
    line = counted_outcomes([change.outcome for change in apply.changes], "change", "changes")
    deposed = deposed_deletes(car)
    if deposed is not None:
        line = f"{line}; {deposed}"
    unfinished = not_shown_to_finish(apply)
    if unfinished is not None:
        line = f"{line}; {unfinished}"
    return line if apply.state_read else f"{line}; {STATE_NOT_READ_LINE}"
