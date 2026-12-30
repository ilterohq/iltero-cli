"""The report's account of the checks the plan stage postponed until after the deployment.

Such a check is unknown at the plan stage, because it read a value the plan
knew only after the apply. Post-verify checks it again over the state after
the apply. This section puts the two together, one row per check, so a
reader sees where each one stands.
"""

from __future__ import annotations

from collections import Counter

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, StageRecord
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.fields import Status
from iltero_schemas.models.iac.postponed_checks import CheckKey, settles_a_postponed_check

from iltero.assurance.car.postponed import check_key, postponed_checks
from iltero.assurance.car.report.display import status_word
from iltero.assurance.car.report.model import Paragraph, Section, Table
from iltero.assurance.car.report.text import plain
from iltero.assurance.context.subjects import recorded_name
from iltero.assurance.run.explain import plural

# The combined statuses that decided nothing, or could not settle a value: the record counts them as undecided.
UNDECIDED_STATUSES: tuple[Status, ...] = ("unknown", "not_evaluated", "error")
QUESTION = "Which checks were postponed until after the deployment?"
INTRO = (
    "These checks read a value that is known only after the deployment, so the plan stage could not decide them. "
    "Post-verify checks each one again against the values in the state after the apply. The last column is the "
    "digest of the input post-verify was given, as the evidence list names it."
)
# What the table says of a postponed check that post-verify has not checked yet.
NOT_YET = "not checked yet"
# What the table names as the input of a check post-verify has not checked yet.
NONE_YET = "none yet"


def undecided_count(entry: StageRecord) -> int:
    """How many evaluations of a stage could not be decided, as the stage's counts say.

    A postponed check is decided after the deployment, and its own section says where it stands, so it is not counted.
    """
    counts = entry.coverage.status_counts
    return max(0, sum(counts[status] for status in UNDECIDED_STATUSES) - len(entry.postponed_checks or []))


def is_postponed(car: CAR, event: AssuranceEvent) -> bool:
    """Whether ``event`` is the plan-stage evaluation of a check the plan stage postponed."""
    return event.evaluation.stage is Stage.PLAN and check_key(event) in {check.key for check in postponed_checks(car)}


def settled_results(car: CAR) -> dict[CheckKey, AssuranceEvent]:
    """The post-verify evaluation that settled each postponed check, by the check's key."""
    return {check_key(event): event for event in car.events_if_listed if settles_a_postponed_check(event)}


def settled_sentence(car: CAR) -> str | None:
    """What post-verify found of the postponed checks, once it ran. ``None`` when nothing was postponed, or before.

    It gives the results only, so a check post-verify could not evaluate never reads as checked.
    """
    checks = postponed_checks(car)
    if not checks or Stage.POST_VERIFY not in car.stages:
        return None
    results = Counter(event.evaluation.status for event in settled_results(car).values())
    found = ", ".join(f"{count} {status_word(status, in_sentence=True)}" for status, count in sorted(results.items()))
    postponed = plural(len(checks), "check was", "checks were")
    return f"{postponed} postponed until after the deployment. At post-verify: {found}."


def postponed_section(car: CAR) -> Section | None:
    """One row per postponed check: what it checked, about which resource, and its result at post-verify."""
    checks = postponed_checks(car)
    if not checks:
        return None
    names = {event.subject.key: recorded_name(event.subject) for event in car.events_if_listed if event.subject.key}
    settled = settled_results(car)
    rows = []
    for check in checks:
        event = settled.get(check.key)
        rows.append(
            (
                f"{check.assertion.id}@{check.assertion.version}",
                names.get(check.subject_key) or check.subject_key,
                check.path,
                NOT_YET if event is None else status_word(event.evaluation.status),
                NONE_YET if event is None else event.provenance.input_digest or NONE_YET,
            )
        )
    table = Table(
        ("Assertion", "Resource", "Field it read", "At post-verify", "Input post-verify was given"),
        tuple(tuple(map(plain, row)) for row in rows),
        (True, True, True, False, True),
    )
    return Section(QUESTION, (Paragraph(INTRO), table))
