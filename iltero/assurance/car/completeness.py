"""What `record verify` says about a record's scope and its result.

A record says which stages of the lifecycle it expects, and which it leaves
out and why: left out by the project on purpose (named with the project file
that says so), left out by the environment's policy, or not supported by the
IaC tool. In a local run, a stage that needs parts only the
server supplies is also left out. Complete means every expected
stage ran. It never means the checks passed: that is the verdict. And it
never means the change was approved: that is the authorization line.

The pre-deploy stage is the approval gate before the apply. It reads
approvals only from the server that opened the run, and its record lists the
approvals its checks read. When no check read a reply from a server, or the
server could not serve approvals, the record keeps the unknown marker instead
of a list. The authorization line names each listed approval, says what it
approved, and says the record is not signed. Without one, it says "not
evidenced", says whether the server reported no approval or the record keeps
the unknown marker, and says where to look instead.
"""

from __future__ import annotations

from collections.abc import Mapping

from iltero_schemas.change_types import ACTIVITIES
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, OutOfScope
from iltero_schemas.models.common.evidence_status import EvidenceStatus
from iltero_schemas.models.common.server_held_parts import Approval, ApprovalMethod
from iltero_schemas.models.common.unknown_markers import NotReadByTheStage, NotSuppliedByTheServer

from iltero.assurance.car.accounts import account_words
from iltero.assurance.car.report.display import verdict_reason, verdict_word
from iltero.assurance.car.report.words import CHECK_ENDED, LEFT_OUT_BECAUSE
from iltero.assurance.run.explain import change_words, plural, stage_word
from iltero.core.exceptions import IntegrityError

# Where to look for an approval the record does not evidence.
_WHERE_TO_LOOK = "for the approval in the pull request review or the change ticket"
_LOOK_ELSEWHERE = f"Look {_WHERE_TO_LOOK}"
# What the authorization line says for a record whose kind of work has no approval stage, such as an image build.
NO_APPROVAL_STAGE = "NOT APPLICABLE — a record about {change} has no approval stage"
# The authorization line of a record that leaves the pre-deploy approval gate out of scope. ``{why}`` is the reason the
# record gives, in words.
AUTHORIZATION_OUT_OF_SCOPE = (
    "NOT EVIDENCED — the pre-deploy approval gate is out of scope because {why}; look " + _WHERE_TO_LOOK
)
AUTHORIZATION_PENDING = (
    f"NOT EVIDENCED — the pre-deploy approval gate is in scope and the record holds no run of it. {_LOOK_ELSEWHERE}"
)
AUTHORIZATION_NO_APPROVAL = f"NOT EVIDENCED — the server reported no approval for this change. {_LOOK_ELSEWHERE}"
AUTHORIZATION_APPROVALS_UNKNOWN = (
    "NOT EVIDENCED — the record says the approvals are unknown, so it cannot say whether the "
    "change was approved. Either no pre-deploy check read a reply from a server, or the server could not supply "
    f"the approvals. {_LOOK_ELSEWHERE}"
)
AUTHORIZATION_APPROVALS_NOT_READ = (
    f"NOT EVIDENCED — no pre-deploy check read the approvals, so the record keeps none. {_LOOK_ELSEWHERE}"
)
_ABOUT = "This says which stages ran, not whether their assertions passed"
LISTED = "LISTED, NOT SIGNED — "


def missing_stages(car: CAR) -> list[str]:
    """The expected stages this record has nothing for, in the order the record expects them."""
    return [stage.value for stage in car.expected_stages if stage not in car.stages]


def completeness(car: CAR) -> str:
    """Whether every expected stage ran; which stages ran is a different question from whether they passed."""
    pending = missing_stages(car)
    said = (
        f"STAGES MISSING — the record holds no run of these expected stages: {', '.join(pending)}"
        if pending
        else "ALL STAGES REPORTED — every stage in scope ran"
    )
    return f"{said}. {_ABOUT}"


def gap_causes(status: EvidenceStatus) -> list[str]:
    """Every reason the evidence has gaps, in words, the leading one first. Each names its stage when it has one."""
    return [
        f"at the {stage_word(gap.stage.value)} stage, {gap.detail}" if gap.stage is not None else gap.detail
        for gap in status.reasons
    ]


def scope(car: CAR) -> str:
    """The stages in scope, and each stage left out with why."""
    in_scope = ", ".join(stage.value for stage in car.expected_stages)
    parts = [f"in scope: {in_scope}"]
    for item in car.out_of_scope:
        if item.declared_in is not None:
            short = item.declared_in.digest.removeprefix("sha256:")[:12]
            parts.append(f"{item.stage.value} left out by the project ({item.declared_in.path} sha256:{short}…)")
        else:
            parts.append(f"{item.stage.value} left out: {LEFT_OUT_BECAUSE[item.reason]}")
    return "; ".join(parts)


# What the CLI says when a record leaves a stage out of scope without naming why.
NO_REASON_NAMED = "the record names no reason"


def left_out_entry(car: CAR, stage: Stage) -> OutOfScope | None:
    """The record's entry that leaves ``stage`` out of scope, or ``None`` when the record names none."""
    return next((item for item in car.out_of_scope if item.stage is stage), None)


def left_out_because(car: CAR, stage: Stage) -> str:
    """Why the record leaves ``stage`` out of scope, in words."""
    left_out = left_out_entry(car, stage)
    return NO_REASON_NAMED if left_out is None else LEFT_OUT_BECAUSE[left_out.reason]


def check_record_of_run(car: CAR, run_id: str) -> None:
    """Raise unless the record belongs to the run ``run_id``."""
    if car.run.id != run_id:
        raise IntegrityError(f"The record belongs to run {car.run.id}, not to run {run_id}.")


def stage_in_scope(car: CAR, stage: Stage) -> tuple[bool, str]:
    """Whether the record expects ``stage``, and a sentence that says so for a person, with the run it belongs to.

    A stage the record does not expect is out of scope. The sentence then says why, in the record's own words.
    """
    where = f"for unit {car.unit} (run {car.run.id})"
    if stage in car.expected_stages:
        return True, f"The {stage_word(stage.value)} stage is in scope {where}."
    left_out = left_out_entry(car, stage)
    if left_out is not None and left_out.declared_in is not None:
        why = f"left out by the project ({left_out.declared_in.path})"
    else:
        why = left_out_because(car, stage)
    return False, f"The {stage_word(stage.value)} stage is out of scope {where}: {why}."


def verdict(car: CAR) -> str:
    """The record's verdict, with how many checks ended each way."""
    counts = car.coverage.status_counts
    ended = ", ".join(f"{number} {CHECK_ENDED[status]}" for status, number in counts.items() if number)
    checks = plural(car.coverage.evaluations, "check", "checks")
    why = car.verdict.reason
    reason = "" if why is None else f" ({verdict_reason(car.verdict.value, why)})"
    return f"{verdict_word(car.verdict.value).upper()}{reason}. {checks}: {ended or 'none'}"


def authorization(car: CAR) -> str:
    """What the record says about the change's approval: each approval its pre-deploy checks read, or where to look."""
    activity = car.change.activity
    if Stage.PRE_DEPLOY not in ACTIVITIES[activity].stages:
        return NO_APPROVAL_STAGE.format(change=change_words(activity))
    if Stage.PRE_DEPLOY not in car.expected_stages:
        return AUTHORIZATION_OUT_OF_SCOPE.format(why=left_out_because(car, Stage.PRE_DEPLOY))
    if Stage.PRE_DEPLOY not in car.stages:
        return AUTHORIZATION_PENDING
    stage = car.stages[Stage.PRE_DEPLOY]
    if isinstance(stage.approvals, NotReadByTheStage):
        return AUTHORIZATION_APPROVALS_NOT_READ
    if isinstance(stage.approvals, NotSuppliedByTheServer):
        return AUTHORIZATION_APPROVALS_UNKNOWN
    if stage.listed_approvals:
        first, *others = (_approval(approval) for approval in stage.listed_approvals)
        return LISTED + ". ".join([first, *(each[:1].upper() + each[1:] for each in others)])
    return AUTHORIZATION_NO_APPROVAL


# How an approval was obtained, in words.
METHODS: Mapping[ApprovalMethod, str] = {
    "ci_deployment_review": "through the CI system's deployment review, which verifies no role",
    "iltero_review": "through a review in Iltero",
}


def _approval(approval: Approval) -> str:
    """One approval as the server reported it: who gave it, how, what it approved, and any policy that permitted a
    self-approval or an approval by an author of the change."""
    actor = approval.actor
    who = f"the server reported approval '{approval.id}' by {account_words(actor)}"
    subject = approval.subject
    if subject.kind == "change":
        what = f"approving change {subject.digest}"
    else:
        what = f"approving run {subject.id}, which does not approve the content of its plan"
    return f"{who} {METHODS[approval.method]}, {what}{_independence_and_authorship(approval)}"


def _independence_and_authorship(approval: Approval) -> str:
    """What the server said of whether the approver also started the run or its attempt, and of whether the approver
    is an author of the change. When it could tell neither, one clause says so."""
    if approval.independence == "could_not_tell" and approval.authorship == "could_not_tell":
        return (
            ", and the server could not tell whether the approver also started the run or this attempt of it, "
            "or is an author of the change"
        )
    return f"{_independence(approval)}{_authorship(approval)}"


def _independence(approval: Approval) -> str:
    """What the server said of whether the approver also started the run or its attempt, if not that they differ."""
    if approval.independence == "self_permitted_by_policy":
        return f", a self-approval permitted by policy version {approval.policy_version}"
    if approval.independence == "could_not_tell":
        return ", and the server could not tell whether the approver also started the run or this attempt of it"
    return ""


def _authorship(approval: Approval) -> str:
    """What the server said of whether the approver is an author of the change. It says nothing for an approver it
    found is not an author."""
    if approval.authorship == "author_permitted_by_policy":
        return f", an approval by an author of the change, permitted by policy version {approval.policy_version}"
    if approval.authorship == "could_not_tell":
        return ", and the server could not tell whether the approver is an author of the change"
    return ""
