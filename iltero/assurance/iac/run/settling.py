"""The post-verify stage checks again each check the plan stage postponed.

A postponed check read a value the plan knew only after the apply. The
post-verify stage evaluates the same assertion for the same resource again,
this time over the values the state after the apply holds for it. The
record never keeps that state, because it holds every value of every
resource. So the pipeline gives post-verify the same state file it gave
post-deploy (``--state``). The CLI checks that the state's digest, and the
version of the tool that wrote it, are the ones post-deploy recorded. In a run
the server opened the digest is keyed with the run's key. In a local run
it is the digest of the state as the record's redaction policy leaves it.
The values these checks read are redacted first, and the stage reports what
was hidden.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from iltero_schemas.change_types.common.activity import Activity
from iltero_schemas.models.common.assertion import Stage, TargetKind
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.iac.deployment import Deployment, StateSource
from iltero_schemas.models.iac.postponed_checks import PostponedCheck
from iltero_schemas.redaction.common.policy import RedactionPolicy

from iltero.assurance.car.postponed import postponed_checks
from iltero.assurance.context.builder import PlanEnvelope, RedactedContext
from iltero.assurance.context.subjects import resource_identity, subject_ref
from iltero.assurance.evaluation.compile import CompiledAssertion, CompiledSet
from iltero.assurance.evaluation.runner import Settling
from iltero.assurance.iac.context.settling import redacted_values, settling_context
from iltero.assurance.iac.readings import StateDigest, StateReading
from iltero.assurance.iac.state_digest import state_digest
from iltero.assurance.iac.tool import IacTool
from iltero.assurance.run.digest_rule import DigestRule
from iltero.assurance.run.explain import plural
from iltero.core.exceptions import EvaluatorError, InvalidInputError


@dataclass(frozen=True)
class SettlingPlan:
    """The checks the post-verify stage settles, the values they read, and what redaction hid of those values."""

    checks: tuple[PostponedCheck, ...]
    # The values after the apply, redacted, by the resource's address.
    values: dict[str, Any]
    # What redaction hid of them, as the stage's ``resource_redaction`` reports it.
    redaction: dict[str, Any]
    # The plan-stage assertions the checks are of, compiled again from the project's files.
    assertions: tuple[CompiledAssertion, ...]


def checked_state(state: Path | None, deployment: Deployment, checks: tuple[PostponedCheck, ...]) -> None:
    """Refuse a ``--state`` that is not the state post-deploy read, or its absence when checks wait for it.

    Nothing is compiled or read before this, so the person sees first what they can fix.
    """
    if not isinstance(deployment.apply.state, StateSource):
        if checks:
            raise InvalidInputError(
                f"The plan stage postponed {plural(len(checks), 'check', 'checks')} until after the deployment, but "
                "the post-deploy stage read no state after the apply, so post-verify cannot check them again."
            )
        if state is not None:
            raise InvalidInputError("--state: The post-deploy stage read no state after the apply to check it against.")
    if state is None and checks:
        raise InvalidInputError(
            f"The plan stage postponed {plural(len(checks), 'check', 'checks')} until after the deployment. Give "
            "--state, the state after the apply that post-deploy read, so post-verify can check them again."
        )


def settling_plan(
    state: Path | None,
    *,
    car: CAR,
    deployment: Deployment,
    iac_tool: IacTool,
    plan_rules: CompiledSet | None,
    policy: RedactionPolicy,
    digests: DigestRule,
) -> SettlingPlan | None:
    """What the post-verify stage settles, or None when the plan stage postponed nothing.

    ``plan_rules`` are the project's plan-stage rules, compiled again. Each postponed check's assertion must be among
    them with the same document digest, so the check is evaluated by the rule that postponed it.
    """
    checks = postponed_checks(car)
    if state is None:
        return None
    addresses = _addresses(car, checks, iac_tool.subject_scheme)
    reading = iac_tool.read_values_after_apply(state, addresses.values())
    recorded = deployment.apply.state
    if not isinstance(recorded, StateSource):
        raise InvalidInputError(f"{state}: This is not the state after the apply that the post-deploy stage read.")
    held_to_the_record(state, recorded, state_digest(digests, reading.state, policy, named=f"{state}"), reading.state)
    if not checks:
        return None
    missing = sorted(set(addresses.values()) - set(reading.resources))
    if missing:
        raise InvalidInputError(f"{state}: The state after the apply holds no {', '.join(missing[:3])}.")
    redacted, report = redacted_values(reading, policy)
    return SettlingPlan(checks, redacted, report, _assertions(checks, plan_rules))


def held_to_the_record(state: Path, recorded: StateSource, digest: StateDigest, reading: StateReading) -> None:
    """Refuse a ``--state`` other than the state post-deploy recorded: by its digest, or by the tool's version.

    The digest leaves the tool's version out, so the version is held to the record on its own.
    """
    if digest.version != recorded.digest_version:
        raise InvalidInputError(
            f"{state}: The record names the state by a digest made under rule version {recorded.digest_version}, and "
            f"this CLI makes version {digest.version}. Run post-deploy and post-verify with the same CLI version."
        )
    if digest.value != recorded.digest or reading.tool_version != recorded.tool_version:
        raise InvalidInputError(f"{state}: This is not the state after the apply that the post-deploy stage read.")


def _addresses(car: CAR, checks: tuple[PostponedCheck, ...], scheme: str) -> dict[str, str]:
    """The address of each resource a postponed check is about, by its subject key, from the plan-stage events."""
    known = {
        event.subject.key: str(identity.value)
        for event in car.listed_events
        if event.evaluation.stage is Stage.PLAN and event.subject.key is not None
        for identity in event.subject.identities
        if identity.scheme == scheme
    }
    missing = [check.subject_key for check in checks if check.subject_key not in known]
    if missing:
        raise EvaluatorError(f"The record has no plan-stage evaluation about the subject {missing[0]}.")
    return {check.subject_key: known[check.subject_key] for check in checks}


def _assertions(checks: tuple[PostponedCheck, ...], plan_rules: CompiledSet | None) -> tuple[CompiledAssertion, ...]:
    """Each postponed check's assertion, from the plan-stage rules compiled again. A changed one is refused."""
    rules = {} if plan_rules is None else {(r.id, r.version, r.document_digest): r for r in plan_rules.assertions}
    found: dict[tuple[str, str, str], CompiledAssertion] = {}
    for check in checks:
        key = (check.assertion.id, check.assertion.version, check.assertion.digest)
        rule = rules.get(key)
        if rule is None:
            raise InvalidInputError(
                f"{check.assertion.id}@{check.assertion.version}: The plan stage postponed a check of this assertion, "
                "but the project no longer has it as it was. Post-verify checks it again with the same assertion."
            )
        found[key] = rule
    return tuple(found[key] for key in sorted(found))


def settling(plan: SettlingPlan, *, activity: Activity, envelope: PlanEnvelope, deployment: Deployment) -> Settling:
    """The checks to evaluate again, each with one input per resource it was postponed for."""

    scheme = envelope.facts.iac_tool.subject_scheme
    entries = {
        subject_ref(TargetKind.RESOURCE, [resource_identity(scheme, entry.id, unit=envelope.unit)]).key: entry
        for entry in envelope.index.subjects
    }
    missing = [check.subject_key for check in plan.checks if check.subject_key not in entries]
    if missing:
        raise EvaluatorError(f"The kept plan has no resource for the postponed subject {missing[0]}.")

    def contexts_of(assertion: CompiledAssertion) -> list[RedactedContext]:
        return [
            settling_context(
                assertion,
                entries[check.subject_key],
                plan.values,
                activity=activity.name,
                envelope=envelope,
                deployment=deployment,
            )
            for check in plan.checks
            if (check.assertion.id, check.assertion.version, check.assertion.digest)
            == (assertion.id, assertion.version, assertion.document_digest)
        ]

    return Settling(plan.assertions, contexts_of)
