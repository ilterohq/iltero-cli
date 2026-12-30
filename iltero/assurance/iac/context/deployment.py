"""The post-deploy and post-verify profiles: one evaluation input about the deployment of a unit.

At the post-deploy stage the subject is the deployment of one unit, not a
resource. Its input carries the plan the record checked (read back from
what the plan stage kept, so both stages describe the same plan) and the
``deployment`` part: which plan the pipeline says it applied, by its
digests, and what the apply did to each change. Only addresses and
outcomes leave the runner, never values. If the redaction policy hides an
address in the applied plan, the CLI refuses the apply rather than write that
address into the record. The same rule holds for the record's identities.

At the post-verify stage the subject is the same deployment. Its input
carries the deployment and the ``drift_check`` part: what two readings of the
deployed resources, taken after the apply, found. It carries no plan.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from iltero_schemas.canonical import digest_of
from iltero_schemas.models.common.assertion import Stage, TargetKind
from iltero_schemas.models.common.base import API_VERSION
from iltero_schemas.models.common.context import KIND as CONTEXT_KIND
from iltero_schemas.models.iac.deployment import Apply, Deployment
from iltero_schemas.models.iac.drift_check import DriftCheck
from iltero_schemas.models.iac.resource_identities import IdentityRecord
from iltero_schemas.redaction.common.apply import RedactionReport
from iltero_schemas.redaction.common.policy import RedactionPolicy

from iltero.assurance.context.builder import PlanEnvelope, RedactedContext, Rule, contract_context
from iltero.assurance.context.subjects import subject_block, subject_ref, unit_subject_identity
from iltero.assurance.iac.context.plan import PlanFacts
from iltero.assurance.iac.readings import PlanReading
from iltero.assurance.redaction.hidden import hidden_names
from iltero.assurance.redaction.refusing import redact_or_refuse
from iltero.core.exceptions import InvalidInputError

# What the redaction report names as the thing it checked.
DEPLOYMENT_SUBJECT = "deployment"
DRIFT_CHECK_SUBJECT = "drift_check"
IDENTITY_SUBJECT = "identity"


def hidden_addresses(applied: PlanFacts, outcome: PlanReading) -> frozenset[str]:
    """The resource addresses that the redaction policy hides in the applied plan."""
    fields = applied.iac_tool.address_fields
    return frozenset(hidden_names(applied.resources, outcome.observation["resources"], fields))


def deployment_block(
    applied: PlanFacts, outcome: PlanReading, apply: Apply, policy: RedactionPolicy
) -> tuple[Deployment, RedactionReport]:
    """Build the ``deployment`` part of the record, and return it with redaction's report on it.

    The part names the applied plan by its digests, and says what the
    apply did to each change. ``applied`` is the applied plan after redaction,
    and ``outcome`` is the reading it was redacted from.

    The part names resources by their addresses. The CLI refuses the apply if
    the policy hid one of those addresses in the applied plan. It also refuses
    if redaction would hide anything in the part itself. Otherwise the record
    would carry what the policy kept out.
    """
    hidden = hidden_addresses(applied, outcome)
    # Every address the apply part names, the tool's own part included, and every address a change was renamed from.
    named = addresses_in(apply.model_dump(mode="json")) | {
        change.moved_from for change in apply.changes if change.moved_from is not None
    }
    if hidden & named:
        raise InvalidInputError("The apply changes a resource whose address the redaction policy hides.")
    block = {
        "plan": applied.digests(),
        "apply": apply.model_dump(mode="json", by_alias=True),
        "superseded_by": None,
    }
    checked = redact_or_refuse(
        block,
        (),
        policy,
        subject=DEPLOYMENT_SUBJECT,
        what="the deployment",
        anchors=(),
        known_sensitive=outcome.sensitive_values,
        names=(),
    )
    if checked.report.redacted:
        raise InvalidInputError("The deployment names something that the redaction policy hides.")
    return Deployment.model_validate(block), checked.report


def addresses_in(value: Any) -> set[str]:
    """Every ``address`` value anywhere in ``value``."""
    if isinstance(value, dict):
        own = {value["address"]} if isinstance(value.get("address"), str) else set()
        return own.union(*(addresses_in(item) for item in value.values()))
    if isinstance(value, list):
        return set().union(*(addresses_in(item) for item in value))
    return set()


def identity_block(
    identity: IdentityRecord, hidden: frozenset[str], outcome: PlanReading, policy: RedactionPolicy
) -> dict[str, Any]:
    """Return the ``identity`` part of the record, after checking it against the redaction policy.

    The part lists every resource in the state, changed or not. The CLI
    refuses it if it names an address that the policy hides in the applied
    plan, or if redaction would hide anything in it.
    """
    block = identity.model_dump(mode="json", by_alias=True)
    if hidden & addresses_in(block):
        raise InvalidInputError("The state holds a resource whose address the redaction policy hides.")
    checked = redact_or_refuse(
        block,
        (),
        policy,
        subject=IDENTITY_SUBJECT,
        what="the resource identities",
        anchors=(),
        known_sensitive=outcome.sensitive_values,
        names=(),
    )
    if checked.report.redacted:
        raise InvalidInputError("The identities name something that the redaction policy hides.")
    return block


@dataclass(frozen=True)
class DeploymentEnvelope:
    """Everything the post-deploy input is built from: the checked plan's shared parts and the deployment."""

    plan: PlanEnvelope
    deployment: Deployment

    @property
    def document(self) -> dict[str, Any]:
        """The deployment as the input and the record carry it."""
        return self.deployment.model_dump(mode="json", by_alias=True)

    @property
    def digest(self) -> str:
        """The digest of the deployment as evaluated: what the stage counts as its one subject."""
        return digest_of(self.document)


def deployment_contexts(assertion: Rule, envelope: DeploymentEnvelope) -> list[RedactedContext]:
    """The one input of a post-deploy assertion: about the deployment of the unit."""
    if Stage.POST_DEPLOY not in assertion.stages or assertion.target.kind is not TargetKind.DEPLOYMENT:
        raise ValueError(f"{assertion.id} is not a post-deploy deployment assertion")
    shared = envelope.plan
    identities = [unit_subject_identity(shared.unit)]
    ref = subject_ref(TargetKind.DEPLOYMENT, identities)
    subject = subject_block(ref, identities)
    document = {
        "apiVersion": API_VERSION,
        "kind": CONTEXT_KIND,
        "evaluation": {
            "id": shared.run.id,
            "activity": shared.run.activity,
            "stage": Stage.POST_DEPLOY.value,
            "timestamp": shared.run.timestamp,
            "assertion": {"id": assertion.id, "version": assertion.version},
        },
        **shared.common,
        "subject": subject,
        "deployment": envelope.document,
    }
    return [contract_context(ref, document, assertion.id, shared.unit)]


def read_back_blocks(drift_check: DriftCheck, identity: dict[str, Any], policy: RedactionPolicy) -> RedactionReport:
    """Check the drift check and the resource identities document read back against the redaction policy.

    Both name addresses and cloud identities only. The CLI refuses either if redaction would hide anything in it,
    rather than write a hidden value into the record. Returns what redaction found in the drift check, for the stage.
    """
    checked = redact_or_refuse(
        drift_check.model_dump(mode="json"),
        (),
        policy,
        subject=DRIFT_CHECK_SUBJECT,
        what="the drift check",
        anchors=(),
        known_sensitive=(),
        names=(),
    )
    if checked.report.redacted:
        raise InvalidInputError("The drift check names a value that the redaction policy hides.")
    read_back = redact_or_refuse(
        identity,
        (),
        policy,
        subject=IDENTITY_SUBJECT,
        what="the resource identities",
        anchors=(),
        known_sensitive=(),
        names=(),
    )
    if read_back.report.redacted:
        raise InvalidInputError("The identities in the second reading name a value that the redaction policy hides.")
    return checked.report


@dataclass(frozen=True)
class VerificationEnvelope:
    """Everything the post-verify input is built from: the shared parts, the deployment and its drift check."""

    plan: PlanEnvelope
    deployment: Deployment
    drift_check: DriftCheck

    @property
    def document(self) -> dict[str, Any]:
        """The drift check as the input and the record carry it."""
        return self.drift_check.model_dump(mode="json", by_alias=True)

    @property
    def digest(self) -> str:
        """The digest of the drift check: what the stage counts as its one subject."""
        return digest_of(self.document)


def verification_contexts(assertion: Rule, envelope: VerificationEnvelope) -> list[RedactedContext]:
    """The one input of a post-verify assertion: about the deployment of the unit, as two readings found it.

    It carries no plan and no change: the readings are of the deployed resources, not of what was planned.
    """
    if Stage.POST_VERIFY not in assertion.stages or assertion.target.kind is not TargetKind.DEPLOYMENT:
        raise ValueError(f"{assertion.id} is not a post-verify deployment assertion")
    shared = envelope.plan
    identities = [unit_subject_identity(shared.unit)]
    ref = subject_ref(TargetKind.DEPLOYMENT, identities)
    document = {
        "apiVersion": API_VERSION,
        "kind": CONTEXT_KIND,
        "evaluation": {
            "id": shared.run.id,
            "activity": shared.run.activity,
            "stage": Stage.POST_VERIFY.value,
            "timestamp": shared.run.timestamp,
            "assertion": {"id": assertion.id, "version": assertion.version},
        },
        **{part: shared.common[part] for part in ("organization_scope", "reference_time", "source")},
        "subject": subject_block(ref, identities),
        "deployment": envelope.deployment.model_dump(mode="json", by_alias=True),
        "drift_check": envelope.document,
    }
    return [contract_context(ref, document, assertion.id, shared.unit)]
