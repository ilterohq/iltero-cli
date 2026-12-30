"""The pre-deploy profile: one evaluation input about the change of one unit, before it is applied.

At the pre-deploy stage the subject is the change, not a resource. Its input
carries the plan the record checked, read back from what the plan stage
kept, and the change's digest. The digest covers the unit's own plan, so an
approval names exactly what it approves. The input also carries
the parts only the server holds: approvals, earlier
evaluations and whether the change's commits were reviewed. Where the server could not supply a part, the part is the
contract's unknown marker, and a check over it comes out ``unknown``.

The input holds the server's reply after redaction (see ``server_reply``), and the re-plan check the record holds.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from iltero_schemas.models.common.assertion import Stage, TargetKind
from iltero_schemas.models.common.base import API_VERSION
from iltero_schemas.models.common.context import KIND as CONTEXT_KIND
from iltero_schemas.redaction.common.apply import RedactionReport
from iltero_schemas.redaction.common.policy import RedactionPolicy

from iltero.assurance.context.builder import PlanEnvelope, RedactedContext, Rule, contract_context
from iltero.assurance.context.server_reply import redacted_reply
from iltero.assurance.context.subjects import subject_block, subject_ref, unit_subject_identity
from iltero.assurance.server_reply import StageReply


@dataclass(frozen=True)
class ChangeEnvelope:
    """Everything the pre-deploy input is built from: the checked plan's shared parts, the change and the
    server's reply."""

    plan: PlanEnvelope
    # The parts of the server's reply after redaction, as every input of the stage holds them.
    given_parts: dict[str, Any]
    # The re-plan check, as the record holds it, or ``None`` when the job gave no re-plan.
    replan_check: dict[str, Any] | None

    @property
    def change_digest(self) -> str:
        """The digest of the unit's change, as every input of the stage carries it."""
        return self.plan.change_digest


def change_envelope(
    plan: PlanEnvelope, reply: StageReply, policy: RedactionPolicy, replan_check: dict[str, Any] | None
) -> tuple[ChangeEnvelope, RedactionReport]:
    """Build the envelope, and return it with redaction's report on the reply.

    The re-plan check does not pass through redaction again. The contract's comparison already named each address as
    ``policy`` leaves it, with the contract's own marker where it hides one, and holds no other value from either plan.
    Redaction refuses a marker it did not write, so it would refuse those.
    """
    tree, report = redacted_reply(reply, policy, apply_job=True)
    return ChangeEnvelope(plan, tree, replan_check), report


def change_contexts(assertion: Rule, envelope: ChangeEnvelope) -> list[RedactedContext]:
    """The one input of a pre-deploy assertion: about the change of the unit."""
    if Stage.PRE_DEPLOY not in assertion.stages or assertion.target.kind is not TargetKind.CHANGE:
        raise ValueError(f"{assertion.id} is not a pre-deploy change assertion")
    shared = envelope.plan
    identities = [unit_subject_identity(shared.unit)]
    ref = subject_ref(TargetKind.CHANGE, identities)
    subject = subject_block(ref, identities)
    document = {
        "apiVersion": API_VERSION,
        "kind": CONTEXT_KIND,
        "evaluation": {
            "id": shared.run.id,
            "activity": shared.run.activity,
            "stage": Stage.PRE_DEPLOY.value,
            "timestamp": shared.run.timestamp,
            "assertion": {"id": assertion.id, "version": assertion.version},
        },
        **shared.common,
        "subject": subject,
        # The run the input belongs to, which an approval of a run names.
        "run": {"id": shared.run.id},
        **envelope.given_parts,
        "replan_check": envelope.replan_check,
    }
    return [contract_context(ref, document, assertion.id, shared.unit)]
