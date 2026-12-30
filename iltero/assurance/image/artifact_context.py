"""The evaluation input of the plan-stage assertions about an image, in the parts every image change type shares.

An image change type builds an envelope of the parts its evaluation input carries. This module
turns the envelope into the one input of each plan-stage assertion, and checks the parts a file gave against the
redaction policy. Nothing in these parts is redacted: they hold digests, counts and names. The CLI runs the policy
over them as a check, and refuses a value the policy would hide rather than write it into an input.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Final

from iltero_schemas.models.common.assertion import Stage, TargetKind
from iltero_schemas.models.common.base import API_VERSION
from iltero_schemas.models.common.context import KIND as CONTEXT_KIND
from iltero_schemas.redaction.common.apply import Redacted
from iltero_schemas.redaction.common.paths import dotted
from iltero_schemas.redaction.common.policy import RedactionPolicy

from iltero.assurance.context.builder import EvaluationRun, RedactedContext, Rule, contract_context
from iltero.assurance.context.subjects import subject_block, subject_ref, unit_subject_identity
from iltero.assurance.redaction.refusing import redact_or_refuse
from iltero.core.exceptions import InvalidInputError

# What the stage's redaction report names as its input: the parts of the input the files gave.
OBSERVATION_SUBJECT: Final = "observation"


@dataclass(frozen=True)
class ArtifactEnvelope:
    """Everything the input of the assertions about an image is built from, for an image build or an external image
    scan. It is built once and shared."""

    run: EvaluationRun
    unit: str
    common: dict[str, Any]


def observation_redaction(
    envelope: ArtifactEnvelope, policy: RedactionPolicy, observed_parts: Sequence[str]
) -> Redacted:
    """Check the parts the files gave against the redaction policy. Return the redacted parts, which the record
    keeps, and what the policy found.

    The CLI refuses them if the policy would hide anything, rather than write a hidden value into the input.
    """
    parts = {name: envelope.common[name] for name in observed_parts}
    checked = redact_or_refuse(
        parts,
        (),
        policy,
        subject=OBSERVATION_SUBJECT,
        what="the evaluation input",
        anchors=(),
        known_sensitive=(),
        names=(),
    )
    if checked.report.redacted:
        where = ", ".join(sorted({dotted(tuple(item["path"])) for item in checked.report.redacted})[:3])
        raise InvalidInputError(
            f"The evaluation input would hold a value the redaction policy hides, at {where}. Remove it from the "
            "file it came from."
        )
    return checked


def artifact_contexts(assertion: Rule, envelope: ArtifactEnvelope) -> list[RedactedContext]:
    """The one input of a plan-stage assertion about the image of the unit."""
    if Stage.PLAN not in assertion.stages or assertion.target.kind is not TargetKind.ARTIFACT:
        raise ValueError(f"{assertion.id} is not a plan-stage artifact assertion")
    identities = [unit_subject_identity(envelope.unit)]
    ref = subject_ref(TargetKind.ARTIFACT, identities)
    document = {
        "apiVersion": API_VERSION,
        "kind": CONTEXT_KIND,
        "evaluation": {
            "id": envelope.run.id,
            "activity": envelope.run.activity,
            "stage": Stage.PLAN.value,
            "timestamp": envelope.run.timestamp,
            "assertion": {"id": assertion.id, "version": assertion.version},
        },
        **envelope.common,
        "subject": subject_block(ref, identities),
    }
    return [contract_context(ref, document, assertion.id, envelope.unit)]
