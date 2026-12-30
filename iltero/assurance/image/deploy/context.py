"""The inputs of an image deployment's assertions: one input per assertion, about the deployment of one unit.

Every input carries the change: the image the change deploys, by its
repository and digest, its change digest, and the build the server accepted,
or none. In a run no server opened, the input marks the build as unknown,
because only the server accepts a build. At the pre-deploy stage the subject
is the change, and the input also carries the parts only the server holds:
approvals, earlier evaluations and whether the change's commits
were reviewed. At the post-deploy stage the
subject is the deployment, and the input carries the image the pipeline
reports it deployed. At the post-verify stage it also carries what the reading
of the workload found.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Final

from iltero_schemas.models.common.assertion import Stage, TargetKind
from iltero_schemas.models.common.base import API_VERSION
from iltero_schemas.models.common.context import KIND as CONTEXT_KIND
from iltero_schemas.models.image.deploy import AcceptedBuild
from iltero_schemas.redaction.common.apply import RedactionReport
from iltero_schemas.redaction.common.paths import dotted
from iltero_schemas.redaction.common.policy import RedactionPolicy

from iltero.assurance.context.builder import EvaluationRun, RedactedContext, Rule, contract_context
from iltero.assurance.context.subjects import subject_block, subject_ref, unit_subject_identity
from iltero.assurance.redaction.refusing import redact_or_refuse
from iltero.assurance.server_reply import NOT_SUPPLIED
from iltero.core.exceptions import InvalidInputError

# The kind of subject each stage's assertions are about.
SUBJECT_KINDS: Final = {
    Stage.PRE_DEPLOY: TargetKind.CHANGE,
    Stage.POST_DEPLOY: TargetKind.DEPLOYMENT,
    Stage.POST_VERIFY: TargetKind.DEPLOYMENT,
}

# What each stage's redaction report names as its input: the deployment the pipeline reported, and the drift check
# that compared the workload read back with it.
DEPLOYMENT_SUBJECT: Final = "deployment"
DRIFT_CHECK_SUBJECT: Final = "drift_check"


def checked_part(part: dict[str, Any], policy: RedactionPolicy, *, subject: str) -> RedactionReport:
    """Run the redaction policy over a part of the input as a check, and return what it found. The part names only
    images, digests and names, so the CLI refuses it if the policy would hide anything in it."""
    named = f"the {subject.replace('_', ' ')}"
    checked = redact_or_refuse(part, (), policy, subject=subject, what=named, anchors=(), known_sensitive=(), names=())
    if checked.report.redacted:
        where = ", ".join(sorted({dotted(tuple(item["path"])) for item in checked.report.redacted})[:3])
        raise InvalidInputError(
            f"The {subject.replace('_', ' ')} names something that the redaction policy hides, at {where}."
        )
    return checked.report


@dataclass(frozen=True)
class DeployEnvelope:
    """Everything one stage's inputs are built from, built once and shared."""

    run: EvaluationRun
    unit: str
    # The scope, the reference time, the source and the change, as the contract writes them.
    common: dict[str, Any]
    # The parts only this stage carries: the server's reply, the deployment, the reading.
    parts: dict[str, Any]


def image_change(
    digest: str, repository: str, image_digest: str, build: AcceptedBuild | None, *, opened_by_server: bool
) -> dict[str, Any]:
    """The ``change`` an input carries: its change digest, the image it deploys, the build the server accepted and the
    digests of that build's platform images.

    In a run no server opened, the input holds the unknown marker for the build, for an accepted external image and
    for the platform digests, as it does for the production flag. The server does not yet serve an accepted external
    image, so a run it opened names none.
    """
    if not opened_by_server:
        marker = NOT_SUPPLIED.model_dump(mode="json", by_alias=True)
        return {
            "digest": digest,
            "image": {"repository": repository, "digest": image_digest},
            "build": marker,
            "accepted_external_image": marker,
            "platform_digests": marker,
        }
    return {
        "digest": digest,
        "image": {"repository": repository, "digest": image_digest},
        "build": None if build is None else build.model_dump(mode="json"),
        "accepted_external_image": None,
        "platform_digests": None if build is None else list(build.platform_digests),
    }


def deploy_contexts(assertion: Rule, envelope: DeployEnvelope, *, stage: Stage) -> list[RedactedContext]:
    """The one input of an assertion of ``stage``, about the unit's change or its deployment."""
    kind = SUBJECT_KINDS[stage]
    if stage not in assertion.stages or assertion.target.kind is not kind:
        raise ValueError(f"{assertion.id} is not a {stage.value} assertion about the {kind.value}")
    identities = [unit_subject_identity(envelope.unit)]
    ref = subject_ref(kind, identities)
    document = {
        "apiVersion": API_VERSION,
        "kind": CONTEXT_KIND,
        "evaluation": {
            "id": envelope.run.id,
            "activity": envelope.run.activity,
            "stage": stage.value,
            "timestamp": envelope.run.timestamp,
            "assertion": {"id": assertion.id, "version": assertion.version},
        },
        **envelope.common,
        "subject": subject_block(ref, identities),
        **envelope.parts,
    }
    return [contract_context(ref, document, assertion.id, envelope.unit)]
