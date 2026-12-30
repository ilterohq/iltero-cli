"""The input of an image build's plan-stage assertion: the image the build pushed, and what is known about it.

A build has one subject, the image of its unit. Every assertion about it
reads one input that carries the image, each test report the build was given,
what the vulnerability scans found of each platform image, the commit the
server verified for the run, and what the server found when it checked the
build's attestation. A local run has no server, so the last two read as
unknown, and an assertion that reads them is not decided.

Nothing in these parts is redacted: they hold digests, counts and names. The
CLI runs the redaction policy over them as a check, and refuses a value the
policy would hide rather than write it into an input.
"""

from __future__ import annotations

from typing import Final

from iltero_schemas.models.common.context_parts import OrganizationScope, Source
from iltero_schemas.models.common.reference_time import ReferenceTime
from iltero_schemas.models.common.server_held_parts import AttestationOutcome, VerifiedSource
from iltero_schemas.models.common.unknown_markers import NotSuppliedByTheServer
from iltero_schemas.models.image.build_reports import TestReport
from iltero_schemas.models.image.naming import ImageArtifact
from iltero_schemas.models.image.vulnerability_findings_input import PlatformImageFindings
from iltero_schemas.redaction.common.apply import Redacted
from iltero_schemas.redaction.common.policy import RedactionPolicy

from iltero.assurance.context.builder import EvaluationRun
from iltero.assurance.image.artifact_context import ArtifactEnvelope, observation_redaction

# The parts of the input the build's files gave, in the order the redaction check reads them.
OBSERVED_PARTS: Final = ("artifact", "tests", "vulnerability_findings")


def artifact_envelope(
    *,
    run: EvaluationRun,
    unit: str,
    reference_time: ReferenceTime,
    scope: OrganizationScope,
    source: Source,
    artifact: ImageArtifact,
    tests: list[TestReport],
    vulnerability_findings: list[PlatformImageFindings],
    verified_source: VerifiedSource | NotSuppliedByTheServer,
    attestation_outcome: AttestationOutcome | NotSuppliedByTheServer,
) -> ArtifactEnvelope:
    """The shared parts of the input, each as the contract writes it."""
    common = {
        "organization_scope": scope.model_dump(mode="json", by_alias=True),
        "reference_time": reference_time.model_dump(mode="json", by_alias=True),
        "source": source.model_dump(mode="json", by_alias=True),
        "artifact": artifact.model_dump(mode="json"),
        "tests": [report.model_dump(mode="json") for report in tests],
        "vulnerability_findings": [entry.model_dump(mode="json", by_alias=True) for entry in vulnerability_findings],
        "verified_source": verified_source.model_dump(mode="json", by_alias=True),
        "attestation_outcome": attestation_outcome.model_dump(mode="json", by_alias=True),
    }
    return ArtifactEnvelope(run, unit, common)


def build_observation_redaction(envelope: ArtifactEnvelope, policy: RedactionPolicy) -> Redacted:
    """Check the parts the build's files gave against the redaction policy. See ``observation_redaction``."""
    return observation_redaction(envelope, policy, OBSERVED_PARTS)
