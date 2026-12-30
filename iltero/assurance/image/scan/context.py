"""The input of an external image scan's plan-stage assertions: the image the run scanned, and what its vulnerability
scans found of each platform image.

A scan has no test report and no attestation, and nobody reports the commit of an image another party built. Those
parts read as unknown or empty. The run belongs to no server, so the commit the server verified reads as unknown too,
and an assertion that reads it is not decided.
"""

from __future__ import annotations

from typing import Final

from iltero_schemas.models.common.context_parts import OrganizationScope, Source
from iltero_schemas.models.common.reference_time import ReferenceTime
from iltero_schemas.models.common.server_held_parts import VerifiedSource
from iltero_schemas.models.common.unknown_markers import NotSuppliedByTheServer
from iltero_schemas.models.image.naming import ImageArtifact
from iltero_schemas.models.image.vulnerability_findings_input import PlatformImageFindings
from iltero_schemas.redaction.common.apply import Redacted
from iltero_schemas.redaction.common.policy import RedactionPolicy

from iltero.assurance.context.builder import EvaluationRun
from iltero.assurance.context.not_reported import NOT_REPORTED
from iltero.assurance.image.artifact_context import ArtifactEnvelope, observation_redaction
from iltero.assurance.image.scan.files import ScanFiles

# The parts of the input the scan's files gave, in the order the redaction check reads them.
OBSERVED_PARTS: Final = ("artifact", "vulnerability_findings")


def scan_envelope(
    *,
    run: EvaluationRun,
    unit: str,
    reference_time: ReferenceTime,
    source: Source,
    files: ScanFiles,
    findings: list[PlatformImageFindings],
    verified_source: VerifiedSource | NotSuppliedByTheServer,
) -> ArtifactEnvelope:
    """The shared parts of the input, each as the contract writes it."""
    artifact = ImageArtifact(
        repository=files.image.repository,
        digest=files.image.digest,
        platform_digests=files.platform_digests,
        build_commit=NOT_REPORTED,
    )
    common = {
        "organization_scope": OrganizationScope.model_validate({"environment": None}).model_dump(
            mode="json", by_alias=True
        ),
        "reference_time": reference_time.model_dump(mode="json", by_alias=True),
        "source": source.model_dump(mode="json", by_alias=True),
        "artifact": artifact.model_dump(mode="json"),
        "vulnerability_findings": [entry.model_dump(mode="json", by_alias=True) for entry in findings],
        "verified_source": verified_source.model_dump(mode="json", by_alias=True),
    }
    return ArtifactEnvelope(run, unit, common)


def scan_observation_redaction(envelope: ArtifactEnvelope, policy: RedactionPolicy) -> Redacted:
    """Check the parts the scan's files gave against the redaction policy. See ``observation_redaction``."""
    return observation_redaction(envelope, policy, OBSERVED_PARTS)
