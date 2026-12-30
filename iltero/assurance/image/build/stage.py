"""The plan stage of ``image check``: read what the build pushed, evaluate, record.

A build is checked at its plan stage, after the image is pushed and before
any deployment uses it. One invocation records one image, the one the unit's
build pushed, under ``--out``. It reads the files the pipeline gave about the
image: the build tool's metadata file, the raw index, the attestation, each
test report and, in a run the CLI opened, the files of its vulnerability scans.
In a run the server opened, the CLI scans the image itself when the run requires it.
It checks they are about this image, evaluates the assertions about it, and
writes the unit's record. The record keeps each of these files as the pipeline
gave it, except the scan files. For each scan file it keeps a shorter document
the CLI writes from it. The run's id comes from the image's digest, the
commit and the assertions, and the record's id from the run and the unit, so
nothing is random.

A build belongs to no environment and deploys nothing, so its record has no
change digest and nothing to approve. The server still names the build by a
digest of the unit's image, and the stage uses it only to check that the
server's reply is about this image. A local run cannot
verify which commit the CI job ran on, so the check that the image was built
from that commit is not decided.

In a run the server opened, the stage reads the server's reply: the commit it
verified for the job that opened the run, and what it found when it checked the
build's attestation. The reply must have been issued for this unit's image.
The record names the attestation file the pipeline gave. It says the file was
sent to the server only when the server's answer, verified or refused, is about
that file. Otherwise it says the file was not sent. This is the case in a
local run, and when the server answers that it was sent none.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from iltero_schemas.canonical import digest_of
from iltero_schemas.canonical.common.change import change_digest
from iltero_schemas.change_types import IMAGE_BUILD
from iltero_schemas.models.common.checked_content import checked_image
from iltero_schemas.models.common.context_parts import OrganizationScope
from iltero_schemas.models.common.reference_time import ReferenceTime
from iltero_schemas.models.common.server_held_parts import AttestationNotSent, RefusedAttestation, VerifiedAttestation
from iltero_schemas.models.common.unknown_markers import NotSuppliedByTheServer
from iltero_schemas.models.image.naming import ImageArtifact
from iltero_schemas.models.image.vulnerability_findings_input import PlatformImageFindings

from iltero.assurance.car.coverage import required_assertion_digest
from iltero.assurance.context.builder import EvaluationRun
from iltero.assurance.context.not_reported import NOT_REPORTED
from iltero.assurance.evaluation.compile import CompiledSet
from iltero.assurance.image.artifact_context import ArtifactEnvelope
from iltero.assurance.image.artifact_stage import (
    ImageStageInputs,
    ImageStageKind,
    StageDescription,
    StageMoment,
    record_image_stage,
)
from iltero.assurance.image.build.build_change import (
    ACTIVITY,
    image_build_change,
    keep_given_files,
    record_names,
)
from iltero.assurance.image.build.build_files import BuildFiles
from iltero.assurance.image.build.context import artifact_envelope, build_observation_redaction
from iltero.assurance.image.build.tracked_scans import ScannerSupply, tracked_scans
from iltero.assurance.image.vulnerability_scans.scan_stage import StageScans, scans_of
from iltero.assurance.run.stage import AssureOutcome
from iltero.assurance.run.stage_scope import StageScope
from iltero.assurance.server_reply import StageReply
from iltero.core.exceptions import IntegrityError

# A build has only its plan stage, and leaves none out.
BUILD_SCOPE: Final = StageScope(IMAGE_BUILD, tuple(IMAGE_BUILD.stages), ())


@dataclass(frozen=True)
class ImageBuildInputs:
    """Everything the stage is given: what every image stage is given, and the files the pipeline gave about the
    build."""

    common: ImageStageInputs
    files: BuildFiles
    # Where the stage gets the scanners it runs in a run the server opened.
    scanners: ScannerSupply


def _run_key(image_digest: str, commit: str, compiled: CompiledSet) -> str:
    """What a local run takes its id from: the image, the commit the checkout is at, and the assertions.

    Checking the same image again with the same commit and assertions gives the same id. A check from another
    commit, or against other assertions, is another run with its own id.
    """
    return digest_of({"image": image_digest, "commit": commit, "assertions": required_assertion_digest(compiled)})


def _envelope(
    inputs: ImageBuildInputs,
    run_id: str,
    observed_at: str,
    reference_time: ReferenceTime,
    findings: list[PlatformImageFindings],
) -> ArtifactEnvelope:
    files = inputs.files
    return artifact_envelope(
        run=EvaluationRun(run_id, ACTIVITY.name, observed_at),
        unit=inputs.common.unit,
        reference_time=reference_time,
        scope=OrganizationScope.model_validate({"environment": None}),
        source=inputs.common.source,
        artifact=ImageArtifact(
            repository=files.image.repository,
            digest=files.image.digest,
            platform_digests=files.platform_digests,
            # A build of a local folder names no commit, so the check that reads it is not decided.
            build_commit=NOT_REPORTED if files.build_commit is None else files.build_commit,
        ),
        tests=[report.entry for report in files.tests],
        vulnerability_findings=findings,
        # What the server verified and found. In a local run, both read as unknown.
        verified_source=inputs.common.origin.reply.verified_source,
        attestation_outcome=inputs.common.origin.reply.attestation_outcome,
    )


# What the stage tells its reader when the server was sent no attestation, though the pipeline gave one.
ATTESTATION_NOT_SENT: Final = (
    "The attestation was not sent to the server. The record keeps the attestation file, and says it was not sent."
)


def _sent_to_server(reply: StageReply) -> bool:
    """Whether the server confirmed it was sent the build's attestation to check, whatever its answer.

    Its answer, verified or refused, is about the file it received. A local run has no answer.
    ``_check_reply`` has already refused an answer about another file, or about a file the pipeline did not give.
    """
    return isinstance(reply.attestation_outcome, VerifiedAttestation | RefusedAttestation)


def attestation_not_sent_notice(files: BuildFiles, reply: StageReply) -> str | None:
    """What to tell the reader when the pipeline gave an attestation the server says it was not sent. ``None`` when
    there is nothing to tell."""
    if files.attestation is None or not isinstance(reply.attestation_outcome, AttestationNotSent):
        return None
    return ATTESTATION_NOT_SENT


def _check_reply(inputs: ImageBuildInputs) -> None:
    """Check the server's reply is about this image and its attestation.

    Raise unless the reply was issued for this unit's image. Raise when the server checked an attestation the
    pipeline did not give, or another one.
    """
    files, reply = inputs.files, inputs.common.origin.reply
    checked = checked_image(files.image.repository, files.image.digest).model_dump(mode="json")
    reply.check_change(change_digest(ACTIVITY.change_type, inputs.common.unit, None, checked))
    outcome = reply.attestation_outcome
    if isinstance(outcome, AttestationNotSent | NotSuppliedByTheServer):
        return
    if files.attestation is None:
        raise IntegrityError("The server says it checked an attestation, but the pipeline gave this build none.")
    if outcome.attestation_digest != files.attestation.given.file.digest:
        raise IntegrityError("The server checked another attestation, not the one the pipeline gave this build.")
    if isinstance(outcome, VerifiedAttestation) and outcome.image_digest != files.image.digest:
        raise IntegrityError("The server verified an attestation of a different image from the one this build made.")


def _scans(inputs: ImageBuildInputs, reference_time: ReferenceTime) -> StageScans:
    files = inputs.files
    served = inputs.common.origin.terms.served
    if served is not None and served.image_scans is not None:
        return tracked_scans(
            files,
            served.image_scans,
            inputs.scanners,
            scratch=inputs.common.scratch,
            policy=inputs.common.policy,
            reference_time=reference_time,
            scanner_requirements=inputs.common.scanner_requirements,
        )
    return scans_of(
        files.scan_files,
        files.platform_images,
        {} if files.layout is None else {image.digest: image.manifest_bytes for image in files.layout.platform_images},
        index_given=files.index is not None,
        age_limit_days=files.age_limit_days,
        other_given_bytes=sum(len(file.data) for file in files.all_files()),
        served=served is not None,
        policy=inputs.common.policy,
        reference_time=reference_time,
        scanner_requirements=inputs.common.scanner_requirements,
        scanner_requirements_declared_in=inputs.common.scanner_requirements_declared_in,
    )


def _describe(inputs: ImageBuildInputs, moment: StageMoment, scans: StageScans) -> StageDescription:
    files = inputs.files
    build = image_build_change(
        files, record_names(files), sent=_sent_to_server(inputs.common.origin.reply), scans=scans.vulnerability_scans
    )
    envelope = _envelope(inputs, moment.run_id, moment.observed_at, moment.reference_time, scans.vulnerability_findings)
    return StageDescription(build, envelope, build_observation_redaction(envelope, inputs.common.policy))


def assure_image_build(inputs: ImageBuildInputs) -> AssureOutcome:
    """Run the plan stage of one image build and write the unit's record.

    The run's record and the unit's record are locked while the stage runs.
    """
    _check_reply(inputs)
    files = inputs.files
    kind = ImageStageKind(
        activity=ACTIVITY,
        scope=BUILD_SCOPE,
        image=files.image,
        run_key=lambda commit, compiled: _run_key(files.image.digest, commit, compiled),
        read_scans=lambda reference_time: _scans(inputs, reference_time),
        describe=lambda moment, scans: _describe(inputs, moment, scans),
        keep_given=lambda stage_files: keep_given_files(stage_files, files),
    )
    return record_image_stage(inputs.common, kind)
