"""The plan stage of ``image scan``: read the scans of an image another party built, evaluate, record.

A run scans one image, which the pipeline names by its digest. It reads the files the pipeline gave: the raw index of
the image, if it has one, and the files of each vulnerability scan. It checks they are about this image, evaluates the
assertions about it, and writes the unit's record. The record keeps the raw index as the pipeline gave it. For each
scan file it keeps a shorter document the CLI writes from it. The run's id comes from the activity, the image's digest,
the commit and the assertions, and the record's id from the run and the unit, so nothing is random.

A scan belongs to no environment, builds nothing and deploys nothing, so its record has no change digest and nothing to
approve. The run is always a local run: no server holds it, and its record is never uploaded.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from iltero_schemas.canonical import digest_of
from iltero_schemas.models.common.reference_time import ReferenceTime

from iltero.assurance.car.coverage import required_assertion_digest
from iltero.assurance.context.builder import EvaluationRun
from iltero.assurance.evaluation.compile import CompiledSet
from iltero.assurance.image.artifact_stage import (
    ImageStageInputs,
    ImageStageKind,
    StageDescription,
    StageMoment,
    record_image_stage,
)
from iltero.assurance.image.scan.change import ACTIVITY, external_image_scan_change, keep_index
from iltero.assurance.image.scan.context import scan_envelope, scan_observation_redaction
from iltero.assurance.image.scan.files import ScanFiles
from iltero.assurance.image.vulnerability_scans.scan_stage import StageScans, scans_of
from iltero.assurance.run.stage import AssureOutcome
from iltero.assurance.run.stage_scope import StageScope

# A scan has only its plan stage, and leaves none out.
SCAN_SCOPE: Final = StageScope(ACTIVITY, tuple(ACTIVITY.stages), ())


@dataclass(frozen=True)
class ImageScanInputs:
    """Everything the stage is given: what every image stage is given, and the files the pipeline gave about the
    scan."""

    common: ImageStageInputs
    files: ScanFiles


def _run_key(image_digest: str, commit: str, compiled: CompiledSet) -> str:
    """What a local run takes its id from: the activity, the image, the commit the checkout is at, and the assertions.

    Scanning the same image again with the same commit and assertions gives the same id. The activity is part of the
    key, so a scan never takes the id of a build of the same image.
    """
    return digest_of(
        {
            "activity": ACTIVITY.name,
            "image": image_digest,
            "commit": commit,
            "assertions": required_assertion_digest(compiled),
        }
    )


def _scans(inputs: ImageScanInputs, reference_time: ReferenceTime) -> StageScans:
    files = inputs.files
    return scans_of(
        files.scan_files,
        files.platform_images,
        {} if files.layout is None else {image.digest: image.manifest_bytes for image in files.layout.platform_images},
        index_given=files.index is not None,
        age_limit_days=files.age_limit_days,
        other_given_bytes=files.given_bytes(),
        served=False,
        policy=inputs.common.policy,
        reference_time=reference_time,
        scanner_requirements=inputs.common.scanner_requirements,
        scanner_requirements_declared_in=inputs.common.scanner_requirements_declared_in,
    )


def _describe(inputs: ImageScanInputs, moment: StageMoment, scans: StageScans) -> StageDescription:
    common = inputs.common
    change = external_image_scan_change(inputs.files, scans.vulnerability_scans)
    envelope = scan_envelope(
        run=EvaluationRun(moment.run_id, ACTIVITY.name, moment.observed_at),
        unit=common.unit,
        reference_time=moment.reference_time,
        source=common.source,
        files=inputs.files,
        findings=scans.vulnerability_findings,
        verified_source=common.origin.reply.verified_source,
    )
    return StageDescription(change, envelope, scan_observation_redaction(envelope, common.policy))


def assure_external_image_scan(inputs: ImageScanInputs) -> AssureOutcome:
    """Run the plan stage of one external image scan and write the unit's record.

    The run's record and the unit's record are locked while the stage runs.
    """
    files = inputs.files
    kind = ImageStageKind(
        activity=ACTIVITY,
        scope=SCAN_SCOPE,
        image=files.image,
        run_key=lambda commit, compiled: _run_key(files.image.digest, commit, compiled),
        read_scans=lambda reference_time: _scans(inputs, reference_time),
        describe=lambda moment, scans: _describe(inputs, moment, scans),
        keep_given=lambda stage_files: keep_index(stage_files, files),
    )
    return record_image_stage(inputs.common, kind)
