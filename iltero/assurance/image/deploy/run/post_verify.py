"""The post-verify stage of an image deployment: what the workload ran when the pipeline read it after the deployment.

The pipeline reads the workload that runs the image, its pods, and the
objects between the two, and gives the CLI the files it read. The CLI talks
to no cluster. It redacts each file, reads the workload from the redacted
copy, and keeps that copy. The reading names no time: the record does not
show when the pipeline read the cluster. The built-in check ``ILT.IMAGE.DEPLOYMENT.DRIFT.RUNNING_IMAGE_MATCHES``
decides whether the workload's live pods run the deployed image.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from iltero_schemas.canonical import digest_of, now_rfc3339_milliseconds
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.image.deploy import ImageDriftCheck
from pydantic import ValidationError

from iltero.assurance.car.build import EvidenceEntry
from iltero.assurance.image.deploy.context import DRIFT_CHECK_SUBJECT, checked_part
from iltero.assurance.image.deploy.options import DeployOptions
from iltero.assurance.image.deploy.run.common import (
    ACTIVITY,
    DeployInputs,
    Evaluated,
    check_later_stage,
    deploy_inputs,
    deploy_scope,
    evaluate_later_stage,
    layout_of,
    recorded_envelope,
    stage_rules,
    write_later_stage,
)
from iltero.assurance.image.deploy.workload_files import FILE_NAMES, KeptFiles, read_kept
from iltero.assurance.image.deploy.workload_reader import WorkloadReading
from iltero.assurance.image.deploy.workload_readers import DEFAULT_PLATFORM, WORKLOAD_READERS
from iltero.assurance.run.explain import stage_word
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.prior import Prior, read_prior, rejoin_run, require_record
from iltero.assurance.run.request import AssureRequest
from iltero.assurance.run.stage import AssureOutcome, StageFiles, runner_time
from iltero.core.exceptions import InvalidInputError, UsageError, contract_problems
from iltero.core.fs import ensure_output_dir, exclusive

STAGE: Final = Stage.POST_VERIFY
# The platform's reader of the workload.
READER: Final = WORKLOAD_READERS[DEFAULT_PLATFORM]


@dataclass(frozen=True, repr=False)
class Reading:
    """What the pipeline gave the stage: the cluster the workload runs on, and the files it read the workload from."""

    cluster_id: str
    kept: KeptFiles


def _given(inputs: DeployInputs) -> Reading:
    """Read and redact each file the pipeline gave. Refuse a missing option, and pod owners given for a workload
    whose pods name it directly, or not given for one whose pods name them."""
    options = inputs.options
    given = {
        "--cluster-id": options.cluster_id,
        "--workload-before-pods-listing": options.workload_before_pods_listing,
        "--workload-after-pods-listing": options.workload_after_pods_listing,
        "--pods": options.pods,
    }
    missing = [flag for flag, value in given.items() if value is None]
    if missing or options.cluster_id is None:
        raise UsageError(f"The {stage_word(STAGE.value)} stage requires {', '.join(missing)}.")
    paths = {
        field: path
        for field, path in (
            ("workload_before_pods_listing", options.workload_before_pods_listing),
            ("workload_after_pods_listing", options.workload_after_pods_listing),
            ("pods", options.pods),
            ("pod_owners", options.pod_owners),
        )
        if path is not None
    }
    kept = read_kept(paths, READER, inputs.policy)
    needed = READER.needs_pod_owners(kept.files["workload_before_pods_listing"].read)
    if needed and options.pod_owners is None:
        raise UsageError("This workload requires --pod-owners, because its pods name the objects that own them.")
    if not needed and options.pod_owners is not None:
        raise UsageError(
            "--pod-owners: This workload's pods name the workload itself, so it has no pod owners. Remove --pod-owners."
        )
    return Reading(options.cluster_id, kept)


def _drift_check(reading: WorkloadReading, *, run_id: str, change_digest: str, owners: bool) -> ImageDriftCheck:
    """The reading in the contract's shape, naming the kept files it was taken from. Refuse files that do not make
    one reading the contract accepts."""
    refs = {field: f"{STAGE.value}/{name}" for field, name in FILE_NAMES.items()}
    try:
        return ImageDriftCheck.model_validate(
            {
                "run_id": run_id,
                "change_digest": change_digest,
                "workload": reading.workload,
                "rollout": reading.rollout,
                "template_containers": reading.template_containers,
                "containers_read": reading.containers_read,
                "live_pods_read": reading.live_pods_read,
                "pods_resource_version": reading.pods_resource_version,
                "workload_before_pods_listing_evidence_ref": refs["workload_before_pods_listing"],
                "workload_after_pods_listing_evidence_ref": refs["workload_after_pods_listing"],
                "pods_evidence_ref": refs["pods"],
                "pod_owners_evidence_ref": refs["pod_owners"] if owners else None,
            }
        )
    except ValidationError as exc:
        raise InvalidInputError(f"The workload files do not form one reading: {contract_problems(exc)}") from None


def _record(inputs: DeployInputs, layout: OutLayout, prior: Prior, given: Reading) -> AssureOutcome:
    deploy = check_later_stage(inputs, prior)
    if deploy.deployment is None:
        raise InvalidInputError(f"{layout.car_file}: The record has no deployment, so there is no workload to read.")
    kept = given.kept
    reading = READER.read(kept.workload_files(), cluster_id=given.cluster_id, repository=deploy.image.repository)
    rules = stage_rules(inputs, STAGE)
    observed_at = now_rfc3339_milliseconds()
    run_record = rejoin_run(
        layout, prior, started_at=observed_at, stages=deploy_scope(inputs), units_file=inputs.units_file
    )
    reference_time = runner_time(observed_at)
    drift_check = _drift_check(
        reading,
        run_id=prior.car.run.id,
        change_digest=deploy.digest,
        owners="pod_owners" in kept.files,
    )
    read = drift_check.model_dump(mode="json", by_alias=True)
    redaction = checked_part(read, inputs.policy, subject=DRIFT_CHECK_SUBJECT)
    parts = {"deployment": deploy.deployment.model_dump(mode="json", by_alias=True), "drift_check": read}
    envelope = recorded_envelope(inputs, prior, reference_time, parts)
    run, ran = evaluate_later_stage(inputs, rules, envelope, prior, STAGE)
    stage_files = StageFiles(layout, STAGE, observed_at)
    stage_dir = ensure_output_dir(layout.stage_dir(STAGE))
    digests = inputs.origin.terms.digests
    evidence: list[EvidenceEntry] = [
        stage_files.keep_redacted(
            stage_dir / FILE_NAMES[field],
            file.tree,
            file.given,
            inputs.policy,
            given_digest=digests.given_file(file.given.digest),
        )
        for field, file in kept.files.items()
    ]
    evaluated = Evaluated(
        stage_files,
        reference_time,
        rules.compiled,
        run,
        ran,
        redaction,
        digest_of(read),
        approvals=None,
        commit_review=None,
        # Only the pre-deploy stage applies served exceptions.
        served_exceptions=None,
    )
    return write_later_stage(
        inputs, prior, evaluated, run_record=run_record, change_part={"drift_check": read}, evidence=evidence
    )


def assure_image_post_verify(request: AssureRequest, options: DeployOptions) -> AssureOutcome:
    """Run the post-verify stage of one image deployment and add it to the unit's record.

    The files the pipeline gave are read and checked before the record is locked, so a mistake in them leaves
    ``--out`` as it was.
    """
    inputs = deploy_inputs(request, options, STAGE, options.unused_at(STAGE))
    given = _given(inputs)
    layout = layout_of(inputs)
    require_record(layout, ACTIVITY)
    with exclusive(layout.run_file), exclusive(layout.car_file):
        return _record(inputs, layout, read_prior(layout, STAGE, ACTIVITY, request.signing_keys_source), given)
