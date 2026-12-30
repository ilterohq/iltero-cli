"""The plan stage that the image build and the external image scan share: evaluate the assertions about one image
and write its record.

A stage reads its image and its files, evaluates the assertions about the image, and writes the unit's record. What
differs between the two is small: the activity, the run's id, the record's ``change``, the evaluation input
and the files the record keeps as given. Each supplies those in an ``ImageStageKind``. Everything else is here, so both
write their record the same way. The image deployment does not use it.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any

from iltero_schemas.canonical import digest_of, local_run_id, now_rfc3339_milliseconds
from iltero_schemas.change_types.common.activity import Activity
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.checked_content import checked_image
from iltero_schemas.models.common.context_parts import Source
from iltero_schemas.models.common.coverage import Coverage, stage_outcome
from iltero_schemas.models.common.event import AssuranceEvent, Executor
from iltero_schemas.models.common.reference_time import ReferenceTime
from iltero_schemas.models.common.scanners import ScannerRequirement
from iltero_schemas.redaction.common.apply import Redacted
from iltero_schemas.redaction.common.policy import RedactionPolicy
from pydantic import BaseModel

from iltero.assurance.bundle.signing_keys import SigningKeysSource
from iltero.assurance.car.build import EvidenceEntry, add_stage, start_record
from iltero.assurance.car.checks_only_a_server_decides import checks_only_a_server_decides, gap_only_a_server_fills
from iltero.assurance.car.coverage import NO_SCANNER_REQUIREMENTS, in_order, unit_coverage
from iltero.assurance.car.exit_code import outcome_exit_code
from iltero.assurance.car.written_record_check import check_written_record
from iltero.assurance.evaluation.compile import CompiledSet
from iltero.assurance.evaluation.evaluator import Sandbox
from iltero.assurance.evaluation.opa_binary import resolve_opa
from iltero.assurance.image.artifact_context import ArtifactEnvelope, artifact_contexts
from iltero.assurance.image.reference import ImageReference
from iltero.assurance.image.vulnerability_scans.scan_stage import StageScans, keep_scan_files
from iltero.assurance.run.attribution import executor_of, placement_of, project_tree_of, source_of
from iltero.assurance.run.findings import findings_of
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.origin import RulePaths, RunOrigin
from iltero.assurance.run.record import open_run, units_file_record
from iltero.assurance.run.request import AssureRequest
from iltero.assurance.run.stage import (
    AssureOutcome,
    EvaluatorSetup,
    StageFiles,
    evaluate,
    finish,
    keep_stage,
    provenance_of,
    stage_reference_time,
)
from iltero.assurance.run.stage_record import StageRecord
from iltero.assurance.run.stage_scope import StageScope
from iltero.config.schema import BLOCK
from iltero.config.sources import scanner_requirements_declared_in
from iltero.config.units import project_units
from iltero.core.fs import ensure_output_dir, exclusive

# An image stage is the plan stage, the only stage of an image build and of an external image scan.
STAGE = Stage.PLAN


@dataclass(frozen=True)
class ImageStageInputs:
    """What every image stage is given besides its files; the command resolves it, and the stage never reads
    options."""

    assertion_paths: list[Path]
    # Directories of hand-written policy, each with its own manifest.
    custom_policy_paths: list[Path]
    policy: RedactionPolicy
    source: Source
    # The project's folder relative to the repository's root, and its git tree at the commit.
    project_directory: str
    project_tree: dict[str, str]
    executor: Executor
    unit: str
    out_dir: Path
    scratch: Path
    scratch_dir: Path
    opa_path: Path | None
    sandbox: Sandbox
    # The units file the project declares, as the run records it; ``None`` without one.
    units_file: dict[str, Any] | None
    origin: RunOrigin
    # The groups of image scanners the stage requires. Each group needs one of its scanners to have read each platform
    # image.
    scanner_requirements: Sequence[ScannerRequirement]
    # The project file the stage read the groups from, by path and digest. ``None`` when it read none.
    scanner_requirements_declared_in: dict[str, str] | None
    # Gives the keys that the finished record is checked with.
    signing_keys_source: SigningKeysSource


def image_stage_inputs(request: AssureRequest, scanner_requirements: Sequence[ScannerRequirement]) -> ImageStageInputs:
    """What every image stage is given, from the request. ``scanner_requirements`` are the groups of scanners the stage
    requires."""
    origin = request.origin
    paths = origin.rules.paths(request.rule_options, required=True)
    placement = placement_of(request.repo)
    source = source_of(placement, scratch=request.scratch)
    origin.terms.check_source(source)
    return ImageStageInputs(
        assertion_paths=paths.assertions,
        custom_policy_paths=paths.custom_policies,
        policy=request.policy,
        source=source,
        project_directory=placement.project_directory,
        project_tree=project_tree_of(placement, source.commit.sha, scratch=request.scratch),
        executor=executor_of(),
        unit=request.unit,
        out_dir=request.out_dir,
        scratch=request.scratch,
        scratch_dir=request.scratch_dir,
        opa_path=request.opa_path,
        sandbox=request.sandbox,
        units_file=units_file_record(project_units(request.config)),
        origin=origin,
        scanner_requirements=scanner_requirements,
        scanner_requirements_declared_in=scanner_requirements_declared_in(
            request.config, served=origin.terms.served is not None
        ),
        signing_keys_source=request.signing_keys_source,
    )


@dataclass(frozen=True)
class StageMoment:
    """The run and the time a stage's record is about, once the run is open."""

    run_id: str
    observed_at: str
    reference_time: ReferenceTime


@dataclass(frozen=True)
class StageDescription:
    """What a change type says of its stage once it has read its scans: the record's ``change``, the evaluation input
    and what the redaction policy found in it."""

    change: BaseModel
    envelope: ArtifactEnvelope
    redaction: Redacted


@dataclass(frozen=True)
class ImageStageKind:
    """What one image change type supplies to its stage."""

    activity: Activity
    scope: StageScope
    image: ImageReference
    # The run's id comes from this key: the commit the checkout is at, and the assertions.
    run_key: Callable[[str, CompiledSet], str]
    # The scans of the stage, read at the stage's reference time.
    read_scans: Callable[[ReferenceTime], StageScans]
    describe: Callable[[StageMoment, StageScans], StageDescription]
    # Keep the files the pipeline gave, as given, and return their register lines.
    keep_given: Callable[[StageFiles], list[EvidenceEntry]]


def _record(inputs: ImageStageInputs, kind: ImageStageKind, layout: OutLayout) -> AssureOutcome:
    """Evaluate the image and write the unit's record, with the run's and the unit's files locked."""
    activity, image = kind.activity, kind.image
    terms = inputs.origin.terms
    observed_at = now_rfc3339_milliseconds()
    stage_files = StageFiles(layout, STAGE, observed_at)
    binary = resolve_opa(inputs.opa_path)
    paths = RulePaths(inputs.assertion_paths, inputs.custom_policy_paths)
    compiled = inputs.origin.rules.rules(activity, STAGE, binary, paths, inputs.scratch).compiled
    run_record = open_run(
        layout,
        run_identity=terms.run_identity(local_run_id(kind.run_key(inputs.source.commit.sha, compiled))),
        content_digest=image.digest,
        environment=None,
        started_at=observed_at,
        stages=kind.scope,
        units_file=inputs.units_file,
    )
    run_id = run_record["run"]["id"]
    reference_time = stage_reference_time(terms.served, observed_at)
    # The scans are read and the record's change is built and checked before anything is evaluated or written, so a
    # refusal leaves --out as it was.
    scans = kind.read_scans(reference_time)
    described = kind.describe(StageMoment(run_id, observed_at, reference_time), scans)
    envelope, redaction, change = described.envelope, described.redaction, described.change
    provenance = provenance_of(
        run_id=run_id,
        unit=inputs.unit,
        activity=activity.name,
        source_commit=inputs.source.commit.sha,
        checked_content=checked_image(image.repository, image.digest),
        executor=inputs.executor,
        observed_at=observed_at,
        served_by=inputs.origin.reply.served_by,
    )
    evaluator = EvaluatorSetup(binary, inputs.sandbox, inputs.scratch, inputs.scratch_dir, inputs.origin.rules)
    run, ran = evaluate(
        STAGE, compiled, partial(artifact_contexts, envelope=envelope), provenance, evaluator, extra=None, settling=None
    )
    evidence = kind.keep_given(stage_files)
    evidence.extend(keep_scan_files(stage_files, scans.kept_files, inputs.policy))
    stage_dir = ensure_output_dir(stage_files.layout.stage_dir(STAGE))
    evidence.extend(
        [
            # The redacted parts that every input was cut from. The redaction report names them by their digest.
            stage_files.document(stage_dir, redaction.tree, redaction.report.subject["digest"], inputs.policy),
            *stage_files.contexts(run.contexts, inputs.policy),
            *stage_files.served_bundle(inputs.origin.rules.kept_bundle()),
            stage_files.redaction_policy(inputs.policy),
        ]
    )
    rules_and_events, written = stage_files.rules_and_events(compiled, run)
    evidence.extend(rules_and_events)
    # The scanners block covers the IaC stages' scanners, which read their reports through the artifact writer.
    # An image stage records its scans in ``change.vulnerability_scans``, not here.
    written["scanners"] = None
    source_digest = digest_of(change.model_dump(mode="json", by_alias=True))
    coverage = unit_coverage(
        activity, STAGE, source_digest, compiled, run, terms.assertions_origin, excepted_failures=()
    )
    only_a_server_decides = checks_only_a_server_decides(
        map(AssuranceEvent.model_validate, run.events),
        opened_by=run_record["run"]["opened_by"],
        stage=STAGE,
        scanner_requirements=NO_SCANNER_REQUIREMENTS,
    )
    coverage["gaps"] = in_order([*coverage["gaps"], *gap_only_a_server_fills(only_a_server_decides)])
    outcome = stage_outcome(Coverage.model_validate(coverage)).model_dump(mode="json")
    enforcement_mode = terms.enforcement_mode(STAGE)
    enforced = terms.checks_enforced_in_advisory_mode(activity, STAGE)
    stage_record = StageRecord(
        observed_at=observed_at,
        reference_time=reference_time,
        execution=ran,
        compiled=compiled,
        redaction=redaction.report.as_dict(),
        written=written,
        outcome=outcome,
        enforcement_mode=enforcement_mode,
        checks_enforced_in_advisory_mode=enforced,
        approvals=None,
        commit_review=None,
        apply_job_details=None,
        values_known_after_deployment=BLOCK,
        postponed_checks=None,
        served_exceptions=None,
        resource_redaction=None,
    ).as_dict(STAGE)
    subject = {
        "kind": "change",
        "environment": None,
        "unit": inputs.unit,
        "project_directory": inputs.project_directory,
        "project_tree": inputs.project_tree,
        "source": inputs.source.model_dump(mode="json"),
    }
    car = add_stage(
        start_record(
            run=run_record,
            unit=inputs.unit,
            subject=subject,
            change=change.model_dump(mode="json", by_alias=True),
            redaction_policy=inputs.policy,
        ),
        stage=STAGE,
        stage_record=stage_record,
        events=run.events,
        evidence=evidence,
    )
    # The record is read back as ``record verify`` will read it, before the record (``car.json``) is written.
    check_written_record(
        car, out_dir=layout.out_dir, car_file=layout.car_file, signing_keys_source=inputs.signing_keys_source
    )
    written_run = keep_stage(
        layout,
        STAGE,
        stage_record=stage_record,
        record=car,
        run=run_record,
        exit_code=outcome_exit_code(outcome),
        enforcement_mode=enforcement_mode,
        required_assertion_digest=coverage["assertions_required"]["required_assertion_digest"],
    )
    return finish(
        activity=activity,
        run=written_run,
        unit=inputs.unit,
        outcome=outcome,
        events_path=written["events"]["path"],
        enforcement_mode=enforcement_mode,
        checks_enforced_in_advisory_mode=enforced,
        production=None,
        files=stage_files,
        findings=findings_of(run.events, compiled),
        problem=None,
        waiver=None,
        checks_only_a_server_decides=only_a_server_decides,
    )


def record_image_stage(inputs: ImageStageInputs, kind: ImageStageKind) -> AssureOutcome:
    """Run the plan stage of one image change type and write the unit's record.

    The run's record and the unit's record are locked while the stage runs.
    """
    layout = OutLayout(inputs.out_dir, inputs.unit)
    ensure_output_dir(layout.unit_dir)
    with exclusive(layout.run_file), exclusive(layout.car_file):
        return _record(inputs, kind, layout)
