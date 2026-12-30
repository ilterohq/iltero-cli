"""The runtime stage of a check run on a developer's machine: keep the reading, list what could not be decided, record.

The pipeline ran the scanner and gave its report, or said that the scanner wrote none. The stage keeps that reading
redacted, lists the resources it names, and writes the unit's record. No applied identities were served to a local run,
so no resource belongs to a unit and no check is decided. The record says so, and the process exits with a code that
is never 0.

Two things are checked before the record is written. A folder that already holds files is refused, first before the
stage takes its locks and again under them, because an earlier run that stopped midway may have left some. A record
whose file, or whose cited files together, would be larger than ``record verify`` reads is refused too.

The record lists no event. The evaluations are kept in numbered files beside it, and the record holds a row for each
check and the first evaluations that did not pass.

A refusal that comes after the reading was kept leaves files behind. They are the kept report, its observations, the
copies of the scanner check mapping, and, when the refusal comes later, the redaction policy, the compiled rules and
the list of unresolved resources. The evaluation files are measured before the stage writes any of those other files,
so a limit of the files, or files too large on their own, leaves only the reading behind. The size all the files may
hold together is checked before any evaluation file is written, so a refusal for it leaves none. A later refusal,
because the record itself is too large or because the written record does not pass its own check, leaves the
evaluation files behind with the others. None of these files is a record. No ``car.json``, ``run.json``,
``unit.json`` or ``stage.json`` is written, and the next check refuses the folder, so it is never reused.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from iltero_schemas.canonical import canonical_bytes, local_runtime_check_run_id, now_rfc3339_milliseconds
from iltero_schemas.categories.common.shipped import RESOURCE_CATEGORIES_DIGEST
from iltero_schemas.change_types import IAC_RUNTIME_CHECK
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.checked_content import checked_deployed_resources
from iltero_schemas.models.common.context_parts import Source
from iltero_schemas.models.common.coverage import Coverage, stage_outcome
from iltero_schemas.models.common.event import Executor
from iltero_schemas.redaction.common.policy import RedactionPolicy

from iltero.assurance.bundle.signing_keys import SigningKeysSource
from iltero.assurance.car.build import EvidenceEntry, add_stage, checked_record, start_record
from iltero.assurance.car.coverage import required_assertion_digest
from iltero.assurance.car.exit_code import outcome_exit_code
from iltero.assurance.car.record_package import MAX_MEMBER_BYTES
from iltero.assurance.car.written_record_check import check_written_record
from iltero.assurance.evaluation.compile import CompiledSet
from iltero.assurance.evaluation.opa_binary import resolve_opa
from iltero.assurance.iac.run.kept_scans import Redaction, scan_report_block, scanner_pin_digest_of
from iltero.assurance.iac.run.scanner_check_mappings import ProjectScannerCheckMapping
from iltero.assurance.iac.runtime.check.coverage import local_runtime_coverage
from iltero.assurance.iac.runtime.check.evaluation_files import (
    facts_of,
    measure_evaluation_files,
    refuse_files_too_large,
    write_evaluation_files,
    writer_of,
)
from iltero.assurance.iac.runtime.check.events import local_runtime_run
from iltero.assurance.iac.runtime.check.reading import KeptReading, keep_reading
from iltero.assurance.iac.runtime.check.unresolved import keep_unresolved_resources
from iltero.assurance.run.attribution import scope_of
from iltero.assurance.run.findings import findings_of
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.origin import RulePaths, RunOrigin, local_origin
from iltero.assurance.run.record import open_run
from iltero.assurance.run.stage import (
    AssureOutcome,
    StageFiles,
    finish,
    keep_stage,
    provenance_of,
    runner_time,
)
from iltero.assurance.run.stage_record import StageRecord
from iltero.assurance.run.stage_scope import StageScope
from iltero.core.exceptions import InvalidInputError, UsageError
from iltero.core.fs import ensure_output_dir, exclusive

STAGE: Final = Stage.RUNTIME
ACTIVITY: Final = IAC_RUNTIME_CHECK
# A runtime check has its runtime stage only, and leaves none out.
RUNTIME_SCOPE: Final = StageScope(ACTIVITY, tuple(ACTIVITY.stages), ())
# Why the stage ran no policy check, as the record says it.
NO_POLICY_CHECK: Final = "no_policy_check_at_the_stage"
_DECIDED_FROM_THE_REPORT: Final = (
    "the checks of the runtime stage are decided from the scanner's report, so no policy check ran"
)
_NO_REPORT: Final = "the pipeline said the scanner wrote no report, so no policy check ran"


@dataclass(frozen=True)
class RuntimeCheckInputs:
    """Everything the stage is given. The command resolves it, and the stage never reads options."""

    # The scanner that read the deployed resources, the report it wrote, and the project's own scanner check mapping.
    # ``report`` is ``None`` when the pipeline says the scanner wrote none.
    scanner: str
    report: Path | None
    scanner_check_mapping: ProjectScannerCheckMapping | None
    assertion_paths: list[Path]
    # Hand-written policy the project declares, and the evaluator that reads it. A policy declared for the runtime stage
    # is refused, because the scanner decides the results of that stage.
    custom_policy_paths: list[Path]
    opa_path: Path | None
    policy: RedactionPolicy
    source: Source
    # The project's folder relative to the repository's root, and its git tree at the commit.
    project_directory: str
    project_tree: dict[str, str]
    # The environment the reading was taken from, as the user named it.
    environment: str
    executor: Executor
    unit: str
    out_dir: Path
    scratch: Path
    # The units file the project declares, as the run records it; ``None`` without one.
    units_file: dict[str, Any] | None
    # Gives the keys that the finished record is checked with.
    signing_keys_source: SigningKeysSource


def _refuse_a_folder_in_use(layout: OutLayout) -> None:
    """Refuse an ``--out`` that holds a run, or files an earlier run left for this unit. The stage's own lock file is
    not a file an earlier run left."""
    own_lock = f"{layout.car_file.name}.lock"
    holds_files = layout.unit_dir.is_dir() and any(path.name != own_lock for path in layout.unit_dir.iterdir())
    if layout.run_file.exists() or layout.car_file.exists() or holds_files:
        raise UsageError(
            f"{layout.out_dir} already holds a run, or files an earlier check left for the unit {layout.unit!r}. "
            "A runtime check requires a folder that holds none. Give a new folder with --out."
        )


def _compiled(inputs: RuntimeCheckInputs, origin: RunOrigin) -> CompiledSet:
    """The rules of the runtime stage. No policy engine runs at this stage. The contract refuses a hand-written policy
    declared for it, but the stage still looks for the evaluator when the project declares some, to read it."""
    binary = resolve_opa(inputs.opa_path) if inputs.custom_policy_paths else None
    paths = RulePaths(inputs.assertion_paths, inputs.custom_policy_paths)
    return origin.rules.rules(ACTIVITY, STAGE, binary, paths, inputs.scratch).compiled


def _run_id(reading: KeptReading, inputs: RuntimeCheckInputs, compiled: CompiledSet, observed_at: str) -> str:
    """The id a local run takes from what its first check was made of, as the contract defines it."""
    return local_runtime_check_run_id(
        reading_digest=reading.report_digest,
        environment=inputs.environment,
        commit=inputs.source.commit.sha,
        assertions_digest=required_assertion_digest(compiled),
        scanner_check_mapping_digests=[applied.copy.digest for applied in reading.mappings],
        observed_at=observed_at,
    )


def _scanners_block(reading: KeptReading) -> dict[str, Any] | None:
    """The stage's ``scanners`` part: the mappings applied and the one report kept. ``None`` for the empty reading."""
    if reading.scan is None:
        return None
    reports = [scan_report_block(reading.scan)]
    return {
        "scanner_check_mappings": [applied.as_dict() for applied in reading.mappings],
        "scanner_requirements": [],
        "scanner_requirements_declared_in": None,
        "reports": reports,
        "scanner_pin_digest": scanner_pin_digest_of(reports),
        "redacted_plan": None,
        "local_exceptions": None,
    }


def _change_of(reading: KeptReading, unresolved: EvidenceEntry, evaluations: dict[str, Any]) -> dict[str, Any]:
    """The record's ``change``: what the reading covered. A local run resolves no resource and lists none."""
    return {
        "activity": ACTIVITY.name,
        "read_at": reading.read_at,
        "reading_covers": [covers.model_dump(mode="json") for covers in reading.reading_covers],
        "applied_identities": [],
        "evaluations": evaluations,
        "resolutions": {"count": 0, "files": []},
        "unresolved_resources_digest": unresolved.digest,
        "drift_check": None,
        "resource_categories_digest": RESOURCE_CATEGORIES_DIGEST,
    }


def _refuse_a_record_too_large(car: dict[str, Any], layout: OutLayout) -> None:
    """Refuse a record whose ``car.json`` is larger than ``record verify`` reads. Nothing has written it yet."""
    size = len(canonical_bytes(checked_record(car, layout.car_file)))
    if size > MAX_MEMBER_BYTES:
        raise InvalidInputError(
            f"The record would take {size} bytes, and record verify reads at most {MAX_MEMBER_BYTES} bytes of it. "
            "Check fewer assertions."
        )


def _record(inputs: RuntimeCheckInputs, layout: OutLayout) -> AssureOutcome:
    """Keep the reading, list what the run could not decide, and write the unit's record."""
    origin = local_origin(advisory=False)
    terms = origin.terms
    observed_at = now_rfc3339_milliseconds()
    files = StageFiles(layout, STAGE, observed_at)
    compiled = _compiled(inputs, origin)
    reading = keep_reading(
        files,
        tool=inputs.scanner,
        report=inputs.report,
        project_mapping=inputs.scanner_check_mapping,
        redaction=Redaction(inputs.policy, (), terms.digests),
    )
    run_record = open_run(
        layout,
        run_identity=terms.run_identity(_run_id(reading, inputs, compiled, observed_at)),
        content_digest=reading.report_digest,
        environment=inputs.environment,
        started_at=observed_at,
        stages=RUNTIME_SCOPE,
        units_file=inputs.units_file,
    )
    run_id = run_record["run"]["id"]
    provenance = provenance_of(
        run_id=run_id,
        unit=inputs.unit,
        activity=ACTIVITY.name,
        source_commit=inputs.source.commit.sha,
        checked_content=checked_deployed_resources(reading.report_digest, []),
        executor=inputs.executor,
        observed_at=observed_at,
        served_by=None,
    )
    # Too many evaluations are refused here, before the stage writes any file of its own.
    run = local_runtime_run(compiled, reading, provenance)
    facts = facts_of(
        run_id=run_id,
        unit=inputs.unit,
        reading_digest=reading.report_digest,
        executor=inputs.executor,
        observed_at=observed_at,
        source_commit=inputs.source.commit.sha,
    )
    # The evaluation files are measured now, so a check whose files the contract refuses, or that are too large on
    # their own, leaves nothing of the stage's own behind.
    writer = writer_of(run.events, facts)
    measured = measure_evaluation_files(writer)
    unresolved = keep_unresolved_resources(files, reading, run_id)
    rules, written = files.rules(compiled)
    before_evaluations = [
        files.redaction_policy(inputs.policy),
        *rules,
    ]
    after_evaluations = [
        *(applied.copy for applied in reading.mappings),
        *(reading.scan.entries if reading.scan is not None else (reading.report,)),
        unresolved,
    ]
    refuse_files_too_large([*before_evaluations, *after_evaluations], measured)
    evidence = [*before_evaluations, *write_evaluation_files(files, writer, measured), *after_evaluations]
    # A runtime check names no events file: its evaluations are in the files above.
    written["events"] = None
    written["scanners"] = _scanners_block(reading)
    coverage = local_runtime_coverage(ACTIVITY, reading.report_digest, compiled, run, terms.assertions_origin)
    outcome = stage_outcome(Coverage.model_validate(coverage)).model_dump(mode="json")
    enforcement_mode = terms.enforcement_mode(STAGE)
    enforced = terms.checks_enforced_in_advisory_mode(ACTIVITY, STAGE)
    stage_record = StageRecord(
        observed_at=observed_at,
        reference_time=runner_time(observed_at),
        execution={
            "evaluator": None,
            "bundle": None,
            "reason": NO_POLICY_CHECK,
            "detail": _NO_REPORT if reading.is_empty else _DECIDED_FROM_THE_REPORT,
        },
        compiled=compiled,
        redaction=reading.redaction,
        written=written,
        outcome=outcome,
        enforcement_mode=enforcement_mode,
        checks_enforced_in_advisory_mode=enforced,
        approvals=None,
        commit_review=None,
        apply_job_details=None,
        values_known_after_deployment=None,
        postponed_checks=None,
        served_exceptions=None,
        resource_redaction=None,
    ).as_dict(STAGE)
    environment = scope_of(inputs.environment, None).environment
    subject = {
        "kind": "change",
        "environment": None if environment is None else environment.model_dump(mode="json", by_alias=True),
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
            change=_change_of(reading, unresolved, writer.body.model_dump(mode="json")),
            redaction_policy=inputs.policy,
        ),
        stage=STAGE,
        stage_record=stage_record,
        events=None,
        evidence=evidence,
    )
    _refuse_a_record_too_large(car, layout)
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
        activity=ACTIVITY,
        run=written_run,
        unit=inputs.unit,
        outcome=outcome,
        events_path=None,
        enforcement_mode=enforcement_mode,
        checks_enforced_in_advisory_mode=enforced,
        production=None,
        files=files,
        findings=findings_of(run.events, compiled),
        # Every evaluation of a local run is not evaluated, so the stage's own counts give exit 6, never 0.
        problem=None,
        waiver=None,
        checks_only_a_server_decides=(),
    )


def assure_runtime_check(inputs: RuntimeCheckInputs) -> AssureOutcome:
    """Run the runtime stage of a local check and write the unit's record.

    The run's record and the unit's record are locked while the stage runs.
    """
    layout = OutLayout(inputs.out_dir, inputs.unit)
    _refuse_a_folder_in_use(layout)
    ensure_output_dir(layout.unit_dir)
    with exclusive(layout.run_file), exclusive(layout.car_file):
        # Another check may have finished between the first look and the locks.
        _refuse_a_folder_in_use(layout)
        return _record(inputs, layout)
