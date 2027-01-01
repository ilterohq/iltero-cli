"""What the record of a runtime check holds, and how it is written.

A runtime check writes into a folder that holds no run and no file an earlier check left for the unit. Its record holds
the reading that was kept and what the check covered. A record whose file would be larger than ``record verify`` reads
is refused before any record file is written.
"""

from __future__ import annotations

from typing import Any, Final

from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.categories.common.shipped import RESOURCE_CATEGORIES_DIGEST
from iltero_schemas.change_types import IAC_RUNTIME_CHECK
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.context_parts import OrganizationScope, Source
from iltero_schemas.models.common.reference_time import ReferenceTime
from iltero_schemas.redaction.common.policy import RedactionPolicy

from iltero.assurance.bundle.signing_keys import SigningKeysSource
from iltero.assurance.car.build import EvidenceEntry, add_stage, checked_record, start_record
from iltero.assurance.car.exit_code import outcome_exit_code
from iltero.assurance.car.record_package import MAX_MEMBER_BYTES
from iltero.assurance.car.written_record_check import check_written_record
from iltero.assurance.iac.run.kept_scans import scan_report_block, scanner_pin_digest_of
from iltero.assurance.iac.runtime.check.evaluation_files import CHECK_FEWER
from iltero.assurance.iac.runtime.check.reading import KeptReading
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.stage import keep_stage
from iltero.assurance.run.stage_scope import StageScope
from iltero.core.exceptions import InvalidInputError, UsageError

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


def execution_block(reading: KeptReading, bundle: dict[str, Any] | None) -> dict[str, Any]:
    """The stage's ``execution`` part. No policy check runs at the stage. ``bundle`` names the served bundle the checks
    came from, in a run the server opened."""
    return {
        "evaluator": None,
        "bundle": bundle,
        "reason": NO_POLICY_CHECK,
        "detail": _NO_REPORT if reading.is_empty else _DECIDED_FROM_THE_REPORT,
    }


def refuse_a_folder_in_use(layout: OutLayout) -> None:
    """Refuse an ``--out`` that holds a run, or files an earlier run left for this unit. The stage's own lock file is
    not a file an earlier run left."""
    own_lock = f"{layout.car_file.name}.lock"
    holds_files = layout.unit_dir.is_dir() and any(path.name != own_lock for path in layout.unit_dir.iterdir())
    if layout.run_file.exists() or layout.car_file.exists() or holds_files:
        raise UsageError(
            f"{layout.out_dir} already holds a run, or files an earlier check left for the unit {layout.unit!r}. "
            "A runtime check requires a folder that holds none. Give a new folder with --out."
        )


def scanners_block(reading: KeptReading) -> dict[str, Any] | None:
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


def change_of(
    reading: KeptReading,
    unresolved: EvidenceEntry,
    *,
    applied_identities: list[dict[str, Any]],
    evaluations: dict[str, Any],
    resolutions: dict[str, Any],
) -> dict[str, Any]:
    """The record's ``change``: what the reading covered, and which resources were resolved and evaluated."""
    return {
        "activity": ACTIVITY.name,
        "read_at": reading.read_at,
        "reading_covers": [covers.model_dump(mode="json") for covers in reading.reading_covers],
        "applied_identities": applied_identities,
        "evaluations": evaluations,
        "resolutions": resolutions,
        "unresolved_resources_digest": unresolved.digest,
        "drift_check": None,
        "resource_categories_digest": RESOURCE_CATEGORIES_DIGEST,
    }


def _refuse_a_record_too_large(car: dict[str, Any], layout: OutLayout, next_step: str) -> None:
    """Refuse a record whose ``car.json`` is larger than ``record verify`` reads. Nothing has written it yet."""
    size = len(canonical_bytes(checked_record(car, layout.car_file)))
    if size > MAX_MEMBER_BYTES:
        raise InvalidInputError(
            f"The record would take {size} bytes, and record verify reads at most {MAX_MEMBER_BYTES} bytes of it. "
            f"{next_step}"
        )


def assemble_runtime_record(
    layout: OutLayout,
    *,
    run_record: dict[str, Any],
    scope: OrganizationScope,
    project_directory: str,
    project_tree: dict[str, str],
    source: Source,
    change: dict[str, Any],
    redaction_policy: RedactionPolicy,
    stage_record: dict[str, Any],
    evidence: list[EvidenceEntry],
    signing_keys_source: SigningKeysSource,
    next_step: str = CHECK_FEWER,
) -> dict[str, Any]:
    """Assemble the unit's record and check it, and write nothing.

    ``scope`` names the environment the reading was taken from. ``signing_keys_source`` gives the keys that the
    finished record is checked with.
    """
    environment = scope.environment
    subject = {
        "kind": "change",
        "environment": None if environment is None else environment.model_dump(mode="json", by_alias=True),
        "unit": layout.unit,
        "project_directory": project_directory,
        "project_tree": project_tree,
        "source": source.model_dump(mode="json"),
    }
    car = add_stage(
        start_record(
            run=run_record,
            unit=layout.unit,
            subject=subject,
            change=change,
            redaction_policy=redaction_policy,
        ),
        stage=STAGE,
        stage_record=stage_record,
        events=None,
        evidence=evidence,
    )
    _refuse_a_record_too_large(car, layout, next_step)
    check_written_record(car, out_dir=layout.out_dir, car_file=layout.car_file, signing_keys_source=signing_keys_source)
    return car


def with_reference_time(
    layout: OutLayout,
    car: dict[str, Any],
    stage_record: dict[str, Any],
    reference_time: ReferenceTime,
    next_step: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """The assembled record and its stage record, judged at ``reference_time`` in place of the time they were assembled
    with.

    The record's form and size are checked again. The files it keeps are not read again: the reference time is named in
    the stage of the record only, and in no kept file, so nothing a file check compares has changed.
    """
    timed_stage = {**stage_record, "reference_time": reference_time.model_dump(mode="json")}
    timed = {**car, "stages": {**car["stages"], STAGE.value: timed_stage}}
    _refuse_a_record_too_large(timed, layout, next_step)
    return timed, timed_stage


def keep_runtime_record(
    layout: OutLayout,
    car: dict[str, Any],
    *,
    run_record: dict[str, Any],
    stage_record: dict[str, Any],
    outcome: dict[str, Any],
    enforcement_mode: str,
    required_assertion_digest: str,
) -> dict[str, Any]:
    """Write a record that was assembled and checked. Returns the run's ``run.json`` as written.

    A code ``run_record`` already gives the runtime stage is kept when it ranks higher than the unit's own.
    """
    return keep_stage(
        layout,
        STAGE,
        stage_record=stage_record,
        record=car,
        run=run_record,
        exit_code=outcome_exit_code(outcome),
        enforcement_mode=enforcement_mode,
        required_assertion_digest=required_assertion_digest,
    )
