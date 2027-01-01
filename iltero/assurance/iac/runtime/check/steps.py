"""The steps of a runtime stage that a local run and a run the server opened share: keeping the stage's files beside its
evaluations, and writing what the stage says of itself."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from iltero_schemas.models.common.reference_time import ReferenceTime
from iltero_schemas.models.iac.runtime_evaluation_writing import RecordFacts
from iltero_schemas.redaction.common.policy import RedactionPolicy

from iltero.assurance.car.build import EvidenceEntry
from iltero.assurance.evaluation.compile import CompiledSet
from iltero.assurance.iac.runtime.check.evaluation_files import (
    measure_evaluation_files,
    refuse_files_too_large,
    write_evaluation_files,
    writer_of,
)
from iltero.assurance.iac.runtime.check.reading import KeptReading
from iltero.assurance.iac.runtime.check.record import STAGE, execution_block, scanners_block
from iltero.assurance.run.stage import StageFiles
from iltero.assurance.run.stage_record import StageRecord


@dataclass(frozen=True)
class RuntimeEvidence:
    """The files a runtime stage kept, and what the record says of them."""

    # The register line of every file.
    entries: list[EvidenceEntry]
    # The part of the stage record that says where the stage's own files are.
    written: dict[str, Any]
    # The record's account of its numbered files of evaluations.
    evaluations: dict[str, Any]
    unresolved: EvidenceEntry


def keep_runtime_evidence(
    files: StageFiles,
    *,
    compiled: CompiledSet,
    policy: RedactionPolicy,
    reading: KeptReading,
    events: list[dict[str, Any]],
    facts: RecordFacts,
    keep_unresolved: Callable[[], EvidenceEntry],
    keep_more: Callable[[], list[EvidenceEntry]],
    next_step: str,
) -> RuntimeEvidence:
    """Keep the stage's files and its evaluations.

    ``keep_unresolved`` writes the document of the resources that belong to no unit, and ``keep_more`` writes the files
    only one kind of run keeps. ``next_step`` is what the user does when the files are too large. The evaluation files
    are measured before the stage writes any file of its own, so a check they alone refuse leaves only the reading.
    """
    writer = writer_of(events, facts)
    measured = measure_evaluation_files(writer, next_step)
    unresolved = keep_unresolved()
    rules, written = files.rules(compiled)
    others = [
        files.redaction_policy(policy),
        *rules,
        *keep_more(),
        *(applied.copy for applied in reading.mappings),
        *(reading.scan.entries if reading.scan is not None else (reading.report,)),
        unresolved,
    ]
    refuse_files_too_large(others, measured, next_step)
    entries = [*others, *write_evaluation_files(files, writer, measured)]
    # A runtime check names no events file: its evaluations are in the numbered files.
    written["events"] = None
    written["scanners"] = scanners_block(reading)
    return RuntimeEvidence(entries, written, writer.body.model_dump(mode="json"), unresolved)


def runtime_stage_record(
    *,
    observed_at: str,
    reference_time: ReferenceTime,
    bundle: dict[str, Any] | None,
    compiled: CompiledSet,
    reading: KeptReading,
    written: dict[str, Any],
    outcome: dict[str, Any],
    enforcement_mode: str,
    checks_enforced_in_advisory_mode: list[str] | None,
) -> dict[str, Any]:
    """What a runtime stage writes about itself. It reads no approval, plan, apply or exception."""
    return StageRecord(
        observed_at=observed_at,
        reference_time=reference_time,
        execution=execution_block(reading, bundle),
        compiled=compiled,
        redaction=reading.redaction,
        written=written,
        outcome=outcome,
        enforcement_mode=enforcement_mode,
        checks_enforced_in_advisory_mode=checks_enforced_in_advisory_mode,
        approvals=None,
        commit_review=None,
        apply_job_details=None,
        values_known_after_deployment=None,
        postponed_checks=None,
        served_exceptions=None,
        resource_redaction=None,
    ).as_dict(STAGE)
