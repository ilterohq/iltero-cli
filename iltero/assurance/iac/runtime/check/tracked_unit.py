"""One unit of the runtime check of a run the server opened: its files, its record, assembled and checked.

Each unit's record holds every applied identities document the server served, byte for byte, as a private file. A record
names only files of its own unit, so the units cannot share one copy.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from typing import Any

from iltero_schemas.canonical import CANONICALIZATION, canonical_bytes
from iltero_schemas.models.common.checked_content import checked_deployed_resources
from iltero_schemas.models.common.coverage import Coverage, stage_outcome
from iltero_schemas.models.common.numbered_files import NumberedFilesLimitError
from iltero_schemas.models.common.sent_documents import RECORD_LIMITS, SentDocumentLimits, within_json_shape
from iltero_schemas.models.iac.applied_identities import AppliedIdentities
from iltero_schemas.models.iac.runtime_resolution_files import (
    resolution_file_ref_id,
    resolution_files_identity,
    write_resolutions,
)
from iltero_schemas.models.iac.runtime_resolutions import READ_DOCUMENT_LIMITS
from iltero_schemas.models.iac.unread_resources import (
    NOT_NAMED,
    READ_BEFORE,
    WITHHELD,
    WITHOUT_A_CLOUD_IDENTIFIER,
    UnreadEntry,
    UnreadResources,
    selected_by,
    unread_entries,
)
from iltero_schemas.models.iac.unresolved_resources import UnresolvedResources

from iltero.assurance.bundle.build import served_stage_block
from iltero.assurance.car.build import EvidenceEntry, checked_record
from iltero.assurance.car.exit_code import outcome_exit_code
from iltero.assurance.car.written_record_check import RecordCheckError
from iltero.assurance.iac.runtime.check.coverage import tracked_runtime_coverage
from iltero.assurance.iac.runtime.check.evaluation_files import facts_of
from iltero.assurance.iac.runtime.check.reading import KeptReading, write_reading
from iltero.assurance.iac.runtime.check.record import (
    ACTIVITY,
    RUNTIME_SCOPE,
    STAGE,
    assemble_runtime_record,
    change_of,
)
from iltero.assurance.iac.runtime.check.resolution import applied_document
from iltero.assurance.iac.runtime.check.run_result import UnitResult
from iltero.assurance.iac.runtime.check.steps import keep_runtime_evidence, runtime_stage_record
from iltero.assurance.iac.runtime.check.tracked_events import TRACKED_FEWER, tracked_runtime_run
from iltero.assurance.iac.runtime.check.tracked_inputs import SharedReading
from iltero.assurance.iac.runtime.check.unresolved import document_of_unresolved, keep_unresolved_document
from iltero.assurance.run.attribution import scope_of
from iltero.assurance.run.explain import plural
from iltero.assurance.run.findings import Finding, findings_of
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.record import open_run
from iltero.assurance.run.stage import JSON_MEDIA_TYPE, StageFiles, provenance_of, stage_reference_time
from iltero.core.exceptions import EvaluatorError, InvalidInputError
from iltero.core.fs import atomic_write_private, ensure_output_dir

_IDENTITIES_FILE = "applied-identities-{unit}.json"
_RESOLUTIONS_FOLDER = "resolutions"
_MEBIBYTE = 1024 * 1024


@dataclass(frozen=True)
class PreparedUnit:
    """One unit's record, assembled and checked and not yet written, with what writing it needs."""

    layout: OutLayout
    files: StageFiles
    result: UnitResult
    reading_digest: str
    car: dict[str, Any] = field(repr=False)
    run_record: dict[str, Any]
    stage_record: dict[str, Any] = field(repr=False)
    outcome: dict[str, Any]
    required_assertion_digest: str
    findings: list[Finding] = field(repr=False)


def prepare_unit(shared: SharedReading, unit: str, layout: OutLayout) -> PreparedUnit:
    """Keep the unit's files, then assemble its record and check it. The record itself is not written."""
    inputs, terms = shared.inputs, shared.inputs.terms
    files = StageFiles(layout, STAGE, shared.observed_at)
    reading = write_reading(files, shared.checked)
    environment = terms.environment(inputs.environment, inputs.source, None)
    run_record = open_run(
        layout,
        # The server issued the id, so no local id is derived.
        run_identity=terms.run_identity(""),
        content_digest=reading.report_digest,
        environment=environment,
        started_at=shared.observed_at,
        stages=terms.stage_scope(RUNTIME_SCOPE),
        units_file=inputs.units_file,
    )
    run_id = run_record["run"]["id"]
    identities_digests = sorted(each.digest for each in inputs.applied_identities)
    provenance = provenance_of(
        run_id=run_id,
        unit=unit,
        activity=ACTIVITY.name,
        source_commit=inputs.source.commit.sha,
        checked_content=checked_deployed_resources(reading.report_digest, identities_digests),
        executor=inputs.executor,
        observed_at=shared.observed_at,
        served_by=None,
    )
    entry = next((each for each in inputs.applied_identities if each.unit == unit), None)
    unread, gaps = _unit_gaps(shared, entry)
    resources = shared.resolved.by_unit.get(unit, [])
    stage_run = tracked_runtime_run(shared.compiled, reading, resources, unread, unit, provenance)
    resolutions: dict[str, Any] = {"count": 0, "files": []}

    def keep_more() -> list[EvidenceEntry]:
        written, lines = _keep_resolutions(files, shared, unit, run_id, reading, entry)
        resolutions.update(written)
        return [*files.served_bundle(inputs.rules.kept_bundle()), *_keep_identities(files, shared), *lines]

    kept = keep_runtime_evidence(
        files,
        compiled=shared.compiled,
        policy=inputs.policy,
        reading=reading,
        events=stage_run.events,
        facts=facts_of(
            run_id=run_id,
            unit=unit,
            reading_digest=reading.report_digest,
            executor=inputs.executor,
            observed_at=shared.observed_at,
            source_commit=inputs.source.commit.sha,
            identities_digests=identities_digests,
        ),
        keep_unresolved=lambda: keep_unresolved_document(
            files,
            _sendable_list(
                document_of_unresolved(
                    run_id=run_id,
                    read_at=reading.read_at,
                    reading_digest=reading.report_digest,
                    resources=shared.resolved.unresolved,
                )
            ),
        ),
        keep_more=keep_more,
        next_step=TRACKED_FEWER,
    )
    coverage = tracked_runtime_coverage(
        ACTIVITY,
        reading.report_digest,
        shared.compiled,
        stage_run,
        terms.assertions_origin,
        resources_in_scope=len(resources),
        unit_gaps=gaps,
    )
    outcome = stage_outcome(Coverage.model_validate(coverage)).model_dump(mode="json")
    stage_record = runtime_stage_record(
        observed_at=shared.observed_at,
        reference_time=stage_reference_time(terms.served, shared.observed_at),
        bundle=served_stage_block(inputs.rules.identity),
        compiled=shared.compiled,
        reading=reading,
        written=kept.written,
        outcome=outcome,
        enforcement_mode=terms.enforcement_mode(STAGE),
        checks_enforced_in_advisory_mode=terms.checks_enforced_in_advisory_mode(ACTIVITY, STAGE),
    )
    try:
        car = assemble_runtime_record(
            layout,
            run_record=run_record,
            scope=scope_of(environment, terms.served_environment),
            project_directory=inputs.project_directory,
            project_tree=inputs.project_tree,
            source=inputs.source,
            change=change_of(
                reading,
                kept.unresolved,
                applied_identities=[each.model_dump(mode="json") for each in inputs.applied_identities],
                evaluations=kept.evaluations,
                resolutions=resolutions,
            ),
            redaction_policy=inputs.policy,
            stage_record=stage_record,
            evidence=kept.entries,
            signing_keys_source=inputs.signing_keys_source,
            next_step=TRACKED_FEWER,
        )
    except EvaluatorError as exc:
        raise defect(layout, exc) from None
    _refuse_more_than_the_server_takes(
        canonical_bytes(checked_record(car, layout.car_file)), RECORD_LIMITS, f"The record of unit {unit}"
    )
    return PreparedUnit(
        layout=layout,
        files=files,
        result=UnitResult(
            unit=unit,
            exit_code=outcome_exit_code(outcome),
            had_something_to_check=any(event["evaluation"]["status"] != "not_applicable" for event in stage_run.events),
            check_failed=coverage["status_counts"]["fail"] > 0,
            has_applied_identities=entry is not None,
        ),
        reading_digest=reading.report_digest,
        car=car,
        run_record=run_record,
        stage_record=stage_record,
        outcome=outcome,
        required_assertion_digest=coverage["assertions_required"]["required_assertion_digest"],
        findings=findings_of(stage_run.events, shared.compiled),
    )


def _sendable_list(document: UnresolvedResources) -> UnresolvedResources:
    """``document``, once it is within what the server accepts of it."""
    data = canonical_bytes(document.model_dump(mode="json", by_alias=True))
    limits = READ_DOCUMENT_LIMITS["unresolved_resources"]
    _refuse_more_than_the_server_takes(data, limits, "The list of resources that belong to no unit")
    return document


def _refuse_more_than_the_server_takes(data: bytes, limits: SentDocumentLimits, what: str) -> None:
    """Refuse what the server would refuse for its size or the values it holds. It is called before anything is sent."""
    if len(data) > limits.max_bytes or not within_json_shape(data, limits.max_values):
        raise InvalidInputError(
            f"{what} is too large to send. The server accepts at most {limits.max_bytes // _MEBIBYTE} MiB and "
            f"{limits.max_values:,} values. Nothing was sent. {TRACKED_FEWER}"
        )


def defect(layout: OutLayout, refused: EvaluatorError) -> EvaluatorError:
    """A record that fails its own check, said without the problems' words, which may hold a resource's identifier."""
    if not isinstance(refused, RecordCheckError):
        said = "The record does not meet the contract,"
    elif refused.problems is None:
        said = "A file the record keeps could not be read back,"
    else:
        said = f"The check of the record against its files found {plural(refused.problems, 'problem', 'problems')},"
    return EvaluatorError(
        f"{layout.car_file}: {said} so the CLI wrote no record. This is a defect of the CLI. Report it."
    )


def _unit_gaps(
    shared: SharedReading, entry: AppliedIdentities | None
) -> tuple[list[UnreadEntry] | None, list[dict[str, Any]]]:
    """What the reading left unseen of the unit's applied identities document, and the gaps that says."""
    if entry is None:
        return None, [{"kind": "no_applied_identities_for_the_unit"}]
    document = applied_document(entry, shared.inputs.documents)
    unread = unread_entries(document, shared.index, shared.named, shared.read_at)
    targets = [assertion.declared_target for assertion in shared.compiled.assertions]
    counted = _counts_of(unread, {each: any(selected_by(each, [t]) for t in targets) for each in unread})
    gaps: list[dict[str, Any]] = [{"kind": kind, "count": count} for kind, count in counted.listed_kinds() if count]
    if entry.later_apply_without_a_document is not None:
        gaps.append({"kind": "applied_identities_older_than_the_latest_apply"})
    return unread, gaps


def _counts_of(unread: list[UnreadEntry], selected: Mapping[UnreadEntry, bool]) -> UnreadResources:
    """The contract's counts of ``unread``, from the entries already listed, so the document is walked once."""
    found = Counter((each.why, selected[each]) for each in unread)
    return UnreadResources(
        not_named=found[NOT_NAMED, False],
        not_named_selected=found[NOT_NAMED, True],
        read_before=found[READ_BEFORE, False],
        read_before_selected=found[READ_BEFORE, True],
        without_a_cloud_identifier_selected=found[WITHOUT_A_CLOUD_IDENTIFIER, True],
        withheld_selected=found[WITHHELD, True],
    )


def _keep_identities(files: StageFiles, shared: SharedReading) -> list[EvidenceEntry]:
    """Keep every applied identities document exactly as the server served it."""
    directory = ensure_output_dir(files.layout.stage_dir(STAGE))
    entries: list[EvidenceEntry] = []
    for entry in shared.inputs.applied_identities:
        path = directory / _IDENTITIES_FILE.format(unit=entry.unit)
        atomic_write_private(path, shared.inputs.documents[entry.digest], durable=True)
        entries.append(replace(files.own_entry(path, JSON_MEDIA_TYPE), canonicalization=CANONICALIZATION))
    return entries


def _keep_resolutions(
    files: StageFiles,
    shared: SharedReading,
    unit: str,
    run_id: str,
    reading: KeptReading,
    entry: AppliedIdentities | None,
) -> tuple[dict[str, Any], list[EvidenceEntry]]:
    """Write the files that list the unit's resources. Returns the record's account of them and their register lines."""
    resolutions = shared.resolved.by_unit.get(unit, [])
    if entry is None or not resolutions:
        return {"count": 0, "files": []}, []
    identity = resolution_files_identity(run_id, unit, reading.report_digest, entry.digest)
    try:
        written = write_resolutions(resolutions, identity)
    except NumberedFilesLimitError as refused:
        raise InvalidInputError(
            f"The CLI cannot keep the resources of unit {unit} in files: {str(refused).rstrip('.')}."
        ) from None
    directory = ensure_output_dir(files.layout.stage_dir(STAGE) / _RESOLUTIONS_FOLDER)
    entries: list[EvidenceEntry] = []
    for number, data in enumerate(written.files, 1):
        path = directory / f"{number:03d}.json"
        atomic_write_private(path, data, durable=True)
        line = files.own_entry(path, JSON_MEDIA_TYPE)
        entries.append(replace(line, ref_id=resolution_file_ref_id(number), canonicalization=CANONICALIZATION))
    return written.body.model_dump(mode="json"), entries
