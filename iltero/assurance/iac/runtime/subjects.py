"""The resources a runtime check's rule is about.

In a run the server opened, the record's resolution files list the resources that resolve to its unit.
``resolved_subjects`` says which of them each rule's target selects. A run the tool opened resolves no resource to a
unit, so its record lists no resolution. Each resource the report names of a type a rule selects is then a subject of
that rule, known by its cloud identifier alone. ``local_subjects`` picks them from the reading ``kept_reading`` takes
from the kept report. The contract says which resources a target selects. ``kept_targets`` finds each rule's target in
the files the record kept.
"""

from __future__ import annotations

from iltero_schemas.categories.common.shipped import categories_of_digest
from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
from iltero_schemas.models.common.assertion import Stage, Target, TechnicalAssertion
from iltero_schemas.models.iac.runtime_resolutions import (
    named_of_a_selected_type,
    selected_resolutions,
    typed_resolutions,
)
from iltero_schemas.models.iac.scanner_check_mapping import checks_to_run
from iltero_schemas.models.iac.scanner_evidence_reading import kept_mappings
from iltero_schemas.models.iac.scanner_reports.prowler_reading import ProwlerReading
from iltero_schemas.models.iac.scanner_reports.readers import TOOL_READINGS

from iltero.assurance.car.assertion_index import cited_index
from iltero.assurance.car.kept_files import record_kept_files
from iltero.assurance.car.loaded_record import Problem, Record
from iltero.assurance.car.resolutions import Resolutions
from iltero.assurance.iac.runtime.kept_files import runtime_kept_files
from iltero.assurance.iac.runtime.reading import reading_is_empty


def kept_reading(record: Record, change: IacRuntimeCheck) -> ProwlerReading | None:
    """What the report the runtime stage kept covers and names, or ``None`` when the stage's files do not give it. The
    contract reports each such file as a problem of its own."""
    files = runtime_kept_files(record, change).as_kept_files()
    scanners = record.car.stages[Stage.RUNTIME].scanners
    if scanners is None or len(scanners.reports) != 1:
        return None
    report = scanners.reports[0]
    mappings = kept_mappings(scanners, files, "", [])
    document = files.reports.get(report.report_digest)
    if document is None or len(mappings) != len(scanners.scanner_check_mappings) or report.tool not in TOOL_READINGS:
        return None
    try:
        return TOOL_READINGS[report.tool](document, checks_to_run(mappings, report.tool, Stage.RUNTIME))
    except ValueError:
        return None


def kept_targets(record: Record, stage: Stage, assertion_ids: tuple[str, ...]) -> dict[str, Target]:
    """The target of each named rule, read from the rule's assertion among the files the record kept. A runtime check
    evaluates no rule written by hand in Rego, so only assertions are read. A rule whose document is not kept, or is not
    an assertion, is left out. The scope check then reports it as having no kept target."""
    index = cited_index(record, stage)
    if isinstance(index, Problem):
        return {}
    documents = record_kept_files(record).assertions
    found: dict[str, Target] = {}
    for entry in index.assertions:
        document = documents.get(entry.document_digest)
        if entry.id not in assertion_ids or document is None:
            continue
        try:
            found[entry.id] = TechnicalAssertion.model_validate(document).spec.target
        except ValueError:
            continue
    return found


def local_subjects(
    record: Record, change: IacRuntimeCheck, targets: dict[str, Target], assertion_ids: tuple[str, ...]
) -> dict[str, set[str]] | None:
    """The subjects of each rule in a run the tool opened, which resolves no resource to a unit. Each resource the kept
    report names of a type a rule selects is a subject, by its cloud identifier alone. An empty reading names none.
    ``None`` when the kept files do not give the reading."""
    if reading_is_empty(record.car):
        return {assertion_id: set() for assertion_id in assertion_ids}
    reading = kept_reading(record, change)
    if reading is None:
        return None
    table = categories_of_digest(change.resource_categories_digest)
    return {
        assertion_id: set(named_of_a_selected_type(targets[assertion_id], reading, table))
        for assertion_id in assertion_ids
    }


def resolved_subjects(
    targets: dict[str, Target],
    assertion_ids: tuple[str, ...],
    resolutions: Resolutions | None,
) -> dict[str, set[str]] | None:
    """The subjects of each rule in a run the server opened. They are the addresses of the resources that the record
    resolves to its unit, as its resolution files gave them (``resolutions``), and that the rule's target selects.
    ``None`` when the files do not give every resolution."""
    if resolutions is None:
        return None
    typed = typed_resolutions(resolutions)
    return {
        assertion_id: {each.resolution.address for each in selected_resolutions(targets[assertion_id], typed)}
        for assertion_id in assertion_ids
    }
