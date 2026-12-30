"""What a unit says about the other records of its unit and run that its record was compared with."""

from __future__ import annotations

from typing import Any

from iltero_schemas.models.common.report_unit_records import (
    MAX_UNIT_RECORDS,
    UnitRecordDisagreement,
    UnitRecordRef,
    UnitRecordsFinding,
)

from iltero.assurance.car.audit_package.other_records import exit_code_of
from iltero.assurance.car.audit_package.unit_result import UnitResult
from iltero.assurance.run.explain import plural
from iltero.core.exit_codes import ExitCode

COMPARED_AND_AGREES = "It was compared with {records} of its unit and run. They agree."
COMPARED_AND_DISAGREES = "It was compared with {records} of its unit and run. These records disagree:"
BETWEEN_OTHERS = "This disagreement is between other records, so it does not fail this record."
WITH_A_RECORD_THAT_DOES_NOT_COUNT = (
    "This disagreement involves a record that does not count at any stage of the unit, so it does not fail this record."
)


def _not_failing(unit: UnitResult) -> list[tuple[UnitRecordDisagreement, str]]:
    """Each disagreement that does not fail the record, with the sentence that says why. The contract decides whether a
    disagreement fails the record. The sentence says whether the record under verification is one side of it."""
    found = None if unit.report is None else unit.report.verification.unit_records
    if found is None or unit.report is None:
        return []
    # The contract's report names a trust root exactly when a run statement verified.
    verified = unit.report.verification.trust_root is not None
    mine = next(each.digest for each in found.compared if each.under_verification)
    return [
        (each, WITH_A_RECORD_THAT_DOES_NOT_COUNT if mine in (each.record, each.reference) else BETWEEN_OTHERS)
        for each in found.disagreements
        if not found.model_copy(update={"disagreements": [each]}).fails_the_record(verified)
    ]


NO_FOLDER_SENTENCES = (
    "This accepted record of the unit is not in the package: {records}. No folder was given with --cited-files, so "
    "the CLI did not compare it.",
    "These {count} accepted records of the unit are not in the package: {records}. No folder was given with "
    "--cited-files, so the CLI did not compare them.",
)
NOT_GIVEN_SENTENCES = (
    "This accepted record of the unit is in neither the package nor the --cited-files folder, so the CLI did not "
    "compare it: {records}.",
    "These {count} accepted records of the unit are in neither the package nor the --cited-files folder, so the CLI "
    "did not compare them: {records}.",
)
NOT_READ_SENTENCES = (
    "The CLI did not read this accepted record of the unit, because it compares at most {limit} other records: "
    "{records}.",
    "The CLI did not read these {count} accepted records of the unit, because it compares at most {limit} other "
    "records: {records}.",
)
UNIT_FAILS = "This unit fails for the reasons given with it."
CONFLICTING_UPLOADS_SENTENCES = (
    "The run statement lists {count} upload that conflicted with a record that counts. The CLI does not compare it, "
    "and it does not count.",
    "The run statement lists {count} uploads that conflicted with a record that counts. The CLI does not compare "
    "them, and they do not count.",
)
UNIT_NOT_FULLY_CHECKED = "This unit is not fully checked, because an accepted record of the unit was not compared."


def _named(records: list[UnitRecordRef]) -> str:
    return ", ".join(f"{each.digest} (stage {each.stage.value})" for each in records)


def _sentence_for(templates: tuple[str, str], records: list[UnitRecordRef]) -> list[str]:
    if not records:
        return []
    return [templates[len(records) != 1].format(count=len(records), limit=MAX_UNIT_RECORDS, records=_named(records))]


def _finding(unit: UnitResult) -> UnitRecordsFinding | None:
    return None if unit.report is None else unit.report.verification.unit_records


def _wrong_files(unit: UnitResult) -> list[tuple[UnitRecordRef, str, str]]:
    """Each file given for an accepted record that is not that record, from the contract's report, with the code and the
    sentence the contract gives for it."""
    found = _finding(unit)
    if found is None or unit.other_records is None or not found.accepted_records_with_a_wrong_file:
        return []
    why = {each.digest: each for each in unit.other_records.found.problems}
    return [(ref, why[ref.digest].reason, why[ref.digest].problem) for ref in found.accepted_records_with_a_wrong_file]


def other_records_notes(unit: UnitResult) -> list[str]:
    """What the unit says about the accepted records of its unit that were not compared, in whole sentences, and the
    sentence that says what that does to the unit."""
    found = _finding(unit)
    if found is None:
        return []
    notes = [problem for _, _, problem in _wrong_files(unit)]
    folder_given = unit.other_records is not None and unit.other_records.folder_given
    templates = NOT_GIVEN_SENTENCES if folder_given else NO_FOLDER_SENTENCES
    notes += _sentence_for(templates, list(found.accepted_records_not_given or ()))
    notes += _sentence_for(NOT_READ_SENTENCES, list(found.accepted_records_not_read or ()))
    uploads = 0 if unit.other_records is None else unit.other_records.conflicting_uploads
    if uploads:
        notes.append(CONFLICTING_UPLOADS_SENTENCES[uploads != 1].format(count=uploads))
    if unit.exit_code is ExitCode.INTEGRITY_FAILED:
        notes.append(UNIT_FAILS)
    elif exit_code_of(found) is ExitCode.COVERAGE_GAP:
        notes.append(UNIT_NOT_FULLY_CHECKED)
    return notes


def other_records_lines(unit: UnitResult) -> list[str]:
    """The lines under a record's claims: how many other records it was compared with, where they disagree, and which
    accepted records of its unit were not compared and why. A record whose comparison was not made says nothing."""
    if unit.other_records is None:
        return []
    found = _finding(unit)
    lines: list[str] = []
    if found is not None and len(found.compared) > 1:
        records = plural(len(found.compared) - 1, "other record", "other records")
        if found.disagreements:
            lines.append(COMPARED_AND_DISAGREES.format(records=records))
            why = {id(each): said for each, said in _not_failing(unit)}
            for each in found.disagreements:
                lines.append(f"- {each.sentence}")
                if id(each) in why:
                    lines.append(f"  {why[id(each)]}")
        else:
            lines.append(COMPARED_AND_AGREES.format(records=records))
    lines.extend(other_records_notes(unit))
    return lines


def _ref_json(ref: UnitRecordRef) -> dict[str, str]:
    return {"stage": ref.stage.value, "digest": ref.digest}


def other_records_json(unit: UnitResult) -> dict[str, Any] | None:
    """The other accepted records of a unit as JSON, or ``None`` when the comparison was not made: how many records the
    run statement accepts besides this one, how many were compared, each one not given, each file given that is not the
    record it was given for with the contract's code, each one left unread, the sentences the text shows, and each
    disagreement that does not fail the record with the sentence that says why."""
    found = _finding(unit)
    if unit.other_records is None or found is None:
        return None
    not_given = list(found.accepted_records_not_given or ())
    not_read = list(found.accepted_records_not_read or ())
    wrong = _wrong_files(unit)
    compared = len(found.compared) - 1
    return {
        "other_accepted_records": compared + len(not_given) + len(wrong) + len(not_read),
        "compared": compared,
        "conflicting_uploads": unit.other_records.conflicting_uploads,
        "not_given": [_ref_json(each) for each in not_given],
        "wrong_files": [{**_ref_json(ref), "reason": reason} for ref, reason, _ in wrong],
        "not_read": [_ref_json(each) for each in not_read],
        "notes": other_records_notes(unit),
        "disagreements_that_do_not_fail": [
            {"record": each.record, "reference": each.reference, "reason": each.reason.value, "why": said}
            for each, said in _not_failing(unit)
        ],
    }
