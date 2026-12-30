"""``iltero run close``: whom each listed item belongs to, and the words for the stages that accepted no record."""

from __future__ import annotations

from itertools import groupby
from typing import Final

from iltero.assurance.car.report.display import refused_record_sentence
from iltero.assurance.run.explain import stage_word
from iltero.cloud.models.run_close import RunCloseResponse, StageGap, UploadBudgetExceeded
from iltero.core.console import print_info, print_styled

# Why the server received a record and could not check it, as the end of a sentence about the record.
NOT_CHECKED: Final = {
    "check_did_not_finish": "its check did not finish",
    "run_ended_before_check": "the run ended before its check",
}
# What a stage that accepted no record says when the server lists nothing about it.
NOTHING_ARRIVED: Final = "No record of it arrived, or the unit never reached it."
# Whom the entries of a stage that name no unit belong to, in a run that holds units.
EVERY_UNIT: Final = "Uploads that named no unit"


def owed_by(unit: str | None) -> str:
    """Whom the items that follow belong to, in words: a unit, or the whole run when it never named one."""
    return "The whole run (it named no unit)" if unit is None else f"Unit {unit}"


def print_stage_gaps(answer: RunCloseResponse) -> None:
    """The stages that accepted no record, unit by unit, and the upload budget the run passed, if it did."""
    if answer.stage_gaps:
        print_info("Stages the server accepted no record for:")
    holds_units = any(unit.unit is not None for unit in answer.units)
    for owner, gaps in groupby(answer.stage_gaps, key=lambda gap: gap.unit):
        shared = owner is None and holds_units
        print_styled(f"{EVERY_UNIT if shared else owed_by(owner)}:", indent=2)
        for gap in gaps:
            print_styled(f"{stage_word(gap.stage)} stage:", indent=4)
            for line in _lines_of(gap, say_nothing_arrived=not shared):
                print_styled(line, indent=6)
    if answer.upload_budget_exceeded is not None:
        print_info(_budget_sentence(answer.upload_budget_exceeded))


def _lines_of(gap: StageGap, *, say_nothing_arrived: bool) -> list[str]:
    """What the server says about one stage that accepted no record, one sentence for each record or upload.

    A gap of the entries that name no unit always lists some, so it never says that nothing arrived."""
    lines = [_refused_record_line(entry.digest, entry.reason) for entry in gap.refused_records]
    lines += [f"Refused upload {entry.digest}: {entry.reason}." for entry in gap.refused_uploads]
    lines += [
        f"Record {entry.digest} was not checked: {NOT_CHECKED[entry.reason]}." for entry in gap.records_not_checked
    ]
    return lines or ([NOTHING_ARRIVED] if say_nothing_arrived else [])


def _refused_record_line(digest: str, reason: str) -> str:
    """One refused record: its digest and reason code, then the contract's sentence for a reason the contract names."""
    sentence = refused_record_sentence(reason)
    line = f"Refused record {digest}: {reason}."
    return line if sentence is None else f"{line} {sentence}"


def _budget_sentence(exceeded: UploadBudgetExceeded) -> str:
    """The one sentence that says the refusals listed may not be all of them."""
    unit = "" if exceeded.unit is None else f" for unit {exceeded.unit}"
    return (
        f"An upload of the {stage_word(exceeded.stage)} stage{unit} exceeded the run's upload limit. The server "
        f"received it at {exceeded.received_at}. The refusals listed may not be all of them."
    )
