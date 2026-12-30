"""The report's headline: a verdict never stands alone when the evidence behind it has gaps."""

from __future__ import annotations

from pathlib import Path

from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.report.collect import GAPS_LISTED, build_report
from iltero.assurance.car.verified import verify_record
from tests.signing_keys_helper import signing_keys_source


def test_the_headline_names_the_leading_gap_and_where_every_gap_is_listed(recorded: Path) -> None:
    record = load_record(recorded / "units" / "root")
    status = build_report(
        record,
        verify_record(record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE),
        list_names=False,
    ).status
    (leading, *_) = record.car.evidence_status.reasons
    assert f"The evidence has gaps: at the plan stage, {leading.detail}." in status
    assert GAPS_LISTED in status


def test_whole_evidence_adds_no_gap_sentence(recorded: Path) -> None:
    record = load_record(recorded / "units" / "root")
    whole = record.car.evidence_status.model_copy(update={"value": "whole", "reasons": []})
    changed = record.__class__(**{**record.__dict__, "car": record.car.model_copy(update={"evidence_status": whole})})
    assert (
        GAPS_LISTED
        not in build_report(
            changed,
            verify_record(
                record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
            ),
            list_names=False,
        ).status
    )
