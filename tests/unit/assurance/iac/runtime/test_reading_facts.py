"""The facts about a runtime check's reading that the report gives: its age, its scanner and the ranges it allows."""

from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest
from iltero_schemas.models.common.assertion import Stage

from iltero.assurance.car.loaded_record import Record
from iltero.assurance.iac.runtime.kept_files import reading_files
from iltero.assurance.iac.runtime.reading_facts import allowed_ranges, reading_age, reading_rows
from tests.unit.assurance.car.runtime_vector_helpers import TRACKED, record_of
from tests.unit.assurance.iac.runtime.unmatched_helpers import _change, _damage


@pytest.fixture
def served(tmp_path: Path) -> Record:
    return record_of(TRACKED, tmp_path)


def _rows(record: Record) -> dict[str, str]:
    change = _change(record)
    return dict(reading_rows(record, change, reading_files(record, change)))


def _with_scanner_version(record: Record, version: str) -> Record:
    scanners = record.car.stages["runtime"].scanners
    assert scanners is not None
    changed = scanners.reports[0].model_copy(update={"tool_version": version})
    stage = record.car.stages["runtime"].model_copy(
        update={"scanners": scanners.model_copy(update={"reports": [changed]})}
    )
    return dataclasses.replace(
        record, car=record.car.model_copy(update={"stages": {**record.car.stages, "runtime": stage}})
    )


def test_the_facts_of_a_reading_when_the_stage_ran(served: Record) -> None:
    rows = _rows(served)
    assert rows["Age of the reading when the stage ran"] == "3 minutes 11 seconds"
    assert rows["Scanner version"] == "prowler 5.53.0"
    assert rows["Versions the mappings allow"] == ">=5.53,<5.54"
    assert rows["Findings of the report"] == (
        "3 read, 0 hidden by redaction or unreadable, 0 had no mapped check, 0 about an account or a region"
    )


def test_an_old_reading_is_marked_with_a_warning() -> None:
    read = "2026-12-04T10:00:00Z"
    assert reading_age(read, "2026-12-04T16:00:00Z") == "6 hours"
    assert reading_age(read, "2026-12-04T15:59:00Z") == "5 hours 59 minutes"
    assert reading_age(read, "2026-12-04T16:00:01Z") == (
        "6 hours 1 second. WARNING: this is older than 6 hours, so the reading may not show what is deployed now."
    )
    assert reading_age(read, "2026-12-04T10:00:00.5Z") == "1 second"
    assert reading_age(None, read) == "Not known. The reading gives no time."
    assert reading_age(read, "2026-12-04T09:00:00Z") == "The reading is dated 1 hour after the stage ran."


def test_a_scanner_version_outside_the_allowed_range_is_named(served: Record) -> None:
    rows = _rows(_with_scanner_version(served, "5.60.0"))
    assert rows["Versions the mappings allow"] == ">=5.53,<5.54 (this version is outside it)"


def test_the_ranges_name_only_the_scanner_and_the_stage(served: Record) -> None:
    (mapping,) = reading_files(served, _change(served)).mappings
    assert allowed_ranges([mapping], "prowler") == [">=5.53,<5.54"]
    assert allowed_ranges([mapping], "checkov") == []
    entries = mapping.spec.assertion_mappings
    elsewhere = [
        each.model_copy(
            update={"scanner_checks": [item.model_copy(update={"stage": Stage.PLAN}) for item in each.scanner_checks]}
        )
        for each in entries
    ]
    moved = mapping.model_copy(update={"spec": mapping.spec.model_copy(update={"assertion_mappings": elsewhere})})
    assert allowed_ranges([moved], "prowler") == []


def _mapping_path(record: Record) -> Path:
    scanners = record.car.stages["runtime"].scanners
    assert scanners is not None
    return record.root / scanners.scanner_check_mappings[0].copy_path


def test_a_missing_mapping_copy_says_the_ranges_are_not_readable_in_full(served: Record) -> None:
    _mapping_path(served).unlink()
    row = _rows(served)["Versions the mappings allow"]
    assert (
        row == "Not readable in full: 1 applied mapping is missing, altered or unreadable, so other ranges may apply."
    )


def test_an_altered_mapping_copy_says_the_ranges_are_not_readable_in_full(served: Record) -> None:
    path = _mapping_path(served)
    path.write_bytes(path.read_bytes().replace(b">=5.53,<5.54", b">=5.0,<6"))
    assert "Not readable in full: 1 applied mapping is missing" in _rows(served)["Versions the mappings allow"]
    assert ">=5.0,<6" not in _rows(served)["Versions the mappings allow"]


def test_one_unreadable_mapping_of_two_leaves_the_other_range_and_says_so(served: Record) -> None:
    scanners = served.car.stages["runtime"].scanners
    assert scanners is not None
    (used,) = scanners.scanner_check_mappings
    gone = used.model_copy(update={"copy_path": "units/database/runtime/no-such-mapping.json"})
    stage = served.car.stages["runtime"].model_copy(
        update={"scanners": scanners.model_copy(update={"scanner_check_mappings": [used, gone]})}
    )
    record = dataclasses.replace(
        served, car=served.car.model_copy(update={"stages": {**served.car.stages, "runtime": stage}})
    )
    row = _rows(record)["Versions the mappings allow"]
    assert row == (
        ">=5.53,<5.54. Not readable in full: 1 applied mapping is missing, altered or unreadable, "
        "so other ranges may apply."
    )


def test_the_findings_row_says_not_counted_when_the_observations_cannot_be_read(served: Record) -> None:
    scanners = served.car.stages["runtime"].scanners
    assert scanners is not None
    _damage(served, scanners.reports[0].observations, "missing")
    row = _rows(served)["Findings of the report"]
    assert row.startswith("3 read, 0 hidden by redaction or unreadable. The counts of findings with no mapped check")
    assert "not counted" in row and "had no mapped check," not in row


def test_the_findings_row_adds_results_about_other_inputs_only_when_there_are_some(served: Record) -> None:
    scanners = served.car.stages["runtime"].scanners
    assert scanners is not None
    changed = scanners.reports[0].model_copy(update={"results_about_other_inputs": 4, "malformed_results": 1})
    stage = served.car.stages["runtime"].model_copy(
        update={"scanners": scanners.model_copy(update={"reports": [changed]})}
    )
    record = dataclasses.replace(
        served, car=served.car.model_copy(update={"stages": {**served.car.stages, "runtime": stage}})
    )
    assert (
        "3 read, 1 hidden by redaction or unreadable, 4 about other inputs, 0 had no mapped check"
        in _rows(record)["Findings of the report"]
    )
