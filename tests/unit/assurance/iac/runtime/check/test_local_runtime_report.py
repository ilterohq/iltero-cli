"""What the report of a local runtime check says: what it read, what it could not name and what it did not check."""

from __future__ import annotations

import copy
import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.iac.runtime.check.stage import assure_runtime_check
from iltero.assurance.iac.runtime.report import IacRuntimeCheckReport
from tests.unit.assurance.iac.runtime.check.local_samples import (
    EMPTY,
    FULL,
    RAW_REPORT,
    RDS_ASSERTION,
    as_the_samples_were_run,
    stage_inputs,
)

ROW_UNRESOLVED = "Resources not resolved to any unit"
ROW_COVERED = "Accounts and regions the findings name"
ROW_UNIT = "Resources of this unit"
ROW_HIDDEN = "may not be named here"


@pytest.fixture(autouse=True)
def _the_time_and_the_contract_of_the_samples(monkeypatch: pytest.MonkeyPatch) -> None:
    as_the_samples_were_run(monkeypatch)


def _written(tmp_path: Path, report: object, **changes: Any) -> tuple[dict[str, str], str]:
    given = tmp_path / "report.ocsf.json"
    given.write_text(json.dumps(report), encoding="utf-8")
    assure_runtime_check(replace(stage_inputs(tmp_path, FULL, report=given), **changes))
    record = load_record(tmp_path / "out" / "units" / "database")
    report_part = IacRuntimeCheckReport()
    text = " ".join(block.text for block in report_part.change_blocks(record) if hasattr(block, "text"))  # type: ignore[attr-defined]
    return dict(report_part.change_rows(record)), text


def test_a_local_report_says_the_pipeline_supplied_the_report_and_the_user_named_the_environment(
    tmp_path: Path,
) -> None:
    _, text = _written(tmp_path, RAW_REPORT)
    assert "read a report that the pipeline supplied, for the environment the user named" in text
    assert "cannot tell whether the scan was filtered or incomplete" in text
    assert "read the resources deployed in the environment" not in text


def test_a_local_report_says_no_resource_could_be_tied_to_the_unit(tmp_path: Path) -> None:
    rows, _ = _written(tmp_path, RAW_REPORT)
    assert rows[ROW_UNIT] == "None. No resource could be tied to the unit."
    assert "0 resources" not in rows[ROW_UNIT]
    record = load_record(tmp_path / "out" / "units" / "database")
    assert any(
        "no resource could be tied to the unit" in line for line in IacRuntimeCheckReport().uncertain(record.car)
    )


def test_a_check_with_no_assertion_at_the_runtime_stage_says_nothing_was_checked(tmp_path: Path) -> None:
    other = tmp_path / "plan-only.yaml"
    other.write_text(
        RDS_ASSERTION.read_text(encoding="utf-8")
        .replace("stages: [runtime]", "stages: [plan]")
        .replace("ILT.IAC.RESOURCE.AWS.RDS.DEPLOYED_STORAGE_ENCRYPTED", "ACME.IAC.RESOURCE.AWS.RDS.PLAN_ONLY"),
        encoding="utf-8",
    )
    _, text = _written(tmp_path, RAW_REPORT, assertion_paths=[other])
    assert "No check was required at the runtime stage, so nothing was checked." in text
    assert "the record is incomplete" not in text


def test_a_reading_with_findings_that_could_not_be_read_says_the_list_may_be_short(tmp_path: Path) -> None:
    report = copy.deepcopy(RAW_REPORT)
    unreadable = copy.deepcopy(report[0])
    unreadable["resources"][0]["uid"] = 5
    report.append(unreadable)
    rows, _ = _written(tmp_path, report)
    assert rows[ROW_UNRESOLVED].startswith("3 resources. 1 finding had a value that redaction hid or that could not be")
    assert ROW_HIDDEN in rows[ROW_UNRESOLVED] and ROW_HIDDEN in rows[ROW_COVERED]
    assert "resources 1 finding" not in rows[ROW_UNRESOLVED]


def test_a_report_of_unmapped_findings_only_says_the_findings_are_those_of_mapped_checks(tmp_path: Path) -> None:
    report = copy.deepcopy(RAW_REPORT)
    for finding in report:
        finding["metadata"]["event_code"] = "a_check_nothing_maps"
    rows, _ = _written(tmp_path, report)
    assert rows[ROW_COVERED] == "No account or region is named by the findings of mapped checks."
    assert rows[ROW_UNRESOLVED] == "0 resources"
    assert ROW_HIDDEN not in rows[ROW_UNRESOLVED]


def test_an_empty_reading_says_none_of_its_own_without_a_hidden_warning(tmp_path: Path) -> None:
    assure_runtime_check(stage_inputs(tmp_path, EMPTY))
    record = load_record(tmp_path / "out" / "units" / "database")
    rows = dict(IacRuntimeCheckReport().change_rows(record))
    assert ROW_HIDDEN not in rows[ROW_UNRESOLVED]
