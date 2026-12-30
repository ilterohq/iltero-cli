"""The registry of each activity's part of a report: every entry has the whole interface and a contract name."""

from __future__ import annotations

import pytest
from iltero_schemas.change_types import ACTIVITIES

from iltero.assurance.car.report.activities.protocol import ActivityReport
from iltero.assurance.car.report.activities.registry import ACTIVITY_REPORTS

_PARTS = (
    "nothing_read_back",
    "cannot_read_back",
    "change_rows",
    "change_blocks",
    "deployment_blocks",
    "deployed",
    "code_lines",
    "match_row",
    "uncertain",
    "scan_lines",
    "vulnerability_notes",
    "reason_notes",
)


@pytest.mark.parametrize("name", sorted(ACTIVITY_REPORTS))
def test_every_activity_s_report_has_each_part_of_the_interface(name: str) -> None:
    report: ActivityReport = ACTIVITY_REPORTS[name]
    assert all(hasattr(report, part) for part in _PARTS)
    assert report.nothing_read_back and report.cannot_read_back


def test_every_activity_the_contract_names_has_a_report() -> None:
    assert set(ACTIVITY_REPORTS) == set(ACTIVITIES)
