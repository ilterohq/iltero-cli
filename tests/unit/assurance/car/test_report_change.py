"""The change section of a record's report."""

from __future__ import annotations

from pathlib import Path

from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.report.model import Facts
from iltero.assurance.car.report.sections import change_section


def test_the_record_format_names_the_kind_as_well_as_the_api_version(recorded: Path) -> None:
    """Every document shares one apiVersion, so only the kind tells a record from another document."""
    section = change_section(load_record(recorded / "units" / "root"))
    rows = dict(row for block in section.blocks if isinstance(block, Facts) for row in block.rows)
    assert rows["Record format"] == "ChangeAssuranceRecord (iltero.com/v1)"
