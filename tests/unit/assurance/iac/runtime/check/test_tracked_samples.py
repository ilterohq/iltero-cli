"""The runtime check of a run the server opened writes the contract's samples, byte for byte."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest
from iltero_schemas.models.common.car import CAR

from iltero.assurance.car.report.model import Paragraph
from iltero.assurance.iac.runtime.report import CANNOT_TELL_FILTERED_SENTENCE, IacRuntimeCheckReport
from tests.unit.assurance.iac.runtime.check.tracked_samples import MAIN, SAMPLES, inputs_of, run_check, sample
from tests.written_vectors import assert_reproduced_with_its_files


@pytest.mark.parametrize("name", SAMPLES)
def test_the_record_and_its_files_are_byte_for_byte_the_contract_sample(
    tmp_path: Path, as_the_tracked_samples: None, name: str
) -> None:
    given = sample(name)
    run_check(inputs_of(given, tmp_path), on_time=given.unit)
    assert_reproduced_with_its_files(tmp_path / "out" / "units" / given.unit, f"iac/{name}.json")


def test_the_report_of_a_tracked_runtime_record_says_the_pipeline_supplied_the_scanners_report(
    tmp_path: Path, as_the_tracked_samples: None
) -> None:
    given = sample(MAIN)
    run_check(inputs_of(given, tmp_path))
    car = CAR.model_validate_json((tmp_path / "out" / "units" / given.unit / "car.json").read_bytes())
    (paragraph,) = IacRuntimeCheckReport().change_blocks(SimpleNamespace(car=car))  # type: ignore[arg-type]
    assert isinstance(paragraph, Paragraph)
    assert paragraph.text.startswith("The pipeline supplied the scanner's report")
    assert CANNOT_TELL_FILTERED_SENTENCE in paragraph.text
