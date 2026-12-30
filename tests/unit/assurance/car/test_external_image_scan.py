"""A record of an external image scan, read by the readers of ``record verify`` and ``record report``."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path

import pytest
from iltero_schemas.change_types import EXTERNAL_IMAGE_SCAN
from iltero_schemas.models.image.naming import platform_digests_of
from iltero_schemas.vectors import kept_files_of
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.car.change import checked_content_of
from iltero.assurance.car.kept_files import record_kept_files
from iltero.assurance.car.loaded_record import Record, load_record
from iltero.assurance.car.report.activities.registry import activity_report
from iltero.assurance.image import platform_index
from iltero.assurance.image.scan.record_checks import external_image_scan_problems, scan_line, scanned_image_line
from tests.unit.assurance.car.conftest import sample_record_folder

_SAMPLES = ("image/local_run_external_scan.json", "image/tracked_run_external_scan.json")


def _record(name: str, folder: Path) -> Record:
    return load_record(sample_record_folder(name, folder))


@pytest.mark.parametrize("name", _SAMPLES)
def test_an_external_image_scan_checked_the_image_it_scanned(name: str) -> None:
    change = json.loads((Path(str(VECTORS)) / "records" / name).read_text(encoding="utf-8"))["change"]
    content = checked_content_of({"change": change})
    assert content.digest == change["image"]["digest"]
    assert content.unit_entry == {"image": {"repository": change["image"]["repository"], "digest": content.digest}}


@pytest.mark.parametrize("name", _SAMPLES)
def test_the_platforms_of_a_scanned_image_are_the_ones_its_kept_index_lists(name: str, tmp_path: Path) -> None:
    assert external_image_scan_problems(_record(name, tmp_path)) == []


def _scan_of_an_index(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, listed: list[str]) -> Record:
    """The scan sample as if it were pushed as an index that lists ``listed`` and that the record names as it is."""
    index = kept_files_of("image/local_run_build.json")["units/api/plan/image-index.json"]
    record = _record(_SAMPLES[0], tmp_path)
    change = record.car.change.model_copy(
        update={"index_evidence_ref": "plan/image-index.json", "platform_digests": listed}
    )
    monkeypatch.setattr(platform_index, "kept_file", lambda _record, _ref_id: index)
    return dataclasses.replace(record, car=record.car.model_copy(update={"change": change}))


_PLATFORMS = platform_digests_of(kept_files_of("image/local_run_build.json")["units/api/plan/image-index.json"])


def test_a_scanned_image_whose_platforms_are_the_kept_index_s_has_no_problem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert external_image_scan_problems(_scan_of_an_index(tmp_path, monkeypatch, _PLATFORMS)) == []


def test_a_scanned_image_whose_platforms_are_not_the_kept_index_s_is_a_problem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    problems = external_image_scan_problems(_scan_of_an_index(tmp_path, monkeypatch, _PLATFORMS[:1]))
    assert [problem.where for problem in problems] == ["change.platform_digests"]


@pytest.mark.parametrize("name", _SAMPLES)
def test_a_scan_keeps_the_files_of_its_vulnerability_scans(name: str, tmp_path: Path) -> None:
    record = _record(name, tmp_path)
    scans = record.car.change.vulnerability_scans.scans
    assert scans, "the sample is expected to hold a scan"
    files = record_kept_files(record)
    assert len(files.reports) == len({scan.report_evidence_ref for scan in scans if scan.report_evidence_ref})


@pytest.mark.parametrize("name", _SAMPLES)
def test_record_verify_says_what_was_scanned_and_that_nothing_was_built(name: str, tmp_path: Path) -> None:
    record = _record(name, tmp_path)
    image = scanned_image_line(record.car) or ""
    assert "@sha256:" in image and ("read from the kept index" in image or "pushed as one manifest" in image)
    assert "no build commit, no attestation and no test report" in scan_line(record.car)


@pytest.mark.parametrize("name", _SAMPLES)
def test_a_report_of_a_scan_names_the_image_and_deploys_nothing(name: str, tmp_path: Path) -> None:
    record = _record(name, tmp_path)
    report = activity_report(record.car)
    rows = dict(report.change_rows(record))
    assert set(rows) == {"Image", "Scan"}
    assert not report.deployed(record.car)
    assert report.match_row(record.car) is None
    assert all(line.startswith("Plan stage: ") for line in report.scan_lines(record.car))


def test_the_contract_names_the_external_image_scan_activity() -> None:
    assert EXTERNAL_IMAGE_SCAN.name == "external_image_scan"
