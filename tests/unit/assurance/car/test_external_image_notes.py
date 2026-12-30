"""The vulnerability notes of records that involve an external image: its scan and the deployments that accept it."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from iltero_schemas.display import DISPLAY_WORDS
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.vector_reports import vector_reader_signing_keys_file
from iltero_schemas.vectors.vector_run_statements import run_statement_vector_keys

from iltero.assurance.car.kept_files import record_kept_files
from iltero.assurance.car.loaded_record import Record, load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.report.activities.registry import activity_report
from iltero.assurance.car.verified import verify_record
from iltero.assurance.car.vulnerability_notes import VulnerabilityNotes, vulnerability_notes
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_helper import signing_keys_source, trust_keys
from tests.unit.assurance.car.conftest import sample_record_folder

NO_CRITICAL_OR_HIGH_AT_DEPLOY = "ILT.IMAGE.CHANGE.VULNERABILITIES.NO_CRITICAL_OR_HIGH_AT_DEPLOY"
AGE = "The oldest vulnerability database, the Grype vulnerability database, had an age at the check, in whole days, of "
LIMIT = "The age limit, in days, was 7; no verified run statement that names who set it was read."
# What the age limit says when a verified run statement names who set it: the server's default.
LIMIT_FROM_THE_SERVER_DEFAULT = "The age limit, in days, was 7, set by the server's default."
ACCEPTED = "tracked_run_deploy_accepted_by_its_digest"
NOT_SCANNED = DISPLAY_WORDS.notes.external_image_not_scanned.text
SCANNED = DISPLAY_WORDS.notes.external_image_scanned.text


@pytest.fixture(autouse=True)
def _vector_trust(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every check trusts the development keys, as a reader of the vectors does."""
    trusted = vector_reader_signing_keys_file(run_statement_vector_keys())
    trust_keys(monkeypatch, trusted.keys)


def _notes(name: str, tmp_path: Path, statement: str | None = None) -> VulnerabilityNotes:
    """The notes of the sample record ``name`` once it verified, read with the run statement ``statement`` if given."""
    record = load_record(sample_record_folder(f"image/{name}.json", tmp_path))
    given = None if statement is None else (Path(str(VECTORS)) / "run_statements" / "image" / statement).read_bytes()
    verified = verify_record(
        record, signing_keys_source(), given, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )
    assert verified.exit_code is ExitCode.OK
    return vulnerability_notes(record, verified)


def _record(name: str, tmp_path: Path) -> Record:
    return load_record(sample_record_folder(f"image/{name}.json", tmp_path))


def _scan_run_note(name: str) -> str:
    """The contract's sentence about the scan run the sample record ``name`` accepted, filled from the record."""
    document = json.loads((Path(str(VECTORS)) / "records" / "image" / f"{name}.json").read_text(encoding="utf-8"))
    accepted = document["change"]["accepted_external_image"]
    scan = accepted["scan"]
    return DISPLAY_WORDS.notes.external_image_scan.scan_run.text.format(
        scan_run_id=scan["run_id"],
        pipeline_definition_path=scan["verified_source"]["pipeline_definition"]["path"],
        pipeline_definition_repository=scan["verified_source"]["pipeline_definition"]["repository"],
        ci_repository=scan["verified_source"]["repository"],
        scan_run_count=accepted["scan_runs"]["count"],
        run_ids_digest=accepted["scan_runs"]["run_ids_digest"],
    )


@pytest.mark.parametrize("name", ["tracked_run_external_scan", "tracked_run_external_scan_with_a_high_finding"])
def test_an_external_image_scan_has_the_age_of_its_oldest_database_and_its_age_limit(name: str, tmp_path: Path) -> None:
    assert _notes(name, tmp_path).stage_notes == (f"{AGE}0.", LIMIT)


def test_an_external_image_scan_has_no_line_beside_a_check(tmp_path: Path) -> None:
    assert _notes("tracked_run_external_scan_with_a_high_finding", tmp_path).finding_lines == {}


def test_a_deployment_of_an_external_image_has_the_age_of_its_oldest_database_and_its_age_limit(
    tmp_path: Path,
) -> None:
    name = f"{ACCEPTED}_with_a_scan"
    assert _notes(name, tmp_path).stage_notes == (SCANNED, _scan_run_note(name), f"{AGE}2.", LIMIT)


def test_a_deployment_of_an_external_image_whose_database_is_too_old_has_its_age(tmp_path: Path) -> None:
    name = f"{ACCEPTED}_with_a_scan_whose_database_is_too_old"
    assert _notes(name, tmp_path).stage_notes == (SCANNED, _scan_run_note(name), f"{AGE}17.", LIMIT)


def test_a_deployment_of_an_external_image_with_an_excepted_finding_names_the_exception(tmp_path: Path) -> None:
    name = f"{ACCEPTED}_with_an_excepted_finding"
    notes = _notes(name, tmp_path)
    assert notes.stage_notes == (SCANNED, _scan_run_note(name), f"{AGE}2.", LIMIT)
    lines = notes.finding_lines
    assert [line.text() for line in lines[NO_CRITICAL_OR_HIGH_AT_DEPLOY]] == [
        "Vulnerability CVE-2026-100290 in glibc-2.44 2.44-r26 (platform not named): "
        "not met, excepted by exc_0101 until 2027-02-01T00:00:00Z."
    ]


def test_a_deployment_of_an_external_image_with_no_scan_run_says_it_was_not_scanned_and_nothing_more(
    tmp_path: Path,
) -> None:
    """The notes are built from the record without ``record verify``. The sample's drift check names a placeholder
    container digest that its kept files do not show, so it fails verify until the contract's sample is corrected."""
    record = _record(ACCEPTED, tmp_path)
    notes = activity_report(record.car).vulnerability_notes(record, record_kept_files(record), None)
    assert notes == (NOT_SCANNED,)


@pytest.mark.parametrize(
    ("name", "statement", "age"),
    [
        ("tracked_run_external_scan", "tracked_run_external_scan.json", "0"),
        (f"{ACCEPTED}_with_a_scan", f"{ACCEPTED}_with_a_scan.json", "2"),
    ],
)
def test_a_verified_run_statement_names_the_server_default_as_who_set_the_age_limit(
    name: str, statement: str, age: str, tmp_path: Path
) -> None:
    notes = _notes(name, tmp_path, statement).stage_notes
    # The age is followed at once by the limit. A scan whose database came from a mirror has more notes after them.
    at = notes.index(f"{AGE}{age}.")
    assert notes[at + 1] == LIMIT_FROM_THE_SERVER_DEFAULT


def test_a_deployment_of_an_external_image_names_the_scans_it_cites_without_a_build_record(tmp_path: Path) -> None:
    record = _record(f"{ACCEPTED}_with_a_scan", tmp_path)
    (line,) = activity_report(record.car).scan_lines(record.car)[:1]
    assert line.startswith("Pre-deploy stage: ") and "scan of platform image sha256:" in line
    assert "build record" not in line


def test_a_deployment_of_an_external_image_names_the_acceptance_and_the_scan_run_not_a_build_run(
    tmp_path: Path,
) -> None:
    record = _record(f"{ACCEPTED}_with_a_scan", tmp_path)
    rows = dict(activity_report(record.car).change_rows(record))
    assert "Build run" not in rows
    assert rows["Accepted external image"] == "external-image-acceptance-1"
    assert rows["Scan run"] == "22fe58b2-529e-5ad0-b7a2-ea83a70b7a2c"


def test_a_deployment_of_an_external_image_with_no_scan_run_says_so_in_its_rows(tmp_path: Path) -> None:
    record = _record(ACCEPTED, tmp_path)
    rows = dict(activity_report(record.car).change_rows(record))
    assert rows["Scan run"].startswith("None.")


def test_a_deployment_of_an_external_image_has_no_note_that_a_gap_comes_from_the_build(tmp_path: Path) -> None:
    record = _record(f"{ACCEPTED}_with_a_scan", tmp_path)
    assert activity_report(record.car).reason_notes(record.car) == {}
