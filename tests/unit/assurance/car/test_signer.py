"""What a reader is told about the age of the signing keys file a verification was given."""

from __future__ import annotations

from pathlib import Path

import pytest
from iltero_schemas.models.common.verification import VerificationReport
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.vector_reports import vector_reader_signing_keys_file
from iltero_schemas.vectors.vector_run_statements import run_statement_vector_keys

from iltero.assurance.bundle.signing_keys import signing_keys_file_expired
from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.signer import NO_EXPIRY_DATE, verification_file_notes
from iltero.assurance.car.verified import verify_record
from tests.signing_keys_helper import signing_keys_source, trust_keys
from tests.unit.assurance.car.conftest import sample_record_folder

RECORD = "iac/tracked_run_deployed.json"


def _signed_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> VerificationReport:
    trust_keys(monkeypatch, vector_reader_signing_keys_file(run_statement_vector_keys()).keys)
    statement = (Path(str(VECTORS)) / "run_statements" / "iac" / "tracked_run_deployed.json").read_bytes()
    return verify_record(
        load_record(sample_record_folder(RECORD, tmp_path)),
        signing_keys_source(),
        statement,
        cited_files_hold=True,
        compare_with=NO_RECORDS_TO_COMPARE,
    ).verification


def _with_file(report: VerificationReport, **changes: str | None) -> VerificationReport:
    assert report.signing_keys_file is not None
    return report.model_copy(update={"signing_keys_file": report.signing_keys_file.model_copy(update=changes)})


def test_a_file_with_no_expiry_date_is_named_as_such(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert NO_EXPIRY_DATE in verification_file_notes(_signed_report(tmp_path, monkeypatch))


def test_a_file_that_expired_before_the_check_is_said_to_have(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    report = _with_file(_signed_report(tmp_path, monkeypatch), expires_at="2026-09-02T00:00:00Z")
    file = report.signing_keys_file
    assert file is not None
    assert signing_keys_file_expired(file, downloaded_from=None) in verification_file_notes(report)


def test_a_file_issued_before_the_statement_it_checks_is_named(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    report = _with_file(_signed_report(tmp_path, monkeypatch), issued_at="2020-01-01T00:00:00Z")
    assert any(
        "2020-01-01T00:00:00Z, before a document it checks was signed" in note
        for note in verification_file_notes(report)
    )


def test_a_file_issued_after_the_statement_has_no_such_note(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    report = _with_file(_signed_report(tmp_path, monkeypatch), issued_at="2030-01-01T00:00:00Z")
    assert not any("before a document" in note for note in verification_file_notes(report))
