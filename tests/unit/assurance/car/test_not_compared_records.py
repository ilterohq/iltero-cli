"""``record verify`` and ``record report`` say how many other records of the unit the run statement accepts."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from iltero_schemas.statement import RUN_STATEMENT_FILE_NAME, read_run_statement
from iltero_schemas.statement.envelope import read_envelope
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.vector_reports import vector_reader_signing_keys_file
from iltero_schemas.vectors.vector_run_statements import run_statement_vector_keys

from iltero import cli
from iltero.assurance.car.loaded_record import Record, load_record
from iltero.assurance.car.other_accepted_records import NOT_COMPARED, with_not_compared_note
from iltero.assurance.car.record_package import read_record, record_package_name, write_record_package
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.verified import VerifyReport, verify_record
from iltero.assurance.run.explain import plural
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_helper import signing_keys_source, trust_keys
from tests.unit.assurance.car.conftest import sample_record_folder

RECORD = "iac/tracked_run_deployed.json"
STATEMENT = Path(str(VECTORS)) / "run_statements" / RECORD


@pytest.fixture(autouse=True)
def _vector_trust(monkeypatch: pytest.MonkeyPatch) -> None:
    trusted = vector_reader_signing_keys_file(run_statement_vector_keys())
    trust_keys(monkeypatch, trusted.keys)


def _others_accepted(unit: str = "root") -> int:
    """How many records besides the record itself the sample statement accepts for ``unit``, counted by the test. The
    sample record is among them."""
    predicate = read_run_statement(read_envelope(STATEMENT.read_bytes()).payload).predicate
    digests = {
        each.digest
        for found in predicate.units
        if found.unit == unit
        for stage in found.stages
        for each in stage.accepted_records
    }
    return len(digests) - 1


def _note(count: int) -> str:
    return NOT_COMPARED.format(records=plural(count, "other record", "other records"))


def _noted(record: Record, statement: bytes | None) -> VerifyReport:
    report = verify_record(
        record, signing_keys_source(), statement, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )
    return with_not_compared_note(report, record, statement)


def test_the_sample_statement_accepts_other_records_of_the_unit() -> None:
    assert _others_accepted() > 0


def test_a_verified_statement_that_accepts_other_records_gets_a_note_with_their_number(tmp_path: Path) -> None:
    record = load_record(sample_record_folder(RECORD, tmp_path))
    report = _noted(record, STATEMENT.read_bytes())
    assert _note(_others_accepted(record.car.unit)) in report.notes
    assert report.exit_code is ExitCode.OK


def test_a_record_checked_without_a_statement_gets_no_such_note(tmp_path: Path) -> None:
    record = load_record(sample_record_folder(RECORD, tmp_path))
    report = _noted(record, None)
    assert not any("other record" in note and "accepts" in note for note in report.notes)


def _run(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str]:
    monkeypatch.setattr(sys, "argv", ["iltero", "record", *argv])
    code = cli._run()
    captured = capsys.readouterr()
    return code, " ".join((captured.out + captured.err).split())


@pytest.mark.parametrize("output_format", ["text", "json"])
def test_record_verify_says_the_other_accepted_records_are_not_compared(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], output_format: str
) -> None:
    path = sample_record_folder(RECORD, tmp_path)
    code, output = _run(
        monkeypatch, capsys, "verify", str(path), "--statement", str(STATEMENT), "--format", output_format
    )
    assert code == ExitCode.OK
    assert " ".join(_note(_others_accepted()).split()) in output


def test_record_report_says_the_other_accepted_records_are_not_compared(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = sample_record_folder(RECORD, tmp_path)
    code, output = _run(monkeypatch, capsys, "report", str(path), "--statement", str(STATEMENT))
    assert code == ExitCode.OK
    assert " ".join(_note(_others_accepted()).split()) in output


def test_a_statement_that_does_not_accept_the_record_gets_no_note(tmp_path: Path) -> None:
    record = load_record(sample_record_folder(RECORD, tmp_path))
    other = (Path(str(VECTORS)) / "run_statements" / "iac/tracked_run_post_verify.json").read_bytes()
    report = _noted(record, other)
    assert report.verification.trust_level.level != "policy_enforced"
    assert not any("this command does not compare" in note.lower() for note in report.notes)


def test_a_record_package_leaves_out_its_own_unpackaged_digest_when_it_counts_the_others(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = sample_record_folder(RECORD, tmp_path / "folder")
    car, _ = read_record(path)
    package = write_record_package(
        car, source_root=path.parent, dest=tmp_path / "out" / record_package_name(car)
    ).directory
    (package.parent / RUN_STATEMENT_FILE_NAME).write_bytes(STATEMENT.read_bytes())
    assert load_record(package).unpackaged_paths is not None
    code, output = _run(monkeypatch, capsys, "verify", str(package))
    assert code == ExitCode.OK
    assert " ".join(_note(_others_accepted(car.unit)).split()) in output
