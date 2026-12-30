"""``record verify`` and ``record report`` say, in the contract's words, when nothing shows a run's kept files were kept
where they cannot be deleted before the retention period ends."""

from __future__ import annotations

import dataclasses
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.display import DISPLAY_WORDS
from iltero_schemas.models.common.kept_file_storage import KeptFileStorage
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.vector_reports import vector_reader_signing_keys_file
from iltero_schemas.vectors.vector_run_statements import run_statement_vector_keys

from iltero.assurance.car import verified as verified_module
from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.report.collect import build_report
from iltero.assurance.car.verified import VerifyReport, verify_record
from tests.signing_keys_helper import signing_keys_source, trust_keys
from tests.unit.assurance.car.conftest import sample_record_folder

RECORD = "iac/tracked_run_deployed.json"
WORDS = DISPLAY_WORDS.notes.kept_file_storage_not_attested
NOT_ATTESTED = KeptFileStorage(
    state="not_attested",
    problem="never_attested",
    latest_check_id=None,
    latest_check_at=None,
)
NO_STORAGE = KeptFileStorage(state="no_storage", problem=None, latest_check_id=None, latest_check_at=None)


@pytest.fixture(autouse=True)
def _vector_trust(monkeypatch: pytest.MonkeyPatch) -> None:
    trusted = vector_reader_signing_keys_file(run_statement_vector_keys())
    trust_keys(monkeypatch, trusted.keys)


def _freeze(monkeypatch: pytest.MonkeyPatch, storage: KeptFileStorage | None) -> None:
    """The contract's verifier reports the storage the run statement signs. The vectors' statements all name an
    attested one, so the verifier's report is given another one here."""
    real: Callable[..., Any] = verified_module.verification_report

    def report(*args: Any, **kwargs: Any) -> Any:
        found = real(*args, **kwargs)
        statement = found.report.run_statement
        if storage is None or statement is None or statement.run is None:
            return found
        run = statement.run.model_copy(update={"kept_file_storage": storage})
        changed = found.report.model_copy(update={"run_statement": statement.model_copy(update={"run": run})})
        return dataclasses.replace(found, report=changed)

    monkeypatch.setattr(verified_module, "verification_report", report)


def _verified(tmp_path: Path, statement: bytes | None) -> VerifyReport:
    record = load_record(sample_record_folder(RECORD, tmp_path))
    return verify_record(
        record, signing_keys_source(), statement, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )


def _statement() -> bytes:
    return (Path(str(VECTORS)) / "run_statements" / RECORD).read_bytes()


def test_a_record_of_a_run_whose_storage_was_not_attested_says_the_contract_s_sentence_for_its_problem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _freeze(monkeypatch, NOT_ATTESTED)
    report = _verified(tmp_path, _statement())
    assert WORDS.not_attested["never_attested"].text in report.notes
    shown = build_report(load_record(sample_record_folder(RECORD, tmp_path / "again")), report, list_names=False)
    assert WORDS.not_attested["never_attested"].text in repr(shown.sections)


def test_a_record_of_a_run_with_no_storage_says_the_contract_s_sentence_for_no_storage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _freeze(monkeypatch, NO_STORAGE)
    assert WORDS.no_storage.text in _verified(tmp_path, _statement()).notes


def test_a_record_of_a_run_whose_storage_was_attested_says_no_such_sentence(tmp_path: Path) -> None:
    notes = _verified(tmp_path, _statement()).notes
    assert not {WORDS.no_storage.text, *(entry.text for entry in WORDS.not_attested.values())} & set(notes)


def test_a_record_verified_with_no_run_statement_says_no_such_sentence(tmp_path: Path) -> None:
    notes = _verified(tmp_path, None).notes
    assert not {WORDS.no_storage.text, *(entry.text for entry in WORDS.not_attested.values())} & set(notes)
