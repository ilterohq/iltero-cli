"""How a runtime check record's kept documents are read: up to the limits the contract gives, one byte past the size
the evidence register gives, and refused when one is there but cannot be opened or is a link.

Every record here is read from the contract's installed vectors.
"""

from __future__ import annotations

import dataclasses
import os
import sys
from pathlib import Path

import pytest
from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck

from iltero.assurance.car.loaded_record import Record, load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.verified import verify_record
from iltero.assurance.iac.runtime import kept_files as runtime_kept_files_module
from iltero.core.exceptions import InvalidInputError
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_helper import signing_keys_source
from tests.unit.assurance.car.runtime_vector_helpers import (
    TRACKED,
    one_byte_limits,
    record_of,
    trusting_the_vector_keys,
)


def test_the_runtime_documents_are_read_up_to_the_limits_the_contract_gives(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record = record_of(TRACKED, tmp_path)
    change = record.car.change
    assert isinstance(change, IacRuntimeCheck)
    assert set(runtime_kept_files_module.kept_identities(record, change)) != set()
    monkeypatch.setattr(runtime_kept_files_module, "READ_DOCUMENT_LIMITS", one_byte_limits())
    kept = runtime_kept_files_module.kept_identities(record, change)
    assert kept and all(len(data) <= 2 for data in kept.values())


def _with_register_sizes(record: Record, sizes: dict[str, int]) -> Record:
    """``record`` with the sizes its evidence register gives the files named by digest in ``sizes``."""
    refs = [
        ref.model_copy(update={"size_bytes": sizes[ref.digest]}) if ref.digest in sizes else ref
        for ref in record.car.evidence_refs
    ]
    return dataclasses.replace(record, car=record.car.model_copy(update={"evidence_refs": refs}))


def test_an_identities_document_longer_than_the_register_says_is_read_one_byte_over_the_register_size(
    tmp_path: Path,
) -> None:
    record = record_of(TRACKED, tmp_path)
    change = record.car.change
    assert isinstance(change, IacRuntimeCheck)
    applied = {entry.digest for entry in change.applied_identities}
    understated = _with_register_sizes(record, dict.fromkeys(applied, 3))
    kept = runtime_kept_files_module.kept_identities(understated, change)
    assert applied <= set(kept)
    assert all(len(kept[digest]) == 4 for digest in applied)


def test_an_unresolved_resources_document_longer_than_the_register_says_is_refused(tmp_path: Path) -> None:
    record = record_of(TRACKED, tmp_path)
    change = record.car.change
    assert isinstance(change, IacRuntimeCheck)
    named = change.unresolved_resources_digest
    assert runtime_kept_files_module.reading_files(record, change).unresolved is not None
    size = next(ref.size_bytes for ref in record.car.evidence_refs if ref.digest == named)
    understated = _with_register_sizes(record, {named: size - 1})
    assert runtime_kept_files_module.reading_files(understated, change).unresolved is None


_KEPT_DOCUMENTS = {
    "applied_identities": lambda change: change.applied_identities[0].digest,
    "unresolved_resources": lambda change: change.unresolved_resources_digest,
}


def _kept_path(record: Record, document: str) -> Path:
    change = record.car.change
    assert isinstance(change, IacRuntimeCheck)
    digest = _KEPT_DOCUMENTS[document](change)
    return record.root / next(ref.path for ref in record.car.evidence_refs if ref.digest == digest)


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no read permission bits to remove")
@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="the superuser reads any file")
@pytest.mark.parametrize("document", _KEPT_DOCUMENTS)
def test_a_kept_document_that_is_there_but_cannot_be_opened_stops_the_command(document: str, tmp_path: Path) -> None:
    record = record_of(TRACKED, tmp_path)
    change = record.car.change
    assert isinstance(change, IacRuntimeCheck)
    path = _kept_path(record, document)
    path.chmod(0)
    try:
        with pytest.raises(InvalidInputError) as refused:
            runtime_kept_files_module.kept_identities(record, change)
    finally:
        path.chmod(0o600)
    assert refused.value.code is ExitCode.INVALID_INPUT


@pytest.mark.skipif(sys.platform == "win32", reason="a link needs a privilege on Windows")
@pytest.mark.parametrize("document", _KEPT_DOCUMENTS)
def test_a_kept_document_that_is_a_link_is_refused_by_the_contract_for_its_length(
    document: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trusting_the_vector_keys(monkeypatch)
    record = record_of(TRACKED, tmp_path)
    path = _kept_path(record, document)
    real = path.with_name("real-document.json")
    real.write_bytes(path.read_bytes())
    path.unlink()
    path.symlink_to(real)
    result = verify_record(
        load_record(tmp_path), signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )
    assert any("is not as long as the evidence register says" in problem.message for problem in result.problems)
    assert result.exit_code is ExitCode.INTEGRITY_FAILED


@pytest.mark.parametrize("document", ["resource_identities", "unresolved_resources"])
def test_a_runtime_document_over_the_limit_of_its_kind_fails_verification_with_exit_nine(
    document: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The CLI reads a document one byte past its register size at most, and the contract refuses that document for its
    length."""
    trusting_the_vector_keys(monkeypatch)
    monkeypatch.setattr(runtime_kept_files_module, "READ_DOCUMENT_LIMITS", one_byte_limits(document))
    result = verify_record(
        record_of(TRACKED, tmp_path),
        signing_keys_source(),
        None,
        cited_files_hold=True,
        compare_with=NO_RECORDS_TO_COMPARE,
    )
    named = {
        "resource_identities": "change.applied_identities.0",
        "unresolved_resources": "change.unresolved_resources_digest",
    }[document]
    assert named in [problem.where for problem in result.problems]
    assert result.exit_code is ExitCode.INTEGRITY_FAILED
