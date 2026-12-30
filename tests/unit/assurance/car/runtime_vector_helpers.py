"""What the tests of a runtime check's record share: the contract's sample records and the keys that verify them."""

from __future__ import annotations

from pathlib import Path

import pytest
from iltero_schemas.models.iac.runtime_resolutions import READ_DOCUMENT_LIMITS
from iltero_schemas.vectors.vector_reports import vector_reader_signing_keys_file
from iltero_schemas.vectors.vector_signing_keys import vector_signing_keys

from iltero.assurance.car.loaded_record import Record, load_record
from tests.signing_keys_helper import trust_keys
from tests.unit.assurance.car.conftest import sample_record_folder

READ_AT = "Read at (as the scanner's report states)"
TRACKED = "iac/tracked_run_runtime_check"
LOCAL = "iac/local_run_runtime_check"


def record_of(name: str, folder: Path) -> Record:
    """The contract's sample record ``name``, laid out under ``folder`` with every file it kept."""
    return load_record(sample_record_folder(f"{name}.json", folder).parent)


def never_read(path: Path) -> tuple[str, ...]:
    raise AssertionError("a compiled rule is re-derived, never read back by the evaluator")


def trusting_the_vector_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make the reader trust the keys the contract's vectors are signed with."""
    trusted = vector_reader_signing_keys_file(vector_signing_keys())
    trust_keys(monkeypatch, trusted.keys)


def one_byte_limits(only: str | None = None) -> dict[str, object]:
    """The limits of the documents a reader reads, with each (or only ``only``) allowing one byte."""
    return {
        name: type(limit)(max_bytes=1, max_values=limit.max_values) if only in (None, name) else limit
        for name, limit in READ_DOCUMENT_LIMITS.items()
    }
