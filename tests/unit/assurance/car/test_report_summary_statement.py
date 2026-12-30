"""The summary of a record whose files verify but whose run statement does not hold for it."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.vector_reports import vector_reader_signing_keys_file
from iltero_schemas.vectors.vector_run_statements import run_statement_vector_keys

from iltero import cli
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_helper import trust_keys
from tests.unit.assurance.car.conftest import sample_record_folder

RECORD = "iac/tracked_run_deployed.json"
OTHER = "iac/tracked_run_post_verify.json"


@pytest.fixture(autouse=True)
def _vector_trust(monkeypatch: pytest.MonkeyPatch) -> None:
    trusted = vector_reader_signing_keys_file(run_statement_vector_keys())
    trust_keys(monkeypatch, trusted.keys)


def test_summary_of_a_record_whose_run_statement_does_not_hold_has_the_failed_heading_and_a_nonzero_exit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = sample_record_folder(RECORD, tmp_path)
    statement = tmp_path / "statement.json"
    statement.write_bytes((Path(str(VECTORS)) / "run_statements" / OTHER).read_bytes())
    monkeypatch.setattr(
        sys, "argv", ["iltero", "record", "report", str(path), "--summary", "--statement", str(statement)]
    )
    code = cli._run()
    output = capsys.readouterr().out
    assert code == ExitCode.INTEGRITY_FAILED
    assert output.startswith("## ✗ The run statement given does not verify, or does not match this record")
