"""The note on a file issued before a document was signed reads the time each verified document was signed."""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

from iltero.assurance.car.audit_package import render as package_render
from iltero.assurance.car.run_list import render as run_list_render
from tests.unit.assurance.car.audit_package.packages import run_cli, verify_argv
from tests.unit.assurance.car.audit_package.population_cases import CASES, case_files
from tests.unit.assurance.car.run_list.vectors import CHAIN_CASES, run_runs, trust_for, write_envelope


def _times_given(monkeypatch: pytest.MonkeyPatch, module: Any) -> list[str]:
    """Every signing time the notes of ``module`` are made from."""
    given: list[str] = []
    real = module.signing_keys_file_notes

    def keep(*args: Any, signed_at: Sequence[str], **kwargs: Any) -> list[str]:
        given.extend(signed_at)
        return list(real(*args, signed_at=signed_at, **kwargs))

    monkeypatch.setattr(module, "signing_keys_file_notes", keep)
    return given


def test_an_unsigned_package_reads_the_times_of_its_run_statements(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    case = next(each for each in CASES if each["source"]["kind"] == "unsigned_archive")
    files = case_files(case, tmp_path, monkeypatch)
    times = _times_given(monkeypatch, package_render)
    argv = verify_argv(tmp_path, files.archive, "--unsigned", "--format", "json")
    _, out, _ = run_cli(monkeypatch, capsys, *argv)
    runs = json.loads(out)["runs"]
    assert any(run["statement_digest"] for run in runs) and times


def test_audit_runs_reads_the_times_of_the_run_statements_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    case = next(each for each in CHAIN_CASES if each["name"] == "six_run_lists_with_their_run_statements_and_records")
    trust_for(monkeypatch, case["trust_set"], [each["trust_set"] for each in case["run_statements"]])
    first = write_envelope(tmp_path, "list.json", case["run_lists"][0])
    statement = write_envelope(tmp_path, "statement.json", case["run_statements"][0]["envelope"])
    times = _times_given(monkeypatch, run_list_render)
    run_runs(monkeypatch, capsys, str(first), "--format", "json")
    of_the_list = len(times)
    times.clear()
    run_runs(monkeypatch, capsys, str(first), "--run-statement", str(statement), "--format", "json")
    assert len(times) == of_the_list + 1
