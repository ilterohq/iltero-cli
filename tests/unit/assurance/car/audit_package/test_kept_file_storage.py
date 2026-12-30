"""An audit package says, in the contract's words, when nothing shows a run's kept files were kept safely."""

from __future__ import annotations

import csv
import dataclasses
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.display import DISPLAY_WORDS

from iltero.assurance.car.audit_package import render
from iltero.assurance.car.audit_package.package_files import POPULATION_FILE
from iltero.assurance.car.audit_package.runs import RUN_NOT_CHECKED, RunResult
from iltero.commands import audit
from tests.unit.assurance.car.audit_package.packages import run_cli, verify_argv
from tests.unit.assurance.car.audit_package.population_cases import CASES, case_files, run_case

NOT_ATTESTED = "a_run_whose_kept_file_storage_was_not_attested"
NO_STORAGE = "a_run_that_had_no_kept_file_storage"
ATTESTED = "a_deployed_run"
WORDS = DISPLAY_WORDS.notes.kept_file_storage_not_attested


@pytest.fixture(autouse=True)
def _fixed_day(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(audit, "utc_now", lambda: datetime(2026, 12, 21, 10, 30, 15, tzinfo=UTC))


def _case(name: str) -> dict[str, Any]:
    (case,) = [each for each in CASES if each["name"] == name]
    return case


def _notes(name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> list[Any]:
    _, document, _ = run_case(_case(name), tmp_path, monkeypatch, capsys)
    return [run["kept_file_storage_note"] for run in document["runs"]]


def _frozen_problem(out: Path) -> str:
    """The problem the case's run statement freezes, read from the population table made from that statement."""
    (folder,) = [path for path in out.iterdir() if path.is_dir()]
    with (folder / POPULATION_FILE).open(newline="", encoding="utf-8") as table:
        (row,) = list(csv.DictReader(table))
    assert row["kept_file_storage_when_opened"] == "not_attested"
    return row["kept_file_storage_problem_when_opened"]


def test_a_run_whose_storage_was_not_attested_shows_the_contract_s_sentence_for_its_problem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _, document, out = run_case(_case(NOT_ATTESTED), tmp_path, monkeypatch, capsys)
    problem = _frozen_problem(out)
    assert [run["kept_file_storage_note"] for run in document["runs"]] == [WORDS.not_attested[problem].text]


def test_a_run_with_no_storage_shows_the_contract_s_sentence_for_no_storage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _notes(NO_STORAGE, tmp_path, monkeypatch, capsys) == [WORDS.no_storage.text]


def test_a_run_whose_storage_was_attested_shows_no_such_sentence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _notes(ATTESTED, tmp_path, monkeypatch, capsys) == [None]


def test_the_text_output_shows_the_sentence_under_its_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    files = case_files(_case(NO_STORAGE), tmp_path, monkeypatch)
    _, text, _ = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, files.archive))
    assert f"  {WORDS.no_storage.text}" in text


def _the_run_text_of(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> tuple[RunResult, Any]:
    """The result for the only run of a case, and a function that prints the text of a changed copy of it."""
    seen: list[RunResult] = []
    shown = render.render_run_text

    def keep(run: RunResult) -> None:
        seen.append(run)
        shown(run)

    monkeypatch.setattr(render, "render_run_text", keep)
    files = case_files(_case(name), tmp_path, monkeypatch)
    run_cli(monkeypatch, capsys, *verify_argv(tmp_path, files.archive))
    (run,) = seen

    def text_of(changed: RunResult) -> str:
        capsys.readouterr()
        shown(changed)
        return str(capsys.readouterr().out)

    return run, text_of


def test_a_statement_that_does_not_name_the_folder_s_run_gives_no_sentence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    run, text_of = _the_run_text_of(NO_STORAGE, tmp_path, monkeypatch, capsys)
    assert WORDS.no_storage.text in text_of(run)
    assert WORDS.no_storage.text not in text_of(dataclasses.replace(run, folder="a-run-the-statement-does-not-name"))


def test_a_run_whose_check_did_not_finish_shows_the_sentence_in_the_text_as_in_the_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    run, text_of = _the_run_text_of(NO_STORAGE, tmp_path, monkeypatch, capsys)
    refused = dataclasses.replace(run, refusal=(RUN_NOT_CHECKED, "the check did not finish"))
    assert WORDS.no_storage.text in text_of(refused)
    assert render._run_json(refused)["kept_file_storage_note"] == WORDS.no_storage.text
