"""The other accepted records of a unit are held in the audit package, and a folder given beside it is not needed."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Final

import pytest
from iltero_schemas.audit_package import (
    OTHER_RECORDS_FOLDER,
    RECORD_FILE_NAME,
    RUN_PROBLEMS,
    other_record_path,
)
from iltero_schemas.audit_package.reasons import (
    OTHER_RECORD_IS_THE_UNIT_SUBJECT,
    OTHER_RECORD_NOT_LISTED_AS_ACCEPTED,
    OTHER_RECORD_NOT_NAMED_BY_ITS_DIGEST,
    OTHER_RECORD_WRONG_FILE_IN_THE_PACKAGE,
)
from iltero_schemas.vectors.audit_package_population_inputs import case_package_inputs

from iltero.assurance.car.audit_package import other_record_files
from iltero.core.exceptions import InvalidInputError
from iltero.core.exit_codes import ExitCode
from tests.unit.assurance.car.audit_package.packages import SAMPLE_RUN, run_cli, signed_archive, verify_argv
from tests.unit.assurance.car.audit_package.population_cases import CASES, case_files
from tests.unit.assurance.car.audit_package.test_runs import RUN_PROBLEM_CASES

HOLDING: Final = "a_rolled_out_deploy_run_whose_package_holds_every_record_its_run_statement_accepts"
NOT_HOLDING: Final = "a_rolled_out_deploy_run_whose_package_holds_none_of_the_other_records"
# What a package whose months have no run list exits with when nothing else fails.
NO_RUN_LIST: Final = ExitCode.COVERAGE_GAP
NEW_RUN_PROBLEMS: Final = (
    OTHER_RECORD_NOT_NAMED_BY_ITS_DIGEST,
    OTHER_RECORD_NOT_LISTED_AS_ACCEPTED,
    OTHER_RECORD_WRONG_FILE_IN_THE_PACKAGE,
    OTHER_RECORD_IS_THE_UNIT_SUBJECT,
)
UNIT_FOLDER: Final = f"runs/{SAMPLE_RUN}/units/root/{RECORD_FILE_NAME}"


def _case(name: str) -> dict[str, Any]:
    return next(each for each in CASES if each["name"] == name)


def _check(
    case: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> tuple[int, dict[str, Any], Path]:
    files = case_files(case, tmp_path, monkeypatch)
    assert files.given is not None
    code, out, _ = run_cli(
        monkeypatch,
        capsys,
        *verify_argv(tmp_path, files.archive, "--cited-files", str(files.given), "--format", "json"),
    )
    return code, json.loads(out), files.given


def test_a_package_that_holds_the_other_accepted_records_is_policy_enforced_without_them_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    case = _case(HOLDING)
    held, _, _ = case_package_inputs(case)
    others = {Path(name).stem for name in held if f"/{OTHER_RECORDS_FOLDER}/" in name}
    code, document, given = _check(case, tmp_path, monkeypatch, capsys)
    # Only the files the record cites are given. None of the other records is.
    assert others and not others & {path.name for path in given.rglob("*")}
    (unit,) = [unit for run in document["runs"] for unit in run["units"]]
    assert code == NO_RUN_LIST
    assert unit["verification"]["trust_level"] == {"level": "policy_enforced", "reason": "run_statement"}
    assert unit["other_records"]["not_given"] == []
    assert unit["other_records"]["compared"] == len(others)


def test_a_package_that_holds_none_of_the_other_accepted_records_leaves_the_record_self_attested(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, document, _ = _check(_case(NOT_HOLDING), tmp_path, monkeypatch, capsys)
    (unit,) = [unit for run in document["runs"] for unit in run["units"]]
    assert code == NO_RUN_LIST
    assert unit["verification"]["trust_level"] == {"level": "self_attested", "reason": "other_records_not_given"}
    assert unit["other_records"]["not_given"] != []


def _with_changes(held: dict[str, bytes], changes: dict[str, bytes | None]) -> dict[str, bytes]:
    return {
        **{name: data for name, data in held.items() if changes.get(name, b"") is not None},
        **{name: data for name, data in changes.items() if data is not None},
    }


def _other_record_names(held: dict[str, bytes]) -> list[str]:
    return sorted(name for name in held if f"/{OTHER_RECORDS_FOLDER}/" in name)


def _break_the_name(held: dict[str, bytes]) -> dict[str, bytes]:
    name = _other_record_names(held)[0]
    folder = name.rsplit("/", 1)[0]
    return _with_changes(held, {name: None, f"{folder}/{'0' * 64}.json": held[name]})


def _hold_a_record_not_accepted(held: dict[str, bytes]) -> dict[str, bytes]:
    data = b"{}"
    return _with_changes(
        held, {other_record_path(SAMPLE_RUN, "root", "sha256:" + hashlib.sha256(data).hexdigest()): data}
    )


def _hold_the_subject(held: dict[str, bytes]) -> dict[str, bytes]:
    data = held[UNIT_FOLDER]
    return _with_changes(
        held, {other_record_path(SAMPLE_RUN, "root", "sha256:" + hashlib.sha256(data).hexdigest()): data}
    )


@pytest.mark.parametrize(
    ("reason", "change"),
    [
        (OTHER_RECORD_NOT_NAMED_BY_ITS_DIGEST, _break_the_name),
        (OTHER_RECORD_NOT_LISTED_AS_ACCEPTED, _hold_a_record_not_accepted),
        (OTHER_RECORD_IS_THE_UNIT_SUBJECT, _hold_the_subject),
    ],
)
def test_a_run_whose_other_record_file_does_not_hold_fails_with_exit_9(
    reason: str,
    change: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    case = _case(HOLDING)
    held, predicate, _ = case_package_inputs(case)
    files = case_files(case, tmp_path, monkeypatch)
    (tmp_path / "changed").mkdir()
    archive = signed_archive(tmp_path / "changed", change(held), predicate)
    code, out, _ = run_cli(
        monkeypatch,
        capsys,
        *verify_argv(tmp_path, archive, "--cited-files", str(files.given), "--format", "json"),
    )
    (run,) = json.loads(out)["runs"]
    assert code == ExitCode.INTEGRITY_FAILED
    assert reason in [problem["reason"] for problem in run["problems"]]


def test_each_new_run_problem_is_one_of_the_contracts_run_problems_and_has_a_case_that_shows_it() -> None:
    for reason in NEW_RUN_PROBLEMS:
        assert reason in RUN_PROBLEMS
        cases = [case for case in RUN_PROBLEM_CASES if reason in [each["reason"] for each in case["problems"]]]
        assert cases, reason


def test_a_held_other_record_file_that_cannot_be_read_ends_the_run_with_an_unfinished_check_and_exit_9(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    case = _case(HOLDING)
    files = case_files(case, tmp_path, monkeypatch)

    def cannot_be_read(path: Path) -> Any:
        raise InvalidInputError("the file cannot be read")

    monkeypatch.setattr(other_record_files, "open_ro", cannot_be_read)
    code, out, _ = run_cli(
        monkeypatch,
        capsys,
        *verify_argv(tmp_path, files.archive, "--cited-files", str(files.given), "--format", "json"),
    )
    (run,) = json.loads(out)["runs"]
    assert code == ExitCode.INTEGRITY_FAILED
    assert "run_check_did_not_finish" in [problem["reason"] for problem in run["problems"]]
