"""The files ``audit package --out`` writes, through the command, against the contract's vectors."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from iltero.assurance.car import verify
from iltero.assurance.car.audit_package import package_files, unit_checks, unit_readings
from iltero.assurance.car.audit_package.package_files import PERIOD_REPORT_FILE, POPULATION_FILE
from iltero.commands import audit
from iltero.core.exceptions import InvalidInputError
from iltero.core.exit_codes import ExitCode
from tests.unit.assurance.car.audit_package.packages import (
    SAMPLE_RUN,
    record_naming_an_unlisted_key,
    run_cli,
    signed_package,
    throwaway_keys,
    trust_these_keys,
    verify_argv,
)
from tests.unit.assurance.car.audit_package.population_cases import (
    CASES,
    PERIOD_REPORT_VECTORS,
    POPULATION_TABLE_VECTORS,
    REPORT_CASES,
    output_names,
    run_case,
)

# What each of the contract's cases exits with when it is checked: a month with no run list held, or a record whose
# cited files are not given, is a coverage gap (6), and anything that does not hold is an integrity failure (9).
EXPECTED_EXIT = {
    "a_run_whose_statement_names_a_key_the_signing_keys_file_does_not_list": ExitCode.INTEGRITY_FAILED,
    "a_deployed_run": ExitCode.COVERAGE_GAP,
    "a_file_in_the_run_folder_that_no_record_cites": ExitCode.INTEGRITY_FAILED,
    "a_month_whose_run_list_is_not_held": ExitCode.INTEGRITY_FAILED,
    "a_record_that_cannot_be_read": ExitCode.INTEGRITY_FAILED,
    "a_record_that_fails_its_integrity_check_in_a_run_with_another_problem": ExitCode.INTEGRITY_FAILED,
    "a_record_that_fails_its_integrity_check_with_its_cited_files_held": ExitCode.INTEGRITY_FAILED,
    "a_record_that_fails_its_integrity_check_with_its_cited_files_not_held": ExitCode.INTEGRITY_FAILED,
    "a_record_whose_check_could_not_be_finished": ExitCode.INTEGRITY_FAILED,
    "a_record_whose_bundle_names_a_key_the_signing_keys_file_does_not_list": ExitCode.INTEGRITY_FAILED,
    "a_run_folder_not_named_by_its_run": ExitCode.INTEGRITY_FAILED,
    "a_run_folder_not_named_by_its_run_whose_statement_names_a_unit_it_lacks": ExitCode.INTEGRITY_FAILED,
    "a_run_of_another_organization": ExitCode.INTEGRITY_FAILED,
    "a_run_of_another_server": ExitCode.INTEGRITY_FAILED,
    "a_run_of_two_units_one_without_an_accepted_record": ExitCode.COVERAGE_GAP,
    "a_run_statement_the_reader_refuses": ExitCode.INTEGRITY_FAILED,
    "a_run_that_does_not_hold_with_its_cited_files_not_held": ExitCode.INTEGRITY_FAILED,
    "a_run_that_ended_outside_the_period": ExitCode.INTEGRITY_FAILED,
    "a_run_that_holds_beside_a_run_that_does_not": ExitCode.INTEGRITY_FAILED,
    "a_rolled_out_deploy_run_given_an_other_record_that_is_not_that_record": ExitCode.INTEGRITY_FAILED,
    "a_rolled_out_deploy_run_whose_other_records_are_given_beside_the_package": ExitCode.COVERAGE_GAP,
    "a_rolled_out_deploy_run_whose_package_holds_a_file_that_is_no_record_under_the_digest_of_its_bytes": (
        ExitCode.INTEGRITY_FAILED
    ),
    "a_rolled_out_deploy_run_whose_package_holds_a_replaced_record_beside_the_records_that_count": (
        ExitCode.COVERAGE_GAP
    ),
    "a_rolled_out_deploy_run_whose_package_holds_a_replaced_record_that_holds_a_stage_differently": (
        ExitCode.COVERAGE_GAP
    ),
    "a_rolled_out_deploy_run_whose_package_holds_every_record_its_run_statement_accepts": ExitCode.COVERAGE_GAP,
    "a_rolled_out_deploy_run_whose_package_holds_none_of_the_other_records": ExitCode.COVERAGE_GAP,
    "a_rolled_out_deploy_run_whose_package_leaves_out_a_replaced_record": ExitCode.COVERAGE_GAP,
    "a_run_that_had_no_kept_file_storage": ExitCode.COVERAGE_GAP,
    "a_run_that_used_served_exceptions": ExitCode.COVERAGE_GAP,
    "a_run_whose_kept_file_storage_was_not_attested": ExitCode.COVERAGE_GAP,
    "a_run_the_run_list_does_not_list": ExitCode.INTEGRITY_FAILED,
    "a_run_with_no_run_statement_in_a_period_whose_run_lists_were_all_checked_that_no_run_list_lists": (
        ExitCode.INTEGRITY_FAILED
    ),
    "a_run_with_no_run_statement_in_a_period_with_one_run_list_held": ExitCode.INTEGRITY_FAILED,
    "a_run_with_no_run_statement_that_the_run_list_says_none_was_issued_for": ExitCode.INTEGRITY_FAILED,
    "a_unit_folder_holding_a_copy_of_another_units_record": ExitCode.INTEGRITY_FAILED,
    "an_accepted_record_the_package_does_not_hold": ExitCode.INTEGRITY_FAILED,
    "runs_a_run_list_lists_with_no_run_statement_and_with_one_that_is_not_in_the_package": ExitCode.INTEGRITY_FAILED,
    "the_sample_package_with_its_cited_files_given": ExitCode.COVERAGE_GAP,
    "the_sample_package_with_no_cited_file_given": ExitCode.COVERAGE_GAP,
    "two_runs_that_hold": ExitCode.COVERAGE_GAP,
    "two_runs_with_no_run_statement": ExitCode.INTEGRITY_FAILED,
    "an_unsigned_package_holding_an_other_record": ExitCode.COVERAGE_GAP,
    "an_unsigned_package_of_the_current_month": ExitCode.COVERAGE_GAP,
    "an_unsigned_package_of_a_past_period_with_every_month_checked": ExitCode.COVERAGE_GAP,
    "an_unsigned_package_of_the_current_month_with_the_later_run_list_given": ExitCode.COVERAGE_GAP,
    "an_unsigned_package_with_a_run_left_out_and_the_later_run_list_given": ExitCode.INTEGRITY_FAILED,
    "an_unsigned_package_with_nothing_signed": ExitCode.COVERAGE_GAP,
    "an_unsigned_package_whose_months_give_every_reason": ExitCode.COVERAGE_GAP,
    "an_unsigned_package_holding_a_run_list_issued_after_it": ExitCode.INTEGRITY_FAILED,
}
DAY = "2026-12-21"
NOW = datetime(2026, 12, 21, 10, 30, 15, tzinfo=UTC)


def _written(out: Path) -> Path:
    (folder,) = [path for path in out.iterdir() if path.is_dir()]
    return folder


@pytest.fixture(autouse=True)
def _fixed_day(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(audit, "utc_now", lambda: NOW)


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["name"])
def test_the_population_table_is_the_contract_s_bytes_for_each_case(
    case: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _, _, out = run_case(case, tmp_path, monkeypatch, capsys)
    written = (out / DAY / output_names(case)[0]).read_bytes()
    assert written == (POPULATION_TABLE_VECTORS / case["file"]).read_bytes()


@pytest.mark.parametrize("case", REPORT_CASES, ids=lambda case: case["name"])
def test_the_period_report_is_the_contract_s_bytes_for_each_case(
    case: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, document, out = run_case(case, tmp_path, monkeypatch, capsys)
    written = (out / DAY / output_names(case)[1]).read_bytes()
    assert written == (PERIOD_REPORT_VECTORS / case["file"]).read_bytes()
    assert document["period_report"] == json.loads(written)
    assert code == EXPECTED_EXIT[case["name"]]


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["name"])
def test_the_files_written_are_named_with_their_sha256_in_the_json(
    case: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _, document, out = run_case(case, tmp_path, monkeypatch, capsys)
    named = {Path(each["path"]).name: each["sha256"] for each in document["files_written"]}
    folder = out / DAY
    assert named == {name: hashlib.sha256((folder / name).read_bytes()).hexdigest() for name in output_names(case)}
    assert document["files_not_written"] is None


def _package(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, **options: Any) -> Path:
    trust_these_keys(monkeypatch, throwaway_keys())
    return signed_package(tmp_path, **options).archive


def _check(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    archive: Path,
    *options: str,
) -> tuple[int, str, str]:
    return run_cli(monkeypatch, capsys, *verify_argv(tmp_path, archive, "--out", str(tmp_path / "out"), *options))


def test_the_files_are_private_to_their_owner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _check(tmp_path, monkeypatch, capsys, _package(tmp_path, monkeypatch))
    folder = tmp_path / "out" / DAY
    if sys.platform == "win32":
        pytest.skip("a Windows file's access follows the profile's permissions")
    assert stat.S_IMODE(os.stat(folder / POPULATION_FILE).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(folder / PERIOD_REPORT_FILE).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(folder).st_mode) == 0o700


def test_a_file_that_is_already_there_is_refused_with_exit_7_before_the_package_is_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    folder = tmp_path / "out" / DAY
    folder.mkdir(parents=True)
    (folder / PERIOD_REPORT_FILE).write_bytes(b"mine")
    not_a_package = tmp_path / "not-a-package.tar.gz"
    not_a_package.write_bytes(b"not an archive")
    code, out, err = _check(tmp_path, monkeypatch, capsys, not_a_package)
    # Reading the file would give exit 5. The refusal comes first, and names the file.
    assert code == ExitCode.RECORD_NOT_SAVED
    assert PERIOD_REPORT_FILE in err and out == ""
    assert (folder / PERIOD_REPORT_FILE).read_bytes() == b"mine"
    assert not (folder / POPULATION_FILE).exists()


def test_a_second_check_on_the_same_day_is_refused_and_leaves_the_first_files_as_they_were(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    archive = _package(tmp_path, monkeypatch)
    _check(tmp_path, monkeypatch, capsys, archive)
    first = {name: (tmp_path / "out" / DAY / name).read_bytes() for name in (POPULATION_FILE, PERIOD_REPORT_FILE)}
    code, _, err = _check(tmp_path, monkeypatch, capsys, archive)
    assert code == ExitCode.RECORD_NOT_SAVED
    assert "never replaces a file" in err
    assert first == {name: (tmp_path / "out" / DAY / name).read_bytes() for name in first}


def test_a_check_on_another_day_writes_beside_the_first_day_s_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    archive = _package(tmp_path, monkeypatch)
    _check(tmp_path, monkeypatch, capsys, archive)
    monkeypatch.setattr(audit, "utc_now", lambda: NOW + timedelta(days=1))
    code, _, _ = _check(tmp_path, monkeypatch, capsys, archive)
    assert code != ExitCode.RECORD_NOT_SAVED
    assert sorted(path.name for path in (tmp_path / "out").iterdir()) == [DAY, "2026-12-22"]


def test_the_files_are_written_whatever_the_exit_code_is(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    archive = _package(tmp_path, monkeypatch, without_statement=True)
    code, _, _ = _check(tmp_path, monkeypatch, capsys, archive)
    assert code == ExitCode.INTEGRITY_FAILED
    assert (tmp_path / "out" / DAY / POPULATION_FILE).is_file()
    assert (tmp_path / "out" / DAY / PERIOD_REPORT_FILE).is_file()


def test_a_refused_archive_writes_nothing_and_creates_no_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, throwaway_keys())
    not_a_package = tmp_path / "not-a-package.tar.gz"
    not_a_package.write_bytes(b"not an archive")
    code, _, _ = _check(tmp_path, monkeypatch, capsys, not_a_package)
    assert code == ExitCode.INTEGRITY_FAILED
    assert not (tmp_path / "out").exists()


def test_an_out_folder_that_overlaps_the_scratch_folder_is_refused_with_exit_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    archive = _package(tmp_path, monkeypatch)
    for out in (tmp_path / "scratch", tmp_path / "scratch" / "inside", tmp_path):
        code, _, err = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, archive, "--out", str(out)))
        assert code == ExitCode.USAGE_ERROR
        assert "overlaps the scratch folder" in err
    assert not list((tmp_path / "scratch").glob("**/population.csv"))


def test_a_write_that_fails_after_the_first_file_says_which_file_was_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    archive = _package(tmp_path, monkeypatch)
    real = package_files.create_new
    calls: list[Path] = []

    def failing_second(path: Path, data: bytes, *, mode: int) -> None:
        calls.append(path)
        if len(calls) == 2:
            raise package_files.RecordNotSavedError(f"cannot write {path}: No space left on device")
        real(path, data, mode=mode)

    monkeypatch.setattr(package_files, "create_new", failing_second)
    code, out, _ = _check(tmp_path, monkeypatch, capsys, archive, "--format", "json")
    document = json.loads(out)
    # The package alone exits 6, since no run list was compared, and a failed write outranks that.
    assert code == ExitCode.RECORD_NOT_SAVED
    assert [Path(each["path"]).name for each in document["files_written"]] == [POPULATION_FILE]
    assert (
        f"The CLI wrote {POPULATION_FILE}. The CLI did not write {PERIOD_REPORT_FILE}." in document["files_not_written"]
    )
    assert ".." not in document["files_not_written"]
    assert (tmp_path / "out" / DAY / POPULATION_FILE).is_file()
    assert not (tmp_path / "out" / DAY / PERIOD_REPORT_FILE).exists()


def test_a_write_that_fails_before_the_first_file_says_neither_was_written_and_exits_7(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    archive = _package(tmp_path, monkeypatch)

    def failing(path: Path, data: bytes, *, mode: int) -> None:
        raise package_files.RecordNotSavedError(f"cannot write {path}: Permission denied")

    monkeypatch.setattr(package_files, "create_new", failing)
    code, out, _ = _check(tmp_path, monkeypatch, capsys, archive, "--format", "json")
    document = json.loads(out)
    assert code == ExitCode.RECORD_NOT_SAVED
    assert document["files_written"] == []
    assert (
        f"The CLI did not write {POPULATION_FILE}. The CLI did not write {PERIOD_REPORT_FILE}."
        in document["files_not_written"]
    )


def test_a_failed_write_never_hides_a_higher_exit_code_of_the_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    archive = _package(tmp_path, monkeypatch, without_statement=True)

    def failing(path: Path, data: bytes, *, mode: int) -> None:
        raise package_files.RecordNotSavedError("cannot write")

    monkeypatch.setattr(package_files, "create_new", failing)
    code, _, _ = _check(tmp_path, monkeypatch, capsys, archive)
    assert code == ExitCode.INTEGRITY_FAILED


@pytest.mark.parametrize(
    ("instant", "day"),
    [
        ("2026-12-21T23:59:59+00:00", "2026-12-21"),
        ("2026-12-22T00:00:00+00:00", "2026-12-22"),
        ("2026-12-21T23:30:00-05:00", "2026-12-22"),
        ("2026-12-22T00:30:00+09:00", "2026-12-21"),
    ],
)
def test_the_day_is_the_utc_day_whatever_zone_the_machine_is_in(
    instant: str, day: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert package_files.day_of(datetime.fromisoformat(instant)) == day


def test_the_day_is_taken_once_so_a_check_that_ends_after_midnight_writes_to_one_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    instants = iter([NOW.replace(hour=23, minute=59, second=59), NOW + timedelta(days=1)])
    monkeypatch.setattr(audit, "utc_now", lambda: next(instants))
    _, out, _ = _check(tmp_path, monkeypatch, capsys, _package(tmp_path, monkeypatch), "--format", "json")
    assert [path.name for path in (tmp_path / "out").iterdir()] == ["2026-12-21"]
    assert json.loads(out)["checked_by"]["checked_at"] == "2026-12-21T23:59:59Z"


def test_the_table_is_written_as_bytes_so_no_system_changes_its_line_ends_or_its_byte_order_mark(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _check(tmp_path, monkeypatch, capsys, _package(tmp_path, monkeypatch))
    data = (tmp_path / "out" / DAY / POPULATION_FILE).read_bytes()
    assert data.startswith(b"\xef\xbb\xbf")
    assert data.count(b"\r\n") == data.count(b"\n") > 1
    assert b"\r\r\n" not in data


def test_the_json_names_the_report_the_command_wrote(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _, out, _ = _check(tmp_path, monkeypatch, capsys, _package(tmp_path, monkeypatch), "--format", "json")
    written = (tmp_path / "out" / DAY / PERIOD_REPORT_FILE).read_bytes()
    assert json.loads(out)["period_report"] == json.loads(written)


def test_without_out_nothing_is_written_and_the_json_lists_no_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    archive = _package(tmp_path, monkeypatch)
    _, out, _ = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, archive, "--format", "json"))
    document = json.loads(out)
    assert (document["files_written"], document["files_not_written"]) == ([], None)
    assert not (tmp_path / "out").exists()


def test_the_text_shows_the_period_report_after_the_run_lists_and_names_each_file_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _, out, _ = _check(tmp_path, monkeypatch, capsys, _package(tmp_path, monkeypatch))
    assert out.index("Run lists") < out.index("Period report") < out.index("Files written")
    assert "Period report for the server development, from 2026-11-01T00:00:00Z" in out
    assert "Runs in the package: 1. Records in the package: 1, of which read: 1." in out
    for name in (POPULATION_FILE, PERIOD_REPORT_FILE):
        data = (tmp_path / "out" / DAY / name).read_bytes()
        assert f"sha256 {hashlib.sha256(data).hexdigest()})" in out


def _units(document: dict[str, Any]) -> list[dict[str, Any]]:
    return [unit for run in document["runs"] for unit in run["units"]]


def test_a_record_in_a_run_without_a_statement_is_not_checked_and_is_shown_under_its_run_and_never_looks_trusted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    archive = _package(tmp_path, monkeypatch, without_statement=True)
    code, out, _ = _check(tmp_path, monkeypatch, capsys, archive, "--format", "json")
    document = json.loads(out)
    (run,) = document["runs"]
    (unit,) = run["units"]
    assert code == ExitCode.INTEGRITY_FAILED
    assert [problem["reason"] for problem in run["problems"]] == ["run_statement_missing"]
    assert run["folder_holds"] is False and run["folder_sentence"]
    assert unit["state"] == "run_does_not_hold"
    # No record of a run that does not hold is checked, so it has no verification and no trust level.
    assert unit["verification"] is None


def test_the_text_shows_such_a_record_after_the_run_s_problems_with_one_line_that_the_folder_does_not_hold(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    archive = _package(tmp_path, monkeypatch, without_statement=True)
    _, out, _ = _check(tmp_path, monkeypatch, capsys, archive)
    problem = out.index("Problem (run_statement_missing)")
    line = out.index("This run failed its checks.")
    unit = out.index("Unit root:")
    assert problem < line < unit
    assert out.count("This run failed its checks.") == 1
    assert "Policy-enforced" not in out


def _gaps(tmp_path: Path) -> dict[str, Any]:
    document: dict[str, Any] = json.loads((tmp_path / "out" / DAY / PERIOD_REPORT_FILE).read_bytes())
    gaps: dict[str, Any] = document["gaps"]
    return gaps


def test_a_record_edited_to_name_a_key_the_signing_keys_file_lacks_is_in_a_run_that_does_not_hold_and_is_not_checked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    archive = _package(tmp_path, monkeypatch, record_bytes=record_naming_an_unlisted_key())
    code, _, _ = _check(tmp_path, monkeypatch, capsys, archive)
    gaps = _gaps(tmp_path)
    assert code == ExitCode.INTEGRITY_FAILED
    # The edited record is not the one the run statement names, so the run does not hold and the record is not checked.
    assert gaps["records_with_a_problem"] == []
    assert gaps["records_not_checked"] == [
        {"reason": "run_not_checked", "run_id": SAMPLE_RUN, "unit": "root", "files_not_held": 0}
    ]
    table = (tmp_path / "out" / DAY / POPULATION_FILE).read_text(encoding="utf-8")
    assert "record_not_read" not in table and ",checked," not in table


def test_a_check_that_could_not_finish_is_counted_as_not_checked_and_the_exit_is_9(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    archive = _package(tmp_path, monkeypatch)

    def fail(*args: Any, **kwargs: Any) -> None:
        raise InvalidInputError("the record could not be verified")

    monkeypatch.setattr(unit_checks, "verify_record", fail)
    code, _, _ = _check(tmp_path, monkeypatch, capsys, archive)
    assert code == ExitCode.INTEGRITY_FAILED
    assert _gaps(tmp_path)["records_not_checked"] == [
        {"files_not_held": 0, "reason": "check_did_not_finish", "run_id": SAMPLE_RUN, "unit": "root"}
    ]


def test_a_record_with_a_cited_file_that_differs_is_never_not_read_and_is_a_record_with_a_problem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    archive = _package(tmp_path, monkeypatch, changed_cited_file="units/root/plan/redaction-policy.json")
    code, _, _ = _check(tmp_path, monkeypatch, capsys, archive)
    table = (tmp_path / "out" / DAY / POPULATION_FILE).read_text(encoding="utf-8")
    assert code == ExitCode.INTEGRITY_FAILED
    assert "record_not_read" not in table
    assert _gaps(tmp_path)["records_with_a_problem"][0]["reason"] == "integrity_failed"


INTEGRITY_CASES = [
    "a_record_that_fails_its_integrity_check_with_its_cited_files_held",
    "a_record_that_fails_its_integrity_check_with_its_cited_files_not_held",
]


@pytest.mark.parametrize("name", INTEGRITY_CASES)
def test_a_record_that_fails_its_integrity_check_in_a_run_that_holds_gets_a_report_and_none_of_its_files_is_opened(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def never(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("a file the record cites was opened")

    monkeypatch.setattr(unit_readings, "cited_files", never)
    monkeypatch.setattr(unit_readings, "record_kept_files", never)
    monkeypatch.setattr(verify, "record_kept_files", never)
    case = next(each for each in CASES if each["name"] == name)
    code, document, out = run_case(case, tmp_path, monkeypatch, capsys)
    (run,) = document["runs"]
    (unit,) = run["units"]
    assert run["folder_holds"] is True
    assert (unit["state"], unit["files_not_held"]) == ("does_not_verify", [])
    assert unit["sentence"] is None
    assert unit["verification"]["trust_level"]["reason"] == "integrity_failed"
    gaps = json.loads((out / DAY / PERIOD_REPORT_FILE).read_bytes())["gaps"]
    assert [entry["reason"] for entry in gaps["records_with_a_problem"]] == ["integrity_failed"]
    assert gaps["records_not_checked"] == []
    assert code == ExitCode.INTEGRITY_FAILED


def test_a_check_that_could_not_finish_leaves_no_record_of_its_run_counted_and_gives_the_run_that_problem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    case = next(each for each in REPORT_CASES if each["name"] == "a_record_whose_check_could_not_be_finished")
    code, document, out = run_case(case, tmp_path, monkeypatch, capsys)
    (run,) = document["runs"]
    assert [problem["reason"] for problem in run["problems"]] == ["run_check_did_not_finish"]
    gaps = json.loads((out / DAY / PERIOD_REPORT_FILE).read_bytes())["gaps"]
    assert [entry["reason"] for entry in gaps["records_not_checked"]] == ["check_did_not_finish"]
    assert document["records_counted"] == 0
    assert code == ExitCode.INTEGRITY_FAILED
