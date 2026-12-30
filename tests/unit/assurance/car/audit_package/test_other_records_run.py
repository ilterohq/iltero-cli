"""An audit package's record is compared with the records that count at the other stages of its unit."""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Final, Literal

import pytest

from iltero.assurance.car import verified
from iltero.assurance.car.audit_package.render_other_records import (
    CONFLICTING_UPLOADS_SENTENCES,
    UNIT_FAILS,
    UNIT_NOT_FULLY_CHECKED,
    WITH_A_RECORD_THAT_DOES_NOT_COUNT,
)
from iltero.assurance.car.render import VERIFY_OTHER_RECORDS_NOT_GIVEN
from iltero.core.exit_codes import ExitCode
from tests.unit.assurance.car.audit_package.other_records_cases import (
    another_directory,
    another_plan_stage,
    given_folder,
    record_bytes,
    record_digest,
    sample_document,
    statement_listing,
    stored,
)
from tests.unit.assurance.car.audit_package.packages import (
    NO_RUN_LIST,
    run_cli,
    signed_package,
    signed_run_statement,
    throwaway_keys,
    trust_these_keys,
    verify_argv,
)

DISAGREES = "records_of_the_unit_disagree"
# What the other record is to the unit: the record that counts at the plan stage, another record accepted there that a
# later attempt replaced, or an upload that conflicted with the record that counts.
Role = Literal["counts", "replaced", "conflicting"]
COUNTS: Final = "counts"
REPLACED: Final = "replaced"
CONFLICTING: Final = "conflicting"


def _run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    other: dict[str, Any],
    *,
    held: bool = True,
    text: bool = False,
    role: Role = COUNTS,
    other_files: Sequence[dict[str, Any]] = (),
) -> tuple[int, str]:
    """The output for the sample package, whose run statement lists ``other`` as the record that counts at the plan
    stage, as another record accepted there that a later attempt replaced, or as an upload that conflicted, by ``role``.
    The given folder holds ``other`` and ``other_files`` when ``held`` is true."""
    digest = record_digest(other)
    listing = {COUNTS: "counting", REPLACED: "accepted", CONFLICTING: "conflicting"}[role]
    own = record_digest(sample_document())
    counting = {} if role == COUNTS else {"counting": [own] * 3}
    statement = statement_listing(**{listing: [digest]}, **counting)
    package = signed_package(tmp_path, run_statement=signed_run_statement(statement))
    trust_these_keys(monkeypatch, throwaway_keys())
    files = {name: data for each in (other, *other_files) for name, data in stored(record_bytes(each)).items()}
    given = given_folder(tmp_path / "given", files if held else {})
    argv = verify_argv(tmp_path, package.archive, "--cited-files", str(given), *(() if text else ("--format", "json")))
    code, out, _ = run_cli(monkeypatch, capsys, *argv)
    return code, out


def _unit(out: str) -> dict[str, Any]:
    (unit,) = json.loads(out)["runs"][0]["units"]
    found: dict[str, Any] = unit
    return found


def test_a_record_that_disagrees_with_the_record_that_counts_at_another_stage_fails_with_exit_9(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out = _run(tmp_path, monkeypatch, capsys, another_directory())
    unit = _unit(out)
    assert code == ExitCode.INTEGRITY_FAILED
    assert unit["state"] == "does_not_verify"
    assert unit["verification"]["trust_level"]["reason"] == DISAGREES
    found = unit["verification"]["unit_records"]
    assert [each["under_verification"] for each in found["compared"]].count(True) == 1
    assert {each["reason"] for each in found["disagreements"]} == {"fixed_part_differs"}
    assert unit["other_records"]["compared"] == 1


def test_a_disagreement_is_shown_in_words_under_the_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out = _run(tmp_path, monkeypatch, capsys, another_directory(), text=True)
    assert code == ExitCode.INTEGRITY_FAILED
    assert "It was compared with 1 other record of its unit and run. These records disagree:" in out
    assert "hold the subject part differently" in out
    assert (
        "Verification failed: another record of this unit and run, held in the package or given beside it, holds part "
        "of this record" in out
    )
    assert "HOLDS — it lists this record as subject" in out
    assert "DOES NOT HOLD" not in out
    assert "the run statement given does not verify, or does not match this record" not in out


def test_a_record_that_does_not_count_and_disagrees_is_compared_and_does_not_fail_the_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A re-run can leave a record from an earlier attempt that disagrees by design."""
    other = another_plan_stage()
    code, out = _run(tmp_path, monkeypatch, capsys, other, role=REPLACED)
    unit = _unit(out)
    assert code == NO_RUN_LIST
    assert unit["state"] == "verified"
    assert unit["other_records"]["compared"] == 1
    assert unit["other_records"]["other_accepted_records"] == 1
    assert unit["other_records"]["not_given"] == []
    found = unit["verification"]["unit_records"]
    assert [each["reason"] for each in found["disagreements"]] == ["carried_stage_differs"]
    assert [each["counts_at_a_stage"] for each in found["compared"] if not each["under_verification"]] == [False]
    (not_failing,) = unit["other_records"]["disagreements_that_do_not_fail"]
    assert not_failing["reason"] == "carried_stage_differs"
    assert not_failing["record"] == record_digest(other)
    assert not_failing["why"] == WITH_A_RECORD_THAT_DOES_NOT_COUNT


def test_the_text_says_a_disagreement_with_a_record_that_does_not_count_does_not_fail_the_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out = _run(tmp_path, monkeypatch, capsys, another_plan_stage(), role=REPLACED, text=True)
    assert code == NO_RUN_LIST
    assert WITH_A_RECORD_THAT_DOES_NOT_COUNT in out


def test_a_replaced_record_whose_fixed_part_differs_fails_the_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out = _run(tmp_path, monkeypatch, capsys, another_directory(), role=REPLACED)
    unit = _unit(out)
    assert code == ExitCode.INTEGRITY_FAILED
    assert unit["verification"]["trust_level"]["reason"] == DISAGREES
    assert unit["other_records"]["disagreements_that_do_not_fail"] == []


def test_a_conflicting_upload_is_not_compared_and_does_not_fail_the_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out = _run(tmp_path, monkeypatch, capsys, another_directory(), role=CONFLICTING)
    unit = _unit(out)
    assert code == NO_RUN_LIST
    assert unit["state"] == "verified"
    assert unit["verification"]["trust_level"]["reason"] != DISAGREES
    assert unit["other_records"]["compared"] == 0
    assert unit["other_records"]["not_given"] == []
    assert unit["other_records"]["disagreements_that_do_not_fail"] == []


def test_a_record_that_disagrees_with_a_counting_record_still_fails_beside_a_replaced_record_and_an_upload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    counting, replaced, upload = another_directory(), another_plan_stage(), another_plan_stage()
    upload["stages"]["plan"]["compiler"]["version"] = "8.8.8"
    statement = statement_listing(
        counting=[record_digest(counting)], accepted=[record_digest(replaced)], conflicting=[record_digest(upload)]
    )
    package = signed_package(tmp_path, run_statement=signed_run_statement(statement))
    trust_these_keys(monkeypatch, throwaway_keys())
    files = {name: data for each in (counting, replaced, upload) for name, data in stored(record_bytes(each)).items()}
    given = given_folder(tmp_path / "given", files)
    code, out, _ = run_cli(
        monkeypatch, capsys, *verify_argv(tmp_path, package.archive, "--cited-files", str(given), "--format", "json")
    )
    unit = _unit(out)
    assert code == ExitCode.INTEGRITY_FAILED
    assert unit["verification"]["trust_level"]["reason"] == DISAGREES
    assert unit["other_records"]["compared"] == 2


def test_an_accepted_record_that_a_later_attempt_replaced_and_is_not_given_is_named_and_the_unit_is_not_fully_checked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    other = another_plan_stage()
    code, out = _run(tmp_path, monkeypatch, capsys, other, role=REPLACED, held=False)
    found = _unit(out)["other_records"]
    assert code == ExitCode.COVERAGE_GAP
    assert {"stage": "plan", "digest": record_digest(other)} in found["not_given"]
    assert found["wrong_files"] == []
    assert found["notes"][-1] == UNIT_NOT_FULLY_CHECKED


def test_a_file_given_for_an_accepted_record_that_a_later_attempt_replaced_that_is_not_it_fails_with_exit_9(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    other = another_plan_stage()
    other["verdict"]["value"] = "not_met"
    code, out = _run(tmp_path, monkeypatch, capsys, other, role=REPLACED)
    found = _unit(out)["other_records"]
    assert code == ExitCode.INTEGRITY_FAILED
    assert found["wrong_files"] == [
        {"stage": "plan", "digest": record_digest(other), "reason": "other_record_fails_its_integrity_checks"}
    ]
    assert found["compared"] == 0
    assert found["notes"][-1] == UNIT_FAILS


def test_a_record_that_counts_but_is_not_given_is_named_in_the_unit_and_not_compared(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    other = another_directory()
    code, out = _run(tmp_path, monkeypatch, capsys, other, held=False)
    unit = _unit(out)
    assert code == ExitCode.COVERAGE_GAP
    found = unit["other_records"]
    assert found["compared"] == 0
    assert {"stage": "plan", "digest": record_digest(other)} in found["not_given"]
    assert unit["verification"]["unit_records"]["accepted_records_not_given"] == found["not_given"]


def test_a_unit_with_a_missing_accepted_record_is_not_shown_as_fully_checked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out = _run(tmp_path, monkeypatch, capsys, another_directory(), held=False, text=True)
    assert code == ExitCode.COVERAGE_GAP
    assert UNIT_NOT_FULLY_CHECKED in out
    assert "are in neither the package nor the --cited-files folder" in out


def test_a_file_given_for_a_record_that_counts_that_holds_something_else_fails_the_package_with_exit_9(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    other = another_directory()
    other["verdict"]["value"] = "not_met"
    code, out = _run(tmp_path, monkeypatch, capsys, other, text=True)
    assert code == ExitCode.INTEGRITY_FAILED
    assert "is not that record, because it holds a record that breaks one of a record's own integrity checks" in out
    assert UNIT_FAILS in out


def test_a_record_that_fails_its_integrity_check_is_not_compared_and_makes_the_package_exit_9(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    other = another_directory()
    other["verdict"]["value"] = "not_met"
    code, out = _run(tmp_path, monkeypatch, capsys, other)
    unit = _unit(out)
    assert code == ExitCode.INTEGRITY_FAILED
    found = unit["other_records"]
    assert found["compared"] == 0
    assert found["wrong_files"] == [
        {"stage": "plan", "digest": record_digest(other), "reason": "other_record_fails_its_integrity_checks"}
    ]
    assert unit["verification"]["trust_level"]["reason"] == "other_record_wrong_file"


def test_a_unit_that_exits_9_for_a_wrong_file_keeps_its_row_in_the_population_table_with_the_contract_s_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    other = another_directory()
    other["verdict"]["value"] = "not_met"
    statement = statement_listing(counting=[record_digest(other)])
    package = signed_package(tmp_path, run_statement=signed_run_statement(statement))
    trust_these_keys(monkeypatch, throwaway_keys())
    given = given_folder(tmp_path / "given", stored(record_bytes(other)))
    out_folder = tmp_path / "out"
    argv = verify_argv(
        tmp_path, package.archive, "--cited-files", str(given), "--out", str(out_folder), "--format", "json"
    )
    code, text, _ = run_cli(monkeypatch, capsys, *argv)
    assert code == ExitCode.INTEGRITY_FAILED
    assert json.loads(text)["records_counted"] == 0
    (table,) = out_folder.glob("**/population.csv")
    (row,) = csv.DictReader(io.StringIO(table.read_text(encoding="utf-8-sig")))
    assert (row["unit"], row["record_check"], row["trust_level"], row["trust_level_reason"]) == (
        "root",
        "checked",
        "self_attested",
        "other_record_wrong_file",
    )


def test_a_unit_whose_comparison_is_not_made_has_no_other_records_object_even_when_the_statement_lists_some(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A run whose statement the package leaves out does not hold, so none of its records is checked or compared."""
    other = another_directory()
    package = signed_package(tmp_path, without_statement=True)
    trust_these_keys(monkeypatch, throwaway_keys())
    given = given_folder(tmp_path / "given", stored(record_bytes(other)))
    argv = verify_argv(tmp_path, package.archive, "--cited-files", str(given), "--format", "json")
    code, out, _ = run_cli(monkeypatch, capsys, *argv)
    unit = _unit(out)
    assert code == ExitCode.INTEGRITY_FAILED
    assert unit["state"] == "run_does_not_hold"
    assert unit["verification"] is None
    assert unit["other_records"] is None


def test_a_record_with_cited_files_not_held_has_no_other_records_object(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    other = another_directory()
    statement = statement_listing(counting=[record_digest(other)])
    package = signed_package(tmp_path, cited_files=False, run_statement=signed_run_statement(statement))
    trust_these_keys(monkeypatch, throwaway_keys())
    given = given_folder(tmp_path / "given", stored(record_bytes(other)))
    argv = verify_argv(tmp_path, package.archive, "--cited-files", str(given), "--format", "json")
    _, out, _ = run_cli(monkeypatch, capsys, *argv)
    unit = _unit(out)
    assert unit["state"] == "cited_files_not_held"
    assert unit["other_records"] is None


def test_a_record_that_disagrees_and_misses_another_record_ends_with_the_sentence_that_the_unit_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    other = another_directory()
    statement = statement_listing(counting=[record_digest(other), "sha256:" + "ab" * 32])
    package = signed_package(tmp_path, run_statement=signed_run_statement(statement))
    trust_these_keys(monkeypatch, throwaway_keys())
    given = given_folder(tmp_path / "given", stored(record_bytes(other)))
    argv = verify_argv(tmp_path, package.archive, "--cited-files", str(given), "--format", "json")
    code, out, _ = run_cli(monkeypatch, capsys, *argv)
    unit = _unit(out)
    assert code == ExitCode.INTEGRITY_FAILED
    assert unit["state"] == "does_not_verify"
    assert unit["other_records"]["notes"][-1] == UNIT_FAILS


def test_an_audit_package_requires_every_accepted_record_and_gives_the_report_what_was_found(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    calls: list[dict[str, Any]] = []
    real = verified.verification_report

    def spy(*args: Any, **kwargs: Any) -> Any:
        calls.append(kwargs)
        return real(*args, **kwargs)

    monkeypatch.setattr(verified, "verification_report", spy)
    other = another_directory()
    other["verdict"]["value"] = "not_met"
    _run(tmp_path, monkeypatch, capsys, other)
    (call,) = calls
    assert call["every_accepted_record_required"] is True
    assert call["records_given_with_a_wrong_file"] == (record_digest(other),)
    assert call["records_not_read"] == ()
    assert call["other_records"] == ()


def test_a_unit_whose_every_accepted_record_is_given_and_compared_is_policy_enforced_with_nothing_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Only the missing run list keeps the package itself from exiting 0."""
    code, out = _run(tmp_path, monkeypatch, capsys, another_plan_stage(), role=REPLACED)
    unit = _unit(out)
    assert code == NO_RUN_LIST
    assert unit["state"] == "verified"
    assert unit["verification"]["trust_level"]["level"] == "policy_enforced"
    found = unit["other_records"]
    assert (found["not_given"], found["wrong_files"], found["not_read"]) == ([], [], [])
    assert found["compared"] == found["other_accepted_records"] == 1
    assert UNIT_FAILS not in found["notes"] and UNIT_NOT_FULLY_CHECKED not in found["notes"]


def test_a_wrong_file_is_not_blamed_on_the_run_statement_in_the_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    other = another_directory()
    other["verdict"]["value"] = "not_met"
    code, out = _run(tmp_path, monkeypatch, capsys, other, text=True)
    assert code == ExitCode.INTEGRITY_FAILED
    assert "DOES NOT HOLD" not in out
    assert "the run statement given does not verify, or does not match this record" not in out
    assert (
        "Verification failed: a file held in the package or given beside it for another record that the run "
        "statement accepts" in out
    )


def test_a_unit_that_agrees_but_has_accepted_records_not_given_has_its_own_first_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _, out = _run(tmp_path, monkeypatch, capsys, another_plan_stage(), role=REPLACED, held=False, text=True)
    assert VERIFY_OTHER_RECORDS_NOT_GIVEN in out
    assert "the record is not signed" not in out


def test_the_unit_notes_count_the_conflicting_uploads_of_the_run_statement_and_the_json_says_how_many(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _, out = _run(tmp_path, monkeypatch, capsys, another_directory(), role=CONFLICTING)
    found = _unit(out)["other_records"]
    assert found["conflicting_uploads"] == 1
    assert CONFLICTING_UPLOADS_SENTENCES[0].format(count=1) in found["notes"]


def test_a_unit_whose_statement_lists_no_conflicting_upload_has_no_note_about_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _, out = _run(tmp_path, monkeypatch, capsys, another_plan_stage(), role=REPLACED)
    found = _unit(out)["other_records"]
    assert found["conflicting_uploads"] == 0
    assert not any("conflicted" in note for note in found["notes"])
