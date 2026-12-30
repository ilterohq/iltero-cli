"""What an audit package shows of a run in which the check of one record did not finish, and of a record that fails its
own integrity check, end to end through the command."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.statement import RecordComparison
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.car import verify
from iltero.assurance.car.audit_package import runs, unit_checks, unit_readings
from iltero.assurance.car.audit_package.package_files import PERIOD_REPORT_FILE
from iltero.assurance.car.audit_package.render import FOLDER_DOES_NOT_HOLD, NOT_COUNTED, RUN_CHECK_DID_NOT_FINISH_LINE
from iltero.assurance.car.audit_package.runs import NOT_COUNTED_AFTER_UNFINISHED
from iltero.assurance.car.audit_package.unit_checks import OWN_INTEGRITY_FAILS
from iltero.assurance.car.loaded_record import record_in_run_folder
from iltero.assurance.car.record_package import written_paths_problem
from iltero.assurance.car.verified import VerifyReport
from iltero.commands import audit
from iltero.core.exceptions import InvalidInputError
from iltero.core.exit_codes import ExitCode
from tests.unit.assurance.car.audit_package.packages import RECORD, SAMPLE_RUN, signed_package
from tests.unit.assurance.car.audit_package.packages import record_with_a_wrong_verdict as wrong_verdict
from tests.unit.assurance.car.audit_package.test_package_outputs import NOW
from tests.unit.assurance.car.audit_package.test_package_trust import _run, _unit

CHANGED = "units/root/plan/redaction-policy.json"


@pytest.fixture(autouse=True)
def _fixed_time(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(audit, "utc_now", lambda: NOW)


def _two_records_in_a_run_that_holds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fails_for_root: bool = True
) -> dict[str, bytes]:
    """A second copy of the sample record, in a unit folder of its own, and a run the contract finds no problem in. The
    verification of the record in the folder ``root`` stops with an error the CLI reports, when ``fails_for_root``."""
    # The contract's samples hold only one signed record, so a second record never matches the run statement. The
    # contract's check of the folder is patched out to give a run that holds.
    monkeypatch.setattr(runs, "run_problems", lambda *args, **kwargs: [])
    if fails_for_root:
        real = unit_checks.verify_record

        def stops_for_root(record: Any, *args: Any, **kwargs: Any) -> VerifyReport:
            if "/units/root/" in str(record.source):
                raise InvalidInputError("the record could not be verified")
            return real(record, *args, **kwargs)

        monkeypatch.setattr(unit_checks, "verify_record", stops_for_root)
    (tmp_path / "copy").mkdir()
    record = signed_package(tmp_path / "copy").held[f"runs/{SAMPLE_RUN}/units/root/car.json"]
    return {f"runs/{SAMPLE_RUN}/units/other/car.json": record}


def _states(document: dict[str, Any]) -> dict[str, str]:
    (run,) = document["runs"]
    return {unit["folder"]: unit["state"] for unit in run["units"]}


def test_a_record_with_a_cited_file_that_differs_whose_verification_stops_leaves_its_run_unfinished(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    extra = _two_records_in_a_run_that_holds(tmp_path, monkeypatch)
    _, _, document, _ = _run(tmp_path, monkeypatch, capsys, extra_files=extra, changed_cited_file=CHANGED)
    (run,) = document["runs"]
    assert "run_check_did_not_finish" in [problem["reason"] for problem in run["problems"]]
    assert _states(document) == {"other": "cited_files_differ", "root": "cited_files_differ"}
    assert document["records_counted"] == 0
    reasons = [entry["reason"] for entry in document["period_report"]["gaps"]["records_not_checked"]]
    assert reasons == ["check_did_not_finish"] * 2


def test_a_failure_found_beside_a_record_whose_check_stops_is_kept_with_what_was_found_of_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    extra = _two_records_in_a_run_that_holds(tmp_path, monkeypatch)
    code, text, document, _ = _run(tmp_path, monkeypatch, capsys, extra_files=extra, changed_cited_file=CHANGED)
    other = _unit(document, "other")
    assert code == ExitCode.INTEGRITY_FAILED
    assert other["state"] == "cited_files_differ"
    assert other["verification"]["trust_level"]["reason"] == "integrity_failed"
    assert any(CHANGED in problem for problem in other["problems"])
    assert NOT_COUNTED_AFTER_UNFINISHED in other["problems"]
    assert "Its own check gave trust level" in text


def test_a_record_whose_check_passed_is_not_called_unfinished_when_another_check_did_not_finish(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    extra = _two_records_in_a_run_that_holds(tmp_path, monkeypatch)
    _, text, document, _ = _run(tmp_path, monkeypatch, capsys, extra_files=extra)
    other = _unit(document, "other")
    assert (other["state"], other["problems"], other["verification"]) == ("not_counted", [], None)
    assert _unit(document, "root")["state"] == "check_did_not_finish"
    assert " ".join(NOT_COUNTED.split()) in " ".join(text.split())
    assert text.count("The check of this record did not finish.") == 1


def test_the_period_report_has_the_real_count_of_files_not_held_for_a_run_that_did_not_finish(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    extra = _two_records_in_a_run_that_holds(tmp_path, monkeypatch, fails_for_root=False)
    real = runs.unit_result

    def stops_for_other(context: unit_checks.UnitContext) -> Any:
        if context.folder == "other":
            raise InvalidInputError("the record could not be verified")
        return real(context)

    monkeypatch.setattr(runs, "unit_result", stops_for_other)
    _, _, document, written = _run(tmp_path, monkeypatch, capsys, extra_files=extra, cited_files=False)
    held = len(_unit(document, "root")["files_not_held"])
    assert held > 0
    entries = json.loads((written / PERIOD_REPORT_FILE).read_bytes())["gaps"]["records_not_checked"]
    assert [(entry["reason"], entry["files_not_held"]) for entry in entries] == [("check_did_not_finish", held)] * 2


def test_a_run_whose_only_problem_is_an_unfinished_check_is_not_said_not_to_hold(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    extra = _two_records_in_a_run_that_holds(tmp_path, monkeypatch)
    _, text, document, _ = _run(tmp_path, monkeypatch, capsys, extra_files=extra)
    (run,) = document["runs"]
    assert [problem["reason"] for problem in run["problems"]] == ["run_check_did_not_finish"]
    assert " ".join(RUN_CHECK_DID_NOT_FINISH_LINE.split()) in " ".join(text.split())
    assert "This run failed its checks" not in text
    assert " ".join(run["folder_sentence"].split()) == " ".join(RUN_CHECK_DID_NOT_FINISH_LINE.split())


def test_the_folder_sentence_of_a_run_that_does_not_hold_is_the_one_the_text_prints(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _, _, document, _ = _run(tmp_path, monkeypatch, capsys, without_statement=True)
    (run,) = document["runs"]
    assert run["folder_sentence"] == FOLDER_DOES_NOT_HOLD


def test_a_record_whose_cited_files_are_not_held_keeps_its_state_beside_a_record_whose_check_stops(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    extra = _two_records_in_a_run_that_holds(tmp_path, monkeypatch, fails_for_root=False)
    real = runs.unit_result

    def stops_for_other(context: unit_checks.UnitContext) -> Any:
        if context.folder == "other":
            raise InvalidInputError("the record could not be verified")
        return real(context)

    monkeypatch.setattr(runs, "unit_result", stops_for_other)
    _, _, document, _ = _run(tmp_path, monkeypatch, capsys, extra_files=extra, cited_files=False)
    root = _unit(document, "root")
    assert root["state"] == "cited_files_not_held"
    assert NOT_COUNTED_AFTER_UNFINISHED in root["problems"]
    assert root["files_not_held"]


def test_the_unfinished_check_problem_is_given_once_when_an_error_comes_after_it_was_added(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    extra = _two_records_in_a_run_that_holds(tmp_path, monkeypatch)
    real = runs.signer_of
    calls: list[int] = []

    def fails_once(*args: Any, **kwargs: Any) -> Any:
        calls.append(1)
        if len(calls) == 1:
            raise InvalidInputError("the key could not be looked up")
        return real(*args, **kwargs)

    monkeypatch.setattr(runs, "signer_of", fails_once)
    _, _, document, _ = _run(tmp_path, monkeypatch, capsys, extra_files=extra)
    (run,) = document["runs"]
    assert [problem["reason"] for problem in run["problems"]] == ["run_check_did_not_finish"]


def _no_cited_file_is_opened(monkeypatch: pytest.MonkeyPatch) -> None:
    def opened(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("a file the record cites was opened")

    monkeypatch.setattr(unit_readings, "cited_files", opened)
    monkeypatch.setattr(unit_readings, "record_kept_files", opened)
    monkeypatch.setattr(verify, "record_kept_files", opened)


def test_a_record_that_fails_its_own_integrity_check_in_a_run_that_does_not_hold_says_so_and_opens_no_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _no_cited_file_is_opened(monkeypatch)
    _, text, document, _ = _run(tmp_path, monkeypatch, capsys, without_statement=True, record_bytes=wrong_verdict())
    unit = _unit(document)
    assert (unit["state"], unit["verification"], unit["files_not_held"]) == ("run_does_not_hold", None, [])
    assert OWN_INTEGRITY_FAILS in unit["problems"]
    assert OWN_INTEGRITY_FAILS in text


def test_a_record_that_passes_its_own_integrity_check_in_a_run_that_does_not_hold_has_no_such_problem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _, _, document, _ = _run(tmp_path, monkeypatch, capsys, without_statement=True)
    assert OWN_INTEGRITY_FAILS not in _unit(document)["problems"]


def test_a_record_that_fails_its_integrity_check_in_a_run_that_holds_names_the_failure_and_no_file_not_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(runs, "run_problems", lambda *args, **kwargs: [])
    _no_cited_file_is_opened(monkeypatch)
    _, text, document, _ = _run(tmp_path, monkeypatch, capsys, record_bytes=wrong_verdict())
    unit = _unit(document)
    assert unit["record_problems"]
    assert all("not given" not in problem for problem in unit["record_problems"])
    assert "not given" not in text
    assert "verdict" in " ".join(unit["record_problems"])


def _record_with_register(change: Callable[[list[dict[str, Any]]], None]) -> bytes:
    """The sample record with its evidence register changed by ``change``."""
    document = json.loads((Path(str(VECTORS)) / "records" / RECORD).read_text(encoding="utf-8"))
    change(document["evidence_refs"])
    return canonical_bytes(document)


def _names_a_path_of_another_unit(refs: list[dict[str, Any]]) -> None:
    refs[0]["path"] = "units/another/plan/file.json"


def test_a_record_that_cites_a_path_outside_its_unit_folder_is_read_and_opens_no_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _no_cited_file_is_opened(monkeypatch)
    _, _, document, _ = _run(
        tmp_path,
        monkeypatch,
        capsys,
        without_statement=True,
        record_bytes=_record_with_register(_names_a_path_of_another_unit),
    )
    (run,) = document["runs"]
    assert "record_not_read" not in [problem["reason"] for problem in run["problems"]]
    unit = _unit(document)
    assert (unit["state"], unit["files_not_held"], unit["cited_file_sources"]) == ("run_does_not_hold", [], {})
    assert OWN_INTEGRITY_FAILS in unit["problems"]


def test_a_record_in_a_run_folder_whose_paths_fail_the_integrity_checks_is_not_refused(tmp_path: Path) -> None:
    car_file = tmp_path / "units" / "root" / "car.json"
    car_file.parent.mkdir(parents=True)
    car_file.write_bytes(_record_with_register(_names_a_path_of_another_unit))
    record = record_in_run_folder(car_file, tmp_path)
    assert written_paths_problem(record.car) is not None


def _statement_names_every_record(monkeypatch: pytest.MonkeyPatch) -> None:
    """The comparison finds the edited record to be the subject, as its run statement would list it had it been signed
    for it. The contract's samples sign only the unedited record."""
    named = RecordComparison("sha256:" + "0" * 64, "subject", None, [], [], [])
    monkeypatch.setattr(unit_readings, "compare_record", lambda *args: named)


def test_a_record_that_cites_another_units_path_in_a_run_that_holds_does_not_verify_and_opens_no_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(runs, "run_problems", lambda *args, **kwargs: [])
    _statement_names_every_record(monkeypatch)
    _no_cited_file_is_opened(monkeypatch)
    code, _, document, _ = _run(
        tmp_path, monkeypatch, capsys, record_bytes=_record_with_register(_names_a_path_of_another_unit)
    )
    unit = _unit(document)
    assert (unit["state"], unit["sentence"], unit["files_not_held"]) == ("does_not_verify", None, [])
    assert any(problem.startswith("evidence_refs: ") for problem in unit["record_problems"])
    assert unit["verification"]["trust_level"]["reason"] == "integrity_failed"
    assert code == ExitCode.INTEGRITY_FAILED


def _lists_a_file_twice(refs: list[dict[str, Any]]) -> None:
    refs.insert(3, {**refs[2], "ref_id": f"{refs[2]['ref_id']}-again"})


def test_a_record_that_lists_one_file_twice_is_read_and_fails_its_own_integrity_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(runs, "run_problems", lambda *args, **kwargs: [])
    _statement_names_every_record(monkeypatch)
    _no_cited_file_is_opened(monkeypatch)
    _, _, document, _ = _run(tmp_path, monkeypatch, capsys, record_bytes=_record_with_register(_lists_a_file_twice))
    (run,) = document["runs"]
    assert "record_not_read" not in [problem["reason"] for problem in run["problems"]]
    unit = _unit(document)
    assert unit["state"] == "does_not_verify"
    assert any(problem.startswith("evidence_refs: ") for problem in unit["record_problems"])
