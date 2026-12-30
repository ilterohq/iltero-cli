"""What an audit package shows of a record of a run whose folder does not hold, which is not checked or counted, and of
the errors that stop a check, end to end through the command."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from iltero_schemas.audit_package import PERIOD_REPORT_GAPS

from iltero.assurance.car.audit_package import package_files, render_period_report, runs, unit_checks, unit_readings
from iltero.assurance.car.audit_package.package_files import (
    PERIOD_REPORT_FILE,
    POPULATION_FILE,
    OutputFolder,
    WrittenFile,
)
from iltero.assurance.car.audit_package.render import RUN_DOES_NOT_HOLD
from iltero.commands import audit
from iltero.core.exceptions import InvalidInputError
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_helper import signing_keys_source
from tests.unit.assurance.car.audit_package.packages import (
    SAMPLE_RUN,
    run_cli,
    signed_package,
    throwaway_keys,
    trust_these_keys,
    verify_argv,
)
from tests.unit.assurance.car.audit_package.packages import record_with_a_wrong_verdict as wrong_verdict
from tests.unit.assurance.car.audit_package.test_package_outputs import DAY, NOW

ONE_LINE = " ".join(RUN_DOES_NOT_HOLD.split())


@pytest.fixture(autouse=True)
def _fixed_time(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(audit, "utc_now", lambda: NOW)


def _run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    *options: str,
    **package: Any,
) -> tuple[int, str, dict[str, Any], Path]:
    """The text and the JSON of one package, each from its own check, and the folder ``--out`` wrote to."""
    trust_these_keys(monkeypatch, throwaway_keys())
    archive = signed_package(tmp_path, **package).archive
    out = tmp_path / "out"
    code, text, _ = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, archive, "--out", str(out), *options))
    _, as_json, _ = run_cli(
        monkeypatch, capsys, *verify_argv(tmp_path, archive, "--out", str(out / "again"), "--format", "json", *options)
    )
    return code, text, json.loads(as_json), out / DAY


def _unit(document: dict[str, Any], folder: str = "root") -> dict[str, Any]:
    (run,) = document["runs"]
    (unit,) = [each for each in run["units"] if each["folder"] == folder]
    found: dict[str, Any] = unit
    return found


def test_a_record_of_a_run_without_a_run_statement_is_not_checked_and_is_never_shown_as_verified(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, text, document, written = _run(tmp_path, monkeypatch, capsys, without_statement=True)
    unit = _unit(document)
    assert (code, unit["state"]) == (ExitCode.INTEGRITY_FAILED, "run_does_not_hold")
    assert (unit["record_verify_command"], unit["verification"]) == (None, None)
    assert ONE_LINE in " ".join(text.split())
    assert "Trust level" not in text
    assert (written / POPULATION_FILE).is_file() and (written / PERIOD_REPORT_FILE).is_file()


def test_the_text_says_how_many_records_the_period_report_counts_and_none_is_in_a_run_that_does_not_hold(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _, text, document, written = _run(tmp_path, monkeypatch, capsys, without_statement=True)
    assert "Records counted: 0" in text
    assert document["records_counted"] == 0
    assert "records_counted_in_runs_with_problems" not in document
    assert "records_counted" not in json.loads((written / PERIOD_REPORT_FILE).read_bytes())
    assert "records_counted" not in document["period_report"]


def test_the_count_line_is_printed_when_no_record_was_counted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _, text, document, _ = _run(tmp_path, monkeypatch, capsys, run_statement=b"not a run statement")
    assert "Records counted: 0" in text
    assert document["records_counted"] == 0


def test_the_count_line_names_a_record_of_a_run_that_holds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _, text, document, _ = _run(tmp_path, monkeypatch, capsys)
    assert "Records counted: 1" in text
    assert document["records_counted"] == 1


def test_the_folder_sentence_says_that_no_record_of_the_run_is_checked_or_counted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _, text, document, _ = _run(tmp_path, monkeypatch, capsys, without_statement=True)
    assert "relied on" not in text
    (run,) = document["runs"]
    assert run["folder_holds"] is False
    assert "No record of this run is checked or counted" in run["folder_sentence"]


@pytest.mark.parametrize(
    "changes",
    [{"organization_id": "1f6b3d2a-7c4e-4a95-8d10-e2b9c7a5f364"}, {"period_end": "2026-11-20T00:00:00Z"}],
    ids=["a_run_of_another_organization", "a_run_that_ended_after_the_period"],
)
def test_a_record_that_would_be_policy_enforced_in_a_run_with_a_problem_is_not_checked_and_not_counted(
    changes: dict[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, text, document, written = _run(tmp_path, monkeypatch, capsys, statement_changes=changes)
    unit = _unit(document)
    assert code == ExitCode.INTEGRITY_FAILED
    assert unit["state"] == "run_does_not_hold"
    assert unit["verification"] is None
    assert "Trust level" not in text
    assert document["records_counted"] == 0
    report = json.loads((written / PERIOD_REPORT_FILE).read_bytes())
    assert report["gaps"]["runs_with_problems"]
    assert [entry["reason"] for entry in report["gaps"]["records_not_checked"]] == ["run_not_checked"]


def test_the_command_names_the_unit_folder_not_the_unit_the_record_names() -> None:
    command = unit_checks.command_for(SAMPLE_RUN, "other", signing_keys_source())
    assert command.endswith(f"runs/{SAMPLE_RUN}/units/other")
    assert command.count("units/other") == 1 and "units/root" not in command


def test_a_unit_folder_holding_a_copy_of_another_units_record_is_not_checked_and_has_no_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "copy").mkdir()
    record = signed_package(tmp_path / "copy").held[f"runs/{SAMPLE_RUN}/units/root/car.json"]
    _, text, document, _ = _run(
        tmp_path, monkeypatch, capsys, extra_files={f"runs/{SAMPLE_RUN}/units/other/car.json": record}
    )
    (run,) = document["runs"]
    assert "unit_folder_not_named_by_its_unit" in [problem["reason"] for problem in run["problems"]]
    assert {unit["folder"]: unit["state"] for unit in run["units"]} == {
        "other": "run_does_not_hold",
        "root": "run_does_not_hold",
    }
    assert all(unit["record_verify_command"] is None for unit in run["units"])
    assert "Unit other:" in text


def test_a_record_without_its_cited_files_and_without_a_statement_has_no_sentence_and_lists_the_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, text, document, written = _run(tmp_path, monkeypatch, capsys, cited_files=False, without_statement=True)
    unit = _unit(document)
    assert unit["state"] == "run_does_not_hold"
    assert (unit["sentence"], unit["record_verify_command"]) == (None, None)
    assert unit["files_not_held"] and "It cites these files, which are neither in the package nor given" in text
    assert "is the one the run statement names" not in text
    assert code == ExitCode.INTEGRITY_FAILED
    (entry,) = json.loads((written / PERIOD_REPORT_FILE).read_bytes())["gaps"]["records_not_checked"]
    assert (entry["reason"], entry["files_not_held"]) == ("run_not_checked", len(unit["files_not_held"]))


def test_a_refused_run_statement_lists_the_unit_folders_as_read_and_not_checked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, text, document, written = _run(tmp_path, monkeypatch, capsys, run_statement=b"not a run statement")
    (run,) = document["runs"]
    assert code == ExitCode.INTEGRITY_FAILED
    assert "Unit folders, not checked: root" in text
    assert "Nothing else in this folder is checked" not in text
    assert (run["unit_folders"], run["units"]) == (["root"], [])
    assert (written / POPULATION_FILE).is_file()


def test_a_record_that_fails_its_own_integrity_check_in_a_run_that_does_not_hold_is_not_checked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, _, document, written = _run(
        tmp_path, monkeypatch, capsys, cited_files=False, without_statement=True, record_bytes=wrong_verdict()
    )
    unit = _unit(document)
    assert code == ExitCode.INTEGRITY_FAILED
    assert (unit["state"], unit["verification"], unit["files_not_held"]) == ("run_does_not_hold", None, [])
    gaps = json.loads((written / PERIOD_REPORT_FILE).read_bytes())["gaps"]
    assert [entry["reason"] for entry in gaps["records_not_checked"]] == ["run_not_checked"]
    assert gaps["records_with_a_problem"] == []


def test_a_check_that_stopped_with_an_error_names_it_in_the_unit_s_problems_whatever_else_was_found(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fail(*args: Any, **kwargs: Any) -> None:
        raise InvalidInputError("the record could not be verified")

    monkeypatch.setattr(unit_checks, "verify_record", fail)
    _, text, document, _ = _run(
        tmp_path, monkeypatch, capsys, changed_cited_file="units/root/plan/redaction-policy.json"
    )
    unit = _unit(document)
    assert unit["state"] == "cited_files_differ"
    assert "the record could not be verified" in unit["problems"]
    # The other problem does not remove the digest and size the contract's sentence gives for the file.
    (differs,) = unit["cited_file_problems"]
    assert f"which has the digest {differs['digest']} and is {differs['size']} bytes." in " ".join(text.split())
    assert "The record names" not in text


def test_a_failure_to_make_the_notes_changes_neither_the_state_nor_the_reading_and_the_notes_say_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fail(*args: Any, **kwargs: Any) -> None:
        raise InvalidInputError("a scan report could not be read")

    monkeypatch.setattr(unit_checks, "vulnerability_notes", fail)
    _, _, document, written = _run(tmp_path, monkeypatch, capsys)
    unit = _unit(document)
    assert unit["state"] == "verified"
    assert unit["problems"] == []
    assert any("could not be made: a scan report could not be read" in note for note in unit["notes"])
    assert ",checked," in (written / POPULATION_FILE).read_text(encoding="utf-8")


def test_a_failed_comparison_with_the_run_statement_keeps_its_message(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fail(*args: Any, **kwargs: Any) -> None:
        raise InvalidInputError("the record could not be compared")

    monkeypatch.setattr(unit_readings, "compare_record", fail)
    _, text, document, _ = _run(tmp_path, monkeypatch, capsys)
    assert "the record could not be compared" in _unit(document)["problems"]
    assert "the record could not be compared" in text


def test_a_run_that_fails_after_its_statement_verified_keeps_the_statement_and_the_problems(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fail(*args: Any, **kwargs: Any) -> None:
        raise InvalidInputError("the records could not be read")

    monkeypatch.setattr(runs, "read_units", fail)
    _, _, document, _ = _run(tmp_path, monkeypatch, capsys)
    (run,) = document["runs"]
    assert run["refusal"]["reason"] == "run_not_checked"
    assert run["statement_digest"] is not None and run["signed_by"] is not None


def test_a_run_whose_check_stops_after_its_problems_were_found_shows_them_in_the_text_and_in_the_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fail(*args: Any, **kwargs: Any) -> None:
        raise InvalidInputError("the record could not be checked")

    monkeypatch.setattr(runs, "_check_unit", fail)
    changes = {"organization_id": "1f6b3d2a-7c4e-4a95-8d10-e2b9c7a5f364"}
    _, text, document, _ = _run(tmp_path, monkeypatch, capsys, statement_changes=changes)
    (run,) = document["runs"]
    assert run["refusal"]["reason"] == "run_not_checked" and run["problems"]
    assert "This run could not be checked: the record could not be checked" in text
    for problem in run["problems"]:
        assert f"Problem ({problem['reason']}):" in text


def test_a_record_the_run_statement_names_as_an_earlier_copy_gets_no_sentence_that_says_it_is_the_one_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    compare = unit_readings.compare_record
    monkeypatch.setattr(
        unit_readings,
        "compare_record",
        lambda *args: dataclasses.replace(compare(*args), listed_as="earlier_copy"),
    )
    _, text, document, _ = _run(tmp_path, monkeypatch, capsys, cited_files=False)
    unit = _unit(document)
    assert unit["state"] == "cited_files_not_held"
    assert (unit["sentence"], unit["record_verify_command"]) == (None, None)
    assert "It cites these files, which are neither in the package nor given" in text


def test_when_the_check_of_one_record_does_not_finish_no_record_of_its_run_is_counted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    real = runs.unit_result

    def fail_for_root(context: unit_checks.UnitContext) -> Any:
        if context.folder == "root":
            raise InvalidInputError("the record could not be verified")
        return real(context)

    monkeypatch.setattr(runs, "unit_result", fail_for_root)
    (tmp_path / "copy").mkdir()
    record = signed_package(tmp_path / "copy").held[f"runs/{SAMPLE_RUN}/units/root/car.json"]
    _, text, document, written = _run(
        tmp_path, monkeypatch, capsys, extra_files={f"runs/{SAMPLE_RUN}/units/other/car.json": record}
    )
    (run,) = document["runs"]
    assert "run_check_did_not_finish" in [problem["reason"] for problem in run["problems"]]
    assert {unit["folder"]: unit["state"] for unit in run["units"]} == {
        "other": "run_does_not_hold",
        "root": "check_did_not_finish",
    }
    assert "The check of another record of this run did not finish" in text
    gaps = json.loads((written / PERIOD_REPORT_FILE).read_bytes())["gaps"]
    assert [entry["reason"] for entry in gaps["records_not_checked"]] == ["check_did_not_finish"] * 2
    assert document["records_counted"] == 0


def test_a_run_that_fails_with_no_statement_has_the_problem_of_holding_none(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fail(*args: Any, **kwargs: Any) -> None:
        raise InvalidInputError("the records could not be read")

    monkeypatch.setattr(runs, "read_units", fail)
    _, _, document, _ = _run(tmp_path, monkeypatch, capsys, without_statement=True)
    (run,) = document["runs"]
    assert [each["reasons"] for each in document["period_report"]["gaps"]["runs_with_problems"]] == [
        ["run_check_did_not_finish", "run_statement_missing"]
    ]
    assert run["statement_digest"] is None


def test_a_cited_file_that_differs_shows_the_trust_level_its_own_check_gave(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _, text, document, _ = _run(
        tmp_path, monkeypatch, capsys, changed_cited_file="units/root/plan/redaction-policy.json"
    )
    assert _unit(document)["verification"]["trust_level"]["reason"] == "integrity_failed"
    assert "Its own check gave trust level" in text
    assert "It is given no trust level." not in text


def test_the_package_shows_the_version_of_the_cli_the_contract_and_the_time_of_the_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _, text, document, _ = _run(tmp_path, monkeypatch, capsys)
    checked = document["checked_by"]
    assert checked["checked_at"] == "2026-12-21T10:30:15Z"
    assert f"Checked by iltero {checked['cli_version']} with contract version {checked['contract_version']}" in text
    assert "at 2026-12-21T10:30:15Z" in text


def _gaps_document(entries: list[dict[str, Any]]) -> dict[str, Any]:
    return {"gaps": {key: (entries if key == "records_with_a_problem" else []) for key in PERIOD_REPORT_GAPS}}


def test_a_gap_with_more_than_twenty_entries_lists_twenty_and_says_where_the_rest_are(
    capsys: pytest.CaptureFixture[str],
) -> None:
    entries = [
        {"reason": "integrity_failed", "run_id": SAMPLE_RUN, "unit": f"unit-{number:02d}"} for number in range(21)
    ]
    render_period_report._gap_lines(_gaps_document(entries))
    text = " ".join(capsys.readouterr().out.split())
    assert text.count("unit-") == 20 and "unit-20" not in text
    assert "and 1 more. The JSON output lists them all." in text


def test_a_list_of_served_exceptions_and_one_of_project_exceptions_files_are_each_cut_at_twenty(
    capsys: pytest.CaptureFixture[str],
) -> None:
    records = [{"run_id": SAMPLE_RUN, "unit": "root"}]
    served = [{"exception_id": f"served-{n:02d}", "excepted_failures": 1, "records": records} for n in range(21)]
    files = [{"digest": f"digest-{n:02d}", "records": records} for n in range(21)]
    render_period_report._exception_lines({"exceptions_used": {"served": served, "project_exceptions_files": files}})
    text = " ".join(capsys.readouterr().out.split())
    assert text.count("served-") == 20 and text.count("digest-") == 20
    assert text.count("and 1 more. The JSON output lists them all.") == 2


def test_the_line_of_one_exception_counts_its_records_and_names_the_first_five(
    capsys: pytest.CaptureFixture[str],
) -> None:
    records = [{"run_id": SAMPLE_RUN, "unit": f"unit-{number:02d}"} for number in range(21)]
    served = [{"exception_id": "served", "excepted_failures": 21, "records": records}]
    files = [{"digest": "digest", "records": records}]
    render_period_report._exception_lines({"exceptions_used": {"served": served, "project_exceptions_files": files}})
    text = " ".join(capsys.readouterr().out.split())
    assert text.count("in 21 records: ") == 2
    assert text.count("unit-") == 10 and "unit-05" not in text
    assert text.count("and 16 more") == 2


def test_both_exceptions_counts_are_printed_when_they_are_zero(capsys: pytest.CaptureFixture[str]) -> None:
    render_period_report._exception_lines({"exceptions_used": {"served": [], "project_exceptions_files": []}})
    text = capsys.readouterr().out
    assert "served that the counted records used: 0" in text
    assert "Project exceptions files that the counted records used: 0" in text


def test_a_value_the_report_does_not_know_is_printed_as_not_known(capsys: pytest.CaptureFixture[str]) -> None:
    entries = [{"reason": "integrity_failed", "run_id": None, "unit": "root"}]
    render_period_report._gap_lines(_gaps_document(entries))
    assert "run_id not known" in capsys.readouterr().out


def test_a_dated_folder_that_is_a_link_is_refused_with_exit_7_before_the_package_is_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (tmp_path / "out").mkdir()
    (tmp_path / "out" / DAY).symlink_to(elsewhere, target_is_directory=True)
    not_a_package = tmp_path / "not-a-package.tar.gz"
    not_a_package.write_bytes(b"not an archive")
    code, out, err = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, not_a_package, "--out", str(tmp_path / "out")))
    assert (code, out) == (ExitCode.RECORD_NOT_SAVED, "")
    assert "link or is not a folder" in err
    assert list(elsewhere.iterdir()) == []


def test_a_dated_folder_that_is_a_file_is_refused_with_exit_7(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "out").mkdir()
    (tmp_path / "out" / DAY).write_bytes(b"a file")
    (tmp_path / "missing.tar.gz").write_bytes(b"not an archive")
    code, _, err = run_cli(
        monkeypatch, capsys, *verify_argv(tmp_path, tmp_path / "missing.tar.gz", "--out", str(tmp_path / "out"))
    )
    assert code == ExitCode.RECORD_NOT_SAVED and "link or is not a folder" in err


def test_a_failed_write_says_of_each_file_whether_it_was_written_is_there_or_was_not_written(tmp_path: Path) -> None:
    folder = tmp_path / DAY
    folder.mkdir()
    names = [POPULATION_FILE, PERIOD_REPORT_FILE]
    first, second = folder / POPULATION_FILE, folder / PERIOD_REPORT_FILE
    # No write began.
    assert package_files._refusal("no folder.", [], names, None) == (
        f"no folder. The CLI did not write {POPULATION_FILE}. The CLI did not write {PERIOD_REPORT_FILE}."
    )
    # The first file is there after its own failed write, so only the second is said not to be written.
    first.write_bytes(b"half")
    refusal = package_files._refusal("disk full.", [], names, first)
    assert f"The file {POPULATION_FILE} exists after the failed write." in refusal
    assert f"The CLI did not write {POPULATION_FILE}" not in refusal
    assert refusal.endswith(f"The CLI did not write {PERIOD_REPORT_FILE}.") and ".." not in refusal
    # The second file is there after its own failed write.
    second.write_bytes(b"half")
    refusal = package_files._refusal("disk full", [WrittenFile(first, "0" * 64)], names, second)
    assert f"The CLI wrote {POPULATION_FILE}. The file {PERIOD_REPORT_FILE} exists after the failed write." in refusal
    assert "did not write" not in refusal


def test_a_dated_folder_that_became_a_link_after_the_plan_says_neither_file_was_written(tmp_path: Path) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (tmp_path / DAY).symlink_to(elsewhere, target_is_directory=True)
    outputs: Any = SimpleNamespace(population_csv=b"table", period_report_json=b"report")
    written = package_files.write_outputs(OutputFolder(tmp_path / DAY, DAY, False), outputs)
    assert written.files == () and list(elsewhere.iterdir()) == []
    assert written.refusal is not None and "exists after" not in written.refusal
    assert written.refusal.endswith(
        f"The CLI did not write {POPULATION_FILE}. The CLI did not write {PERIOD_REPORT_FILE}."
    )
