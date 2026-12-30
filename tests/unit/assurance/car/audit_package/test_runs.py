"""Checking the runs an audit package holds, through the command: what each run and each record is shown to be."""

from __future__ import annotations

import dataclasses
import json
import shlex
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.audit_package import RUN_PROBLEMS, PackagedRun, RecordReading, RunProblem, RunReading
from iltero_schemas.statement import RecordComparison, StatementDifference
from iltero_schemas.vectors.audit_package_run_inputs import cited_files_of
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.car.audit_package import runs, unit_checks, unit_readings
from iltero.assurance.car.audit_package.render import render_run_text
from iltero.assurance.car.audit_package.runs import RUN_STATEMENT_NOT_READ, RunResult
from iltero.assurance.car.audit_package.scratch_paths import hidden, hidden_in
from iltero.assurance.car.audit_package.unit_result import UnitResult
from iltero.assurance.car.loaded_record import Problem
from iltero.assurance.car.report.display import record_with_its_cited_files, record_without_its_cited_files
from iltero.core.exceptions import EvaluatorError, InvalidInputError
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_helper import given_signing_keys_file
from tests.unit.assurance.car.audit_package.packages import (
    ARCHIVES,
    NO_RUN_LIST,
    SAMPLE_RUN,
    run_cli,
    signed_package,
    throwaway_keys,
    trust_these_keys,
    vector_trust,
    verify_argv,
)

SAMPLE = ARCHIVES / "a_package_with_its_files.tar.gz"


def _record_verify_command() -> str:
    """The command the output suggests. It names the signing keys file the check was given."""
    return (
        f"iltero record verify --statement runs/{SAMPLE_RUN}/run-statement.json "
        f"--signing-keys-file {shlex.quote(str(given_signing_keys_file()))} runs/{SAMPLE_RUN}/units/root"
    )


RUN_PROBLEM_CASES = json.loads((Path(str(VECTORS)) / "audit_package_runs" / "cases.json").read_text(encoding="utf-8"))[
    "run_problems"
]


def _verify(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    archive: Path,
    *options: str,
) -> tuple[int, str, str]:
    return run_cli(monkeypatch, capsys, *verify_argv(tmp_path, archive, *options))


def _units(document: dict[str, Any]) -> list[dict[str, Any]]:
    return [unit for run in document["runs"] for unit in run["units"]]


def test_the_sample_package_prints_the_sentence_for_a_record_without_its_cited_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, vector_trust("development"))
    code, out, _ = _verify(tmp_path, monkeypatch, capsys, SAMPLE)
    listing = cited_files_of(
        {"left_out": "all", "changed": {}, "given": [], "given_changed": [], "given_a_file_nothing_cites": False}
    )["listing"]
    sentence = record_without_its_cited_files(
        unit="root", files=listing, record_verify_command=_record_verify_command()
    )
    assert code == NO_RUN_LIST
    assert sentence in out
    assert "Policy-enforced" not in out


def test_the_contract_s_sample_package_with_every_cited_file_verifies_its_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, vector_trust("development"))
    archive = ARCHIVES / "a_package_with_every_file_its_record_cites.tar.gz"
    code, out, _ = _verify(tmp_path, monkeypatch, capsys, archive, "--format", "json")
    (unit,) = _units(json.loads(out))
    assert code == NO_RUN_LIST, out
    assert (unit["state"], unit["sentence"]) == ("verified", record_with_its_cited_files())
    assert unit["files_not_held"] == []


def test_a_record_with_every_cited_file_in_the_package_prints_its_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, throwaway_keys())
    package = signed_package(tmp_path)
    code, out, _ = _verify(tmp_path, monkeypatch, capsys, package.archive)
    assert code == NO_RUN_LIST, out
    assert record_with_its_cited_files() in out
    assert "Self-attested" in out
    assert f"runs/{SAMPLE_RUN}/units/root/car.json" in out
    assert str(tmp_path / "scratch") not in out


def test_the_json_gives_each_record_its_state_and_its_verification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, throwaway_keys())
    package = signed_package(tmp_path)
    _, out, _ = _verify(tmp_path, monkeypatch, capsys, package.archive, "--format", "json")
    (unit,) = _units(json.loads(out))
    assert unit["state"] == "verified"
    # The sample unit's run statement accepts records of other stages, which were not given.
    assert unit["verification"]["trust_level"] == {"level": "self_attested", "reason": "other_records_not_given"}
    assert unit["sentence"] == record_with_its_cited_files()


def test_the_json_of_the_sample_package_says_its_record_is_missing_cited_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, vector_trust("development"))
    _, out, _ = _verify(tmp_path, monkeypatch, capsys, SAMPLE, "--format", "json")
    (unit,) = _units(json.loads(out))
    assert unit["state"] == "cited_files_not_held"
    assert unit["verification"] is None
    assert unit["record_verify_command"] == _record_verify_command()
    assert len(unit["files_not_held"]) == 65


def test_a_cited_file_that_differs_gives_the_record_no_trust_level_and_exit_9(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, throwaway_keys())
    package = signed_package(tmp_path, changed_cited_file="units/root/plan/redaction-policy.json")
    code, out, _ = _verify(tmp_path, monkeypatch, capsys, package.archive)
    assert code == ExitCode.INTEGRITY_FAILED
    assert "The file units/root/plan/redaction-policy.json in the package is not the file the record names, " in out
    assert "which has the digest sha256:" in out
    assert " bytes." in out
    assert "Policy-enforced" not in out
    assert "differs from the statement in nothing" not in out


def test_a_record_that_cannot_be_read_is_a_problem_of_its_run_and_exit_9(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, throwaway_keys())
    package = signed_package(tmp_path, record_bytes=b"not a record")
    code, out, _ = _verify(tmp_path, monkeypatch, capsys, package.archive)
    assert code == ExitCode.INTEGRITY_FAILED
    assert "Problem (record_not_read): the record in the unit folder root could not be read" in out


def test_a_record_that_cannot_be_read_in_a_run_with_a_problem_is_named_and_has_no_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, throwaway_keys())
    package = signed_package(tmp_path, record_bytes=b"not a record")
    _, out, _ = _verify(tmp_path, monkeypatch, capsys, package.archive, "--format", "json")
    (run,) = json.loads(out)["runs"]
    assert run["units"] == [] and run["unit_folders"] == ["root"]
    assert {problem["reason"] for problem in run["problems"]} <= RUN_PROBLEMS
    _, text, _ = _verify(tmp_path, monkeypatch, capsys, package.archive)
    assert "Unit root:" not in text and "Policy-enforced" not in text
    assert "Unit folders whose record could not be read: root" in text


def test_a_run_statement_the_contract_refuses_names_its_run_folder_and_stops_the_check_of_that_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, throwaway_keys())
    package = signed_package(tmp_path, run_statement=b"not a run statement")
    code, out, _ = _verify(tmp_path, monkeypatch, capsys, package.archive)
    assert code == ExitCode.INTEGRITY_FAILED
    assert f"Run folder {SAMPLE_RUN}" in out
    assert "The run statement is refused (not_json)" in out
    assert "The records in this folder are not checked." in out
    assert "Unit folders, not checked: root" in out
    assert "Unit root" not in out


def test_one_good_run_and_one_bad_run_exit_9(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, throwaway_keys())
    other = "runs/00000000-0000-4000-8000-0000000000a1/notes.txt"
    package = signed_package(tmp_path, extra_files={other: b"a file with no run statement"})
    code, out, _ = _verify(tmp_path, monkeypatch, capsys, package.archive, "--format", "json")
    document = json.loads(out)
    states = {run["folder"]: [unit["state"] for unit in run["units"]] for run in document["runs"]}
    assert states == {SAMPLE_RUN: ["verified"], "00000000-0000-4000-8000-0000000000a1": []}
    assert code == ExitCode.INTEGRITY_FAILED


def test_a_record_that_differs_from_its_statement_prints_the_differences_then_the_contract_s_sentence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, vector_trust("development"))
    real = unit_readings.compare_record

    def comparing(*args: Any, **kwargs: Any) -> RecordComparison:
        found = real(*args, **kwargs)
        difference = StatementDifference("another_environment", "the record's environment is not the run's")
        return RecordComparison(
            found.record_digest, found.listed_as, found.replaced_by, [difference], found.notes, found.not_compared
        )

    monkeypatch.setattr(unit_readings, "compare_record", comparing)
    code, out, _ = _verify(tmp_path, monkeypatch, capsys, SAMPLE)
    assert code == ExitCode.INTEGRITY_FAILED
    assert "- the record's environment is not the run's" in out
    assert "It is given no trust level." in out
    flat = " ".join(out.split())
    sentence = "This record for unit root differs from its run statement in the ways listed before this sentence"
    assert sentence in flat
    assert flat.index("- the record's environment is not the run's") < flat.index(sentence)
    assert "units/root/plan/bundle.tar.gz" in flat[flat.index(sentence) :]
    assert "differs from the statement in nothing" not in out


@pytest.mark.parametrize("case", RUN_PROBLEM_CASES, ids=lambda case: case["name"])
def test_a_run_with_the_problems_the_contract_names_fails_and_prints_each(
    case: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    problems = tuple(RunProblem(each["reason"], each["problem"]) for each in case["problems"])
    reading = RunReading(PackagedRun("folder", None, {}, {}, ()), None, None, problems, ())
    run = RunResult("folder", None, None, None, problems, ("root",), (), reading)
    render_run_text(run)
    out = capsys.readouterr().out
    assert run.exit_code is (ExitCode.INTEGRITY_FAILED if problems else ExitCode.OK)
    for problem in problems:
        assert f"Problem ({problem.reason}): {problem.problem}" in out


def test_a_unit_that_verified_is_ok_and_one_with_files_not_held_is_a_coverage_gap() -> None:
    reading = RecordReading("root", "sha256:" + "0" * 64, None, None, "record_not_read", 0)
    assert UnitResult("root", "verified", reading).exit_code is ExitCode.OK
    assert UnitResult("root", "cited_files_not_held", reading).exit_code is ExitCode.COVERAGE_GAP
    for state in ("does_not_verify", "cited_files_differ", "differs_from_statement", "check_did_not_finish"):
        assert UnitResult("root", state, reading).exit_code is ExitCode.INTEGRITY_FAILED  # type: ignore[arg-type]


def test_the_json_of_a_record_that_differs_gives_the_contract_s_sentence_and_the_files_not_held(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, vector_trust("development"))
    real = unit_readings.compare_record

    def comparing(*args: Any, **kwargs: Any) -> RecordComparison:
        found = real(*args, **kwargs)
        difference = StatementDifference("another_environment", "the record's environment is not the run's")
        return RecordComparison(
            found.record_digest, found.listed_as, found.replaced_by, [difference], found.notes, found.not_compared
        )

    monkeypatch.setattr(unit_readings, "compare_record", comparing)
    _, out, _ = _verify(tmp_path, monkeypatch, capsys, SAMPLE, "--format", "json")
    (unit,) = _units(json.loads(out))
    assert unit["state"] == "differs_from_statement"
    assert unit["sentence"].startswith("This record for unit root differs from its run statement")
    assert unit["record_verify_command"] is not None
    assert len(unit["files_not_held"]) > 0


def test_an_error_the_cli_reports_while_it_checks_a_run_fails_that_run_and_exits_9(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, throwaway_keys())
    package = signed_package(tmp_path)

    def fail(*args: Any, **kwargs: Any) -> None:
        raise EvaluatorError("a key of the trust set does not say which file lists it")

    monkeypatch.setattr(runs, "signer_of", fail)
    code, out, _ = _verify(tmp_path, monkeypatch, capsys, package.archive, "--format", "json")
    (run,) = json.loads(out)["runs"]
    assert code == ExitCode.INTEGRITY_FAILED
    assert run["refusal"] == {
        "reason": runs.RUN_NOT_CHECKED,
        "message": "a key of the trust set does not say which file lists it",
    }


def test_an_error_the_cli_reports_while_it_checks_a_unit_ends_its_check_unfinished_and_exits_9(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, throwaway_keys())
    package = signed_package(tmp_path)

    def fail(*args: Any, **kwargs: Any) -> None:
        raise InvalidInputError("the record could not be verified")

    monkeypatch.setattr(unit_checks, "verify_record", fail)
    code, out, _ = _verify(tmp_path, monkeypatch, capsys, package.archive, "--format", "json")
    (unit,) = _units(json.loads(out))
    assert code == ExitCode.INTEGRITY_FAILED
    assert (unit["state"], unit["problems"], unit["verification"]) == (
        "check_did_not_finish",
        ["the record could not be verified"],
        None,
    )


def test_a_record_whose_verification_fails_is_shown_with_its_report_and_its_problems(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, throwaway_keys())
    package = signed_package(tmp_path)
    real = unit_checks.verify_record

    def failing(*args: Any, **kwargs: Any) -> Any:
        report = real(*args, **kwargs)
        return dataclasses.replace(report, problems=(Problem("units/root/plan", "does not match"),))

    monkeypatch.setattr(unit_checks, "verify_record", failing)
    code, out, _ = _verify(tmp_path, monkeypatch, capsys, package.archive)
    assert code == ExitCode.INTEGRITY_FAILED
    assert "units/root/plan: does not match" in out and "This record does not verify." in out
    _, as_json, _ = _verify(tmp_path, monkeypatch, capsys, package.archive, "--format", "json")
    (unit,) = _units(json.loads(as_json))
    assert unit["state"] == "does_not_verify" and unit["verification"] is not None
    assert unit["record_problems"] == ["units/root/plan: does not match"]


def test_a_run_statement_that_cannot_be_read_is_refused_with_its_own_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, throwaway_keys())
    package = signed_package(tmp_path)

    def fail(*args: Any, **kwargs: Any) -> None:
        raise InvalidInputError("the file is larger than a run statement can be")

    monkeypatch.setattr(runs, "statement_bytes", fail)
    code, out, _ = _verify(tmp_path, monkeypatch, capsys, package.archive, "--format", "json")
    (run,) = json.loads(out)["runs"]
    assert code == ExitCode.INTEGRITY_FAILED
    assert run["refusal"]["reason"] == RUN_STATEMENT_NOT_READ


def test_the_scratch_folder_is_never_named_in_what_is_printed_even_when_its_path_holds_a_space(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, throwaway_keys())
    package = signed_package(tmp_path)
    scratch = tmp_path / "scratch with a space"
    real = unit_checks.verify_record

    def noisy(record: Any, *args: Any, **kwargs: Any) -> Any:
        report = real(record, *args, **kwargs)
        where = str(record.root / "units" / "root" / "car.json")
        return dataclasses.replace(report, problems=(Problem(where, f"cannot read {record.root}"),), notes=(where,))

    monkeypatch.setattr(unit_checks, "verify_record", noisy)
    for options in ((), ("--format", "json")):
        argv = ["--scratch-dir", str(scratch), "audit", "package", str(package.archive), *options]
        _, out, err = run_cli(monkeypatch, capsys, *argv)
        assert "scratch with a space" not in out + err and "audit-package-" not in out + err
        assert "units/root/car.json" in out


def test_the_scratch_folder_is_hidden_in_a_message_a_document_and_a_home_folder_path() -> None:
    folder = Path("/home/alice with a space/.iltero/scratch/runs/audit-package-abc")
    assert hidden(f"{folder}/runs/run-1/units/root/car.json: bad", folder) == "runs/run-1/units/root/car.json: bad"
    # Windows writes the path under the folder with backslashes. A path inside the package always has slashes.
    windows = f"{folder}\\runs\\run-1\\units\\root\\car.json: bad"
    assert hidden(windows, folder) == "runs/run-1/units/root/car.json: bad"
    assert hidden(f"nothing under {folder}", folder) == "nothing under the audit package"
    document = {"list": [f"{folder}/a", 3], "inner": {"text": f"{folder}/b"}}
    assert hidden_in(document, folder) == {"list": ["a", 3], "inner": {"text": "b"}}


def test_a_run_the_cli_could_not_check_is_not_said_to_have_a_refused_run_statement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, throwaway_keys())
    package = signed_package(tmp_path)

    def fail(*args: Any, **kwargs: Any) -> None:
        raise EvaluatorError("a key of the trust set does not say which file lists it")

    monkeypatch.setattr(runs, "signer_of", fail)
    code, out, _ = _verify(tmp_path, monkeypatch, capsys, package.archive)
    assert code == ExitCode.INTEGRITY_FAILED
    assert "This run could not be checked: a key of the trust set does not say which file lists it" in out
    assert "The run statement is refused" not in out
