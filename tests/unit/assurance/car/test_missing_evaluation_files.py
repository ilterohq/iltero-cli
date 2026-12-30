"""A runtime check record whose evaluation files are not given is not decided, and says so everywhere it is read."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

import pytest
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.vector_reports import vector_reader_signing_keys_file
from iltero_schemas.vectors.vector_run_statements import run_statement_vector_keys

from iltero import cli
from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.verified import verify_record
from iltero.assurance.iac.runtime.check.stage import assure_runtime_check
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_helper import signing_keys_source, trust_keys
from tests.smoke.conftest import OVERRIDE, requires_opa
from tests.unit.assurance.car.conftest import sample_record_folder
from tests.unit.assurance.iac.runtime.check.local_samples import FULL, as_the_samples_were_run, stage_inputs

RECORD = "iac/tracked_run_runtime_check"
LOCAL = "iac/local_run_runtime_check"


@pytest.fixture(autouse=True)
def _vector_trust(monkeypatch: pytest.MonkeyPatch) -> None:
    trusted = vector_reader_signing_keys_file(run_statement_vector_keys())
    trust_keys(monkeypatch, trusted.keys)


def _without_evaluation_files(tmp_path: Path, name: str = RECORD) -> Path:
    """The record's unit folder with its evaluation files removed."""
    unit = sample_record_folder(f"{name}.json", tmp_path / "folder").parent
    for folder in unit.rglob("evaluations"):
        shutil.rmtree(folder)
    return unit


def _run(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str, str]:
    monkeypatch.setattr(sys, "argv", ["iltero", "record", *argv])
    code = cli._run()
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def _statement() -> bytes:
    return (Path(str(VECTORS)) / "run_statements" / f"{RECORD}.json").read_bytes()


def test_a_record_without_its_evaluation_files_is_not_decided_and_exits_nine(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    unit = _without_evaluation_files(tmp_path)
    code, out, err = _run(monkeypatch, capsys, "verify", str(unit))
    assert code == ExitCode.INTEGRITY_FAILED
    assert "NOT DECIDED" in out
    assert "is not given" in err and "evaluations/001.json" in err


def test_the_json_form_of_a_record_without_its_evaluation_files_says_could_not_decide(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    unit = _without_evaluation_files(tmp_path)
    code, out, err = _run(monkeypatch, capsys, "verify", str(unit), "--format", "json")
    document = json.loads(out)
    assert code == ExitCode.INTEGRITY_FAILED
    assert (document["properties"]["integrity"]["state"], document["properties"]["integrity"]["reason"]) == (
        "could_not_decide",
        "runtime_files_not_given",
    )
    assert "evaluations/001.json" in err


def test_the_verdict_of_a_record_without_its_evaluation_files_starts_not_checked(tmp_path: Path) -> None:
    record = load_record(_without_evaluation_files(tmp_path) / "car.json")
    report = verify_record(
        record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )
    verdict = next(claim.value for claim in report.claims if claim.key == "verdict")
    assert verdict.startswith("NOT CHECKED — the record says: ")


def test_a_missing_file_beside_another_problem_is_an_integrity_failure_not_a_decision_not_made(
    tmp_path: Path,
) -> None:
    unit = _without_evaluation_files(tmp_path)
    policy = next(unit.rglob("redaction-policy.json"))
    policy.write_bytes(policy.read_bytes() + b" ")
    report = verify_record(
        load_record(unit / "car.json"),
        signing_keys_source(),
        None,
        cited_files_hold=True,
        compare_with=NO_RECORDS_TO_COMPARE,
    )
    assert report.exit_code is ExitCode.INTEGRITY_FAILED
    assert not report.not_decided
    assert report.verification.properties.integrity.state == "failed"


def test_a_changed_evaluation_file_is_an_integrity_failure_not_a_file_not_given(tmp_path: Path) -> None:
    unit = sample_record_folder(f"{RECORD}.json", tmp_path / "folder").parent
    changed = next(unit.rglob("evaluations/001.json"))
    changed.write_bytes(changed.read_bytes().replace(b"1", b"2", 1))
    report = verify_record(
        load_record(unit / "car.json"),
        signing_keys_source(),
        None,
        cited_files_hold=True,
        compare_with=NO_RECORDS_TO_COMPARE,
    )
    assert not report.not_decided
    assert report.exit_code is ExitCode.INTEGRITY_FAILED
    assert report.verification.properties.integrity.state == "failed"


def test_a_statement_that_lists_the_record_does_not_make_up_for_its_missing_files(tmp_path: Path) -> None:
    record = load_record(_without_evaluation_files(tmp_path) / "car.json")
    report = verify_record(
        record, signing_keys_source(), _statement(), cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )
    level = report.verification.trust_level
    assert (level.level, level.reason) == ("self_attested", "runtime_files_not_given")
    assert report.exit_code is ExitCode.INTEGRITY_FAILED


def test_the_report_of_a_record_without_its_evaluation_files_is_unverified_and_lists_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    unit = _without_evaluation_files(tmp_path)
    code, out, _ = _run(monkeypatch, capsys, "report", str(unit), "--exit-with-record")
    assert code == ExitCode.INTEGRITY_FAILED
    assert "UNVERIFIED" in out and "Nothing in this report is established." in out
    assert "evaluations/001.json" in out


def test_the_scope_of_a_record_without_its_evaluation_files_is_refused_with_the_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    unit = _without_evaluation_files(tmp_path)
    code, _, err = _run(monkeypatch, capsys, "scope", str(unit), "--stage", "runtime")
    assert code == ExitCode.INTEGRITY_FAILED
    said = " ".join(err.split())
    assert "could not be verified. " in said and "not given. Run `iltero record verify` to list them" in said
    assert "does not verify" not in said


@requires_opa
def test_a_replay_of_a_record_without_its_evaluation_files_exits_nine_and_names_how_to_list_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    if OVERRIDE:
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)
    unit = _without_evaluation_files(tmp_path)
    code, out, err = _run(monkeypatch, capsys, "replay", str(unit))
    assert code == ExitCode.INTEGRITY_FAILED
    assert "Run `iltero record verify` to list them" in out + err


def test_building_a_record_of_a_run_whose_evaluation_files_are_missing_exits_five_and_names_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    as_the_samples_were_run(monkeypatch)
    assure_runtime_check(stage_inputs(tmp_path, FULL))
    out = tmp_path / "out"
    for folder in out.rglob("evaluations"):
        shutil.rmtree(folder)
    code, _, err = _run(monkeypatch, capsys, "build", "--out", str(out), "--unit", "database")
    assert code == ExitCode.INVALID_INPUT
    assert "cannot open" in err and "evaluations/001.json" in err.replace("\\", "/")


def test_a_missing_resolution_file_is_not_given_and_exits_nine_not_an_integrity_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    unit = sample_record_folder(f"{RECORD}.json", tmp_path / "folder").parent
    for folder in unit.rglob("resolutions"):
        shutil.rmtree(folder)
    report = verify_record(
        load_record(unit / "car.json"),
        signing_keys_source(),
        None,
        cited_files_hold=True,
        compare_with=NO_RECORDS_TO_COMPARE,
    )
    assert report.not_decided
    assert report.problems == report.files_not_given != ()
    assert all("resolutions/001.json" in problem.where for problem in report.files_not_given[:1])
    assert report.verification.properties.integrity.state == "could_not_decide"
    code, out, err = _run(monkeypatch, capsys, "verify", str(unit))
    assert code == ExitCode.INTEGRITY_FAILED
    assert "NOT DECIDED" in out
    assert "is not given" in err and "resolutions/001.json" in err


def test_a_changed_resolution_file_is_an_integrity_failure_not_a_file_not_given(tmp_path: Path) -> None:
    unit = sample_record_folder(f"{RECORD}.json", tmp_path / "folder").parent
    changed = next(unit.rglob("resolutions/001.json"))
    changed.write_bytes(changed.read_bytes() + b" ")
    report = verify_record(
        load_record(unit / "car.json"),
        signing_keys_source(),
        None,
        cited_files_hold=True,
        compare_with=NO_RECORDS_TO_COMPARE,
    )
    assert not report.not_decided
    assert report.exit_code is ExitCode.INTEGRITY_FAILED
    assert report.verification.properties.integrity.state == "failed"
