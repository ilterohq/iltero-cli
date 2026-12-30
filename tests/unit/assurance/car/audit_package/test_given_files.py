"""Checking an audit package's records against the cited files given beside it, through the command."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.fields import MAX_PATH_COMPONENTS
from iltero_schemas.statement import RecordComparison, StatementDifference
from iltero_schemas.vectors import kept_files_of

from iltero.assurance.car.audit_package import given_cited, unit_readings
from iltero.assurance.car.audit_package import verify as verify_module
from iltero.assurance.car.audit_package.given_cited import GivenCopyNotPlacedError, GivenForRecord
from iltero.assurance.car.audit_package.given_folder import GivenFolder
from iltero.assurance.car.audit_package.render_given import MOST_UNUSED_LISTED
from iltero.assurance.car.audit_package.verify import PackageResult, verify_audit_package
from iltero.assurance.car.loaded_record import record_in_run_folder
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.report.display import given_files_not_used_count
from iltero.assurance.car.verified import verify_record
from iltero.core.exceptions import IntegrityError
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_helper import signing_keys_source
from tests.unit.assurance.car.audit_package.packages import (
    NO_RUN_LIST,
    RECORD,
    SAMPLE_RUN,
    SignedPackage,
    record_naming_an_unlisted_key,
    run_cli,
    signed_package,
    throwaway_keys,
    trust_these_keys,
    verify_argv,
)

CITED = kept_files_of(RECORD)
DIFFERENCE = "the record's environment is not the run's"
CHANGED_PATH = "units/root/plan/redaction-policy.json"


def _hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _given(tmp_path: Path, *, omit: tuple[str, ...] = (), change: tuple[str, ...] = (), name: str = "given") -> Path:
    """A folder of the files the sample record cites, as a store keeps them, less the paths in ``omit`` and with the
    paths in ``change`` in other bytes."""
    folder = tmp_path / name
    (folder / SAMPLE_RUN).mkdir(parents=True)
    for path, data in CITED.items():
        if path in omit:
            continue
        stored = b"other bytes than the record names" if path in change else data
        target = folder / SAMPLE_RUN / _hex(data) / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(stored)
    return folder


def _check(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    package: SignedPackage,
    folder: Path | None,
    *options: str,
) -> tuple[int, str, str]:
    trust_these_keys(monkeypatch, throwaway_keys())
    given = [] if folder is None else ["--cited-files", str(folder)]
    return run_cli(monkeypatch, capsys, *verify_argv(tmp_path, package.archive, *given, *options))


def _differ_from_the_run_statement(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make every record differ from its run statement in one way."""
    real = unit_readings.compare_record

    def comparing(*args: Any, **kwargs: Any) -> RecordComparison:
        found = real(*args, **kwargs)
        difference = StatementDifference("another_environment", DIFFERENCE)
        return RecordComparison(
            found.record_digest, found.listed_as, found.replaced_by, [difference], found.notes, found.not_compared
        )

    monkeypatch.setattr(unit_readings, "compare_record", comparing)


def _unit(out: str) -> dict[str, Any]:
    (unit,) = [unit for run in json.loads(out)["runs"] for unit in run["units"]]
    return unit


def test_a_record_whose_cited_files_are_all_given_verifies_and_names_the_given_folder_as_their_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = signed_package(tmp_path, cited_files=False)
    code, out, _ = _check(tmp_path, monkeypatch, capsys, package, _given(tmp_path), "--format", "json")
    unit = _unit(out)
    assert code == NO_RUN_LIST, out
    assert unit["state"] == "verified"
    # The sample unit's run statement accepts records of other stages, which were not given.
    assert unit["verification"]["trust_level"] == {"level": "self_attested", "reason": "other_records_not_given"}
    assert unit["files_not_held"] == []
    assert set(unit["cited_file_sources"].values()) == {"given"}
    assert set(unit["cited_file_sources"]) == set(CITED)


def test_a_file_the_package_holds_is_never_read_from_the_given_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = signed_package(tmp_path)
    # Every file in the folder differs from the file the record names, and none is looked at.
    folder = _given(tmp_path, change=tuple(CITED))
    code, out, _ = _check(tmp_path, monkeypatch, capsys, package, folder, "--format", "json")
    unit = _unit(out)
    assert code == NO_RUN_LIST, out
    assert unit["state"] == "verified"
    assert set(unit["cited_file_sources"].values()) == {"package"}


def test_a_cited_file_that_is_neither_in_the_package_nor_given_leaves_the_record_unchecked_with_a_coverage_gap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = signed_package(tmp_path, cited_files=False)
    folder = _given(tmp_path, omit=(CHANGED_PATH,))
    _, out, _ = _check(tmp_path, monkeypatch, capsys, package, folder, "--format", "json")
    unit = _unit(out)
    assert unit["state"] == "cited_files_not_held"
    assert unit["verification"] is None
    assert [line.split()[0] for line in unit["files_not_held"]] == [CHANGED_PATH]
    assert CHANGED_PATH not in unit["cited_file_sources"]
    assert json.loads(out)["runs"][0]["units"][0]["sentence"] is not None


def _result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, package: SignedPackage, folder: Path | None
) -> PackageResult:
    """What the package is found to be, without the command line around it."""
    trust_these_keys(monkeypatch, throwaway_keys())
    return verify_audit_package(
        package.archive,
        signing_keys_source(),
        cited_files=folder,
        unsigned=False,
        scratch_dir=tmp_path / "scratch",
        allow_scratch_in_working_tree=False,
        checked_at=datetime(2026, 12, 21, tzinfo=UTC),
    )


def test_a_run_with_a_record_whose_cited_files_are_not_held_has_exit_6(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    package = signed_package(tmp_path, cited_files=False)
    (run,) = _result(tmp_path, monkeypatch, package, None).runs
    (unit,) = run.units
    assert unit.exit_code is ExitCode.COVERAGE_GAP
    assert run.exit_code is ExitCode.COVERAGE_GAP


def test_a_given_file_that_is_not_the_file_the_record_names_fails_the_record_with_exit_9(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = signed_package(tmp_path, cited_files=False)
    folder = _given(tmp_path, change=(CHANGED_PATH,))
    code, out, _ = _check(tmp_path, monkeypatch, capsys, package, folder, "--format", "json")
    unit = _unit(out)
    assert code == ExitCode.INTEGRITY_FAILED
    assert unit["state"] == "cited_files_differ"
    digest = f"sha256:{_hex(CITED[CHANGED_PATH])}"
    assert unit["problems"] == [
        f"The file {CHANGED_PATH} given beside the package is not the file the record names, "
        f"which has the digest {digest} and is {len(CITED[CHANGED_PATH])} bytes."
    ]
    # The record was checked on its own as well, so the result says which trust level that check gave.
    assert unit["verification"]["trust_level"]["level"] != "policy_enforced"


def test_a_given_file_that_differs_outranks_a_file_that_is_not_held_and_both_and_the_differences_are_shown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = signed_package(tmp_path, cited_files=False)
    other = next(path for path in CITED if path != CHANGED_PATH)
    folder = _given(tmp_path, change=(CHANGED_PATH,), omit=(other,))
    _differ_from_the_run_statement(monkeypatch)
    code, out, _ = _check(tmp_path, monkeypatch, capsys, package, folder, "--format", "json")
    unit = _unit(out)
    assert unit["state"] == "cited_files_differ"
    assert code == ExitCode.INTEGRITY_FAILED
    assert [line.split()[0] for line in unit["files_not_held"]] == [other]
    assert unit["differences_from_statement"] == [DIFFERENCE]
    _, text, _ = _check(tmp_path, monkeypatch, capsys, package, folder)
    assert DIFFERENCE in text
    assert other in text


def test_files_given_that_nothing_cites_are_named_and_never_change_the_exit_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = signed_package(tmp_path, cited_files=False)
    folder = _given(tmp_path)
    plain, _, _ = _check(tmp_path, monkeypatch, capsys, package, folder)
    (folder / SAMPLE_RUN / ("f" * 64)).write_bytes(b"nothing cites this")
    (folder / "notes.txt").write_bytes(b"x")
    code, out, _ = _check(tmp_path, monkeypatch, capsys, package, folder)
    assert code == plain == NO_RUN_LIST
    assert given_files_not_used_count(2) in out
    assert f"  {SAMPLE_RUN}/{'f' * 64}\n  notes.txt\n" in out
    _, as_json, _ = _check(tmp_path, monkeypatch, capsys, package, folder, "--format", "json")
    found = json.loads(as_json)["given_files"]
    assert found["folder"] == str(folder)
    assert found["not_used"] == [f"{SAMPLE_RUN}/{'f' * 64}", "notes.txt"]
    assert found["not_used_count"] == 2


def test_a_store_export_s_records_are_not_reported_as_unused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = signed_package(tmp_path, cited_files=False)
    folder = _given(tmp_path)
    record = package.held[f"{package.run_folder}/units/root/car.json"]
    (folder / SAMPLE_RUN / _hex(record)).mkdir()
    (folder / SAMPLE_RUN / _hex(record) / "car.json").write_bytes(record)
    _, out, _ = _check(tmp_path, monkeypatch, capsys, package, folder, "--format", "json")
    # A record is unused unless the run statement names it, and this one is the record the statement lists.
    assert json.loads(out)["given_files"]["not_used"] == []


def test_many_unused_files_are_counted_and_only_the_first_names_are_printed_but_the_json_lists_every_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = signed_package(tmp_path, cited_files=False)
    folder = _given(tmp_path)
    for number in range(MOST_UNUSED_LISTED + 5):
        (folder / f"unused-{number:02}.txt").write_bytes(b"x")
    code, out, _ = _check(tmp_path, monkeypatch, capsys, package, folder)
    assert code == NO_RUN_LIST
    assert given_files_not_used_count(MOST_UNUSED_LISTED + 5) in out
    assert f"unused-{MOST_UNUSED_LISTED - 1:02}.txt" in out
    assert f"unused-{MOST_UNUSED_LISTED:02}.txt" not in out
    assert "and 5 more" in out
    _, as_json, _ = _check(tmp_path, monkeypatch, capsys, package, folder, "--format", "json")
    found = json.loads(as_json)["given_files"]
    assert found["not_used_count"] == MOST_UNUSED_LISTED + 5
    assert len(found["not_used"]) == MOST_UNUSED_LISTED + 5


def test_a_package_checked_with_no_given_folder_says_none_was_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = signed_package(tmp_path)
    _, out, _ = _check(tmp_path, monkeypatch, capsys, package, None, "--format", "json")
    assert json.loads(out)["given_files"] is None


def test_a_given_folder_that_holds_a_link_is_refused_with_exit_5_before_the_package_is_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = signed_package(tmp_path, cited_files=False)
    folder = _given(tmp_path)
    (tmp_path / "elsewhere").write_bytes(b"x")
    try:
        (folder / SAMPLE_RUN / ("a" * 64)).symlink_to(tmp_path / "elsewhere")
    except OSError:
        pytest.skip("this system does not allow a link to be made")

    def not_read(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("the package was read before the folder was refused")

    monkeypatch.setattr(verify_module, "unpack_audit_package", not_read)
    code, out, err = _check(tmp_path, monkeypatch, capsys, package, folder)
    assert code == ExitCode.INVALID_INPUT
    assert "Audit package" not in out
    assert "a" * 64 in err


def test_a_folder_deeper_than_a_cited_path_can_be_is_refused_with_exit_5(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = signed_package(tmp_path, cited_files=False)
    folder = _given(tmp_path)
    (folder / SAMPLE_RUN).joinpath(*(f"d{part}" for part in range(MAX_PATH_COMPONENTS + 1))).mkdir(parents=True)
    code, _, err = _check(tmp_path, monkeypatch, capsys, package, folder)
    assert code == ExitCode.INVALID_INPUT
    assert "deeper" in err


def test_a_given_file_that_changed_after_the_listing_stops_the_whole_command_with_exit_5(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = signed_package(tmp_path, cited_files=False)
    folder = _given(tmp_path)
    real = GivenFolder.open

    def open_then_change(path: Path) -> GivenFolder:
        listed = real(path)
        changed = next(file for file in (path / SAMPLE_RUN).rglob("*") if file.is_file())
        changed.write_bytes(changed.read_bytes() + b" changed")
        return listed

    monkeypatch.setattr(verify_module.GivenFolder, "open", staticmethod(open_then_change))
    code, _, err = _check(tmp_path, monkeypatch, capsys, package, folder)
    assert code == ExitCode.INVALID_INPUT
    assert "is no longer the file the CLI listed" in err


def test_a_given_folder_that_is_not_an_existing_folder_is_a_usage_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = signed_package(tmp_path, cited_files=False)
    (tmp_path / "a-file").write_bytes(b"x")
    for not_a_folder in (tmp_path / "a-file", tmp_path / "missing"):
        code, _, _ = _check(tmp_path, monkeypatch, capsys, package, not_a_folder)
        assert code == ExitCode.USAGE_ERROR


def test_a_given_folder_that_overlaps_the_scratch_folder_is_a_usage_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = signed_package(tmp_path, cited_files=False)
    code, _, err = _check(tmp_path, monkeypatch, capsys, package, tmp_path)
    assert code == ExitCode.USAGE_ERROR
    assert "Choose folders that do not overlap." in err


def _record_of(package: SignedPackage) -> CAR:
    return CAR.model_validate(json.loads(package.held[f"{package.run_folder}/units/root/car.json"]))


def test_only_the_bytes_the_record_names_are_copied_to_the_scratch_folder(tmp_path: Path) -> None:
    package = signed_package(tmp_path, cited_files=False)
    car = _record_of(package)
    folder = GivenFolder.open(_given(tmp_path, change=(CHANGED_PATH,)))
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    given = GivenForRecord(folder, car, run_id=SAMPLE_RUN, listed=frozenset(), scratch=scratch)
    for key in given:
        given[key]
    copied = {path for path in CITED if (scratch / "runs" / SAMPLE_RUN / path).is_file()}
    assert copied == set(CITED) - {CHANGED_PATH}
    for path in copied:
        assert (scratch / "runs" / SAMPLE_RUN / path).read_bytes() == CITED[path]


def test_a_file_the_package_lists_is_not_asked_of_the_given_folder(tmp_path: Path) -> None:
    package = signed_package(tmp_path, cited_files=False)
    car = _record_of(package)
    listed = frozenset(f"runs/{SAMPLE_RUN}/{path}" for path in CITED)
    given = GivenForRecord(GivenFolder.open(_given(tmp_path)), car, run_id=SAMPLE_RUN, listed=listed, scratch=tmp_path)
    assert len(given) == 0


def test_a_given_copy_whose_path_a_folder_holds_has_no_place_and_is_an_integrity_failure_not_a_full_disk(
    tmp_path: Path,
) -> None:
    package = signed_package(tmp_path, cited_files=False)
    scratch = tmp_path / "scratch"
    (scratch / "runs" / SAMPLE_RUN / CHANGED_PATH).mkdir(parents=True)
    given = GivenForRecord(
        GivenFolder.open(_given(tmp_path)), _record_of(package), run_id=SAMPLE_RUN, listed=frozenset(), scratch=scratch
    )
    key = next(key for key in given if key.endswith(f"{_hex(CITED[CHANGED_PATH])}/{CHANGED_PATH}"))
    with pytest.raises(GivenCopyNotPlacedError, match="cannot place"):
        given[key]


def test_a_given_copy_whose_parent_path_is_a_file_has_no_place_either(tmp_path: Path) -> None:
    package = signed_package(tmp_path, cited_files=False)
    scratch = tmp_path / "scratch"
    parent = scratch / "runs" / SAMPLE_RUN / "units" / "root" / "plan"
    parent.parent.mkdir(parents=True)
    parent.write_bytes(b"a file where the record's files need a folder")
    given = GivenForRecord(
        GivenFolder.open(_given(tmp_path)), _record_of(package), run_id=SAMPLE_RUN, listed=frozenset(), scratch=scratch
    )
    key = next(key for key in given if key.endswith(f"{_hex(CITED[CHANGED_PATH])}/{CHANGED_PATH}"))
    with pytest.raises(GivenCopyNotPlacedError):
        given[key]


def test_a_given_copy_that_has_no_place_fails_its_record_with_exit_9_and_not_the_package_with_exit_7(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = signed_package(tmp_path, cited_files=False)

    def no_place(*args: Any, **kwargs: Any) -> None:
        raise IntegrityError("archive member already exists at the destination: a file")

    monkeypatch.setattr(given_cited, "write_listed_file", no_place)
    _differ_from_the_run_statement(monkeypatch)
    code, out, _ = _check(tmp_path, monkeypatch, capsys, package, _given(tmp_path), "--format", "json")
    unit = _unit(out)
    assert unit["state"] == "check_did_not_finish"
    assert unit["problems"][0].startswith("The CLI cannot place a file given beside the package")
    assert unit["differences_from_statement"] == [DIFFERENCE]
    assert code == ExitCode.INTEGRITY_FAILED
    _, text, _ = _check(tmp_path, monkeypatch, capsys, package, _given(tmp_path, name="again"))
    assert "The check of this record did not finish" in text
    assert "does not verify" not in text


def test_files_a_stopped_check_did_not_read_are_counted_as_not_read_and_the_text_says_why(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = signed_package(tmp_path, cited_files=False)

    def no_place(*args: Any, **kwargs: Any) -> None:
        raise IntegrityError("archive member already exists at the destination: a file")

    monkeypatch.setattr(given_cited, "write_listed_file", no_place)
    _, out, _ = _check(tmp_path, monkeypatch, capsys, package, _given(tmp_path), "--format", "json")
    assert json.loads(out)["given_files"]["not_read_count"] > 0
    _, text, _ = _check(tmp_path, monkeypatch, capsys, package, _given(tmp_path, name="again"))
    assert "It also skips a file when the check of the record that cites it stopped early." in " ".join(text.split())


def test_two_unit_folders_whose_records_cite_the_same_files_are_both_given_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "copy").mkdir()
    record = signed_package(tmp_path / "copy").held[f"runs/{SAMPLE_RUN}/units/root/car.json"]
    package = signed_package(
        tmp_path, cited_files=False, extra_files={f"runs/{SAMPLE_RUN}/units/other/car.json": record}
    )
    _, out, _ = _check(tmp_path, monkeypatch, capsys, package, _given(tmp_path), "--format", "json")
    (run,) = json.loads(out)["runs"]
    assert {unit["folder"]: unit["state"] for unit in run["units"]}.keys() == {"root", "other"}
    assert all(unit["files_not_held"] == [] for unit in run["units"])
    assert all(unit["state"] != "check_did_not_finish" for unit in run["units"])


def test_a_full_disk_while_a_given_copy_is_written_is_exit_7(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = signed_package(tmp_path, cited_files=False)
    folder = _given(tmp_path)
    trust_these_keys(monkeypatch, throwaway_keys())
    # Only the copy of a given file sees this, so the package itself is unpacked first.
    monkeypatch.setattr(given_cited, "shutil", SimpleNamespace(disk_usage=lambda _path: SimpleNamespace(free=10)))
    code, _, err = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, package.archive, "--cited-files", str(folder)))
    assert code == ExitCode.RECORD_NOT_SAVED
    assert "a file given beside the package requires" in err
    assert "the audit package's run files need" not in err


def test_a_record_edited_to_name_a_key_the_signing_keys_file_lacks_is_in_a_run_that_does_not_hold_and_has_no_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = signed_package(tmp_path, cited_files=False, record_bytes=record_naming_an_unlisted_key())
    code, out, _ = _check(tmp_path, monkeypatch, capsys, package, _given(tmp_path), "--format", "json")
    unit = _unit(out)
    assert unit["state"] == "differs_from_statement"
    assert unit["verification"] is None
    assert code == ExitCode.INTEGRITY_FAILED


def test_a_record_is_not_trusted_as_checked_when_its_cited_files_do_not_hold(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trust_these_keys(monkeypatch, throwaway_keys())
    package = signed_package(tmp_path)
    run_folder = tmp_path / "run"
    for name, data in package.held.items():
        if name.startswith(f"{package.run_folder}/"):
            target = run_folder / name.removeprefix("runs/")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
    record = record_in_run_folder(run_folder / SAMPLE_RUN / "units/root/car.json", run_folder / SAMPLE_RUN)
    statement = package.held[f"{package.run_folder}/run-statement.json"]
    source = signing_keys_source()
    holding = verify_record(record, source, statement, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE)
    not_holding = verify_record(record, source, statement, cited_files_hold=False, compare_with=NO_RECORDS_TO_COMPARE)
    assert holding.verification.trust_level.level == "policy_enforced"
    assert not_holding.verification.trust_level.level != "policy_enforced"
