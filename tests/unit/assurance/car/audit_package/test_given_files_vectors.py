"""The contract's cases of a package read with cited files given beside it, checked by the whole command."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.audit_package import (
    MAX_OTHER_RECORD_BYTES,
    OTHER_RECORDS_FOLDER,
    RECORD_FILE_NAME,
    RUN_STATEMENT_FILE_NAME,
    RUNS_FOLDER,
)
from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.statement import verify_run_statement
from iltero_schemas.vectors.audit_package_given_files import GIVEN_FILES_VECTORS
from iltero_schemas.vectors.audit_package_population_inputs import archive_files
from iltero_schemas.vectors.audit_package_run_inputs import RUN_ID, changed_byte

from iltero.assurance.bundle.trust import es256_signature_verifies
from iltero.core.exit_codes import ExitCode
from tests.unit.assurance.car.audit_package.packages import (
    run_cli,
    signed_archive,
    throwaway_keys,
    trust_these_keys,
    vector_trust,
    verify_argv,
)
from tests.unit.assurance.car.audit_package.test_runs import ARCHIVES

CASES: list[dict[str, Any]] = json.loads((GIVEN_FILES_VECTORS / "cases.json").read_text(encoding="utf-8"))


def _given_folder(case: dict[str, Any], folder: Path) -> Path:
    """The files the case gives, each in its run folder at ``<digest>/<path>`` the record names, and the earlier
    stage's record at ``<digest>/car.json``."""
    run_folder = folder / RUN_ID
    run_folder.mkdir(parents=True)
    _, source = archive_files(case["given_from"], case["trust_set"], es256_signature_verifies)
    prefix = f"{RUNS_FOLDER}/{RUN_ID}/"
    cited = [name.removeprefix(prefix) for name in source if name.startswith(prefix)]
    named = [path for path in cited if path in case["sources"]] + case["given_changed"]
    for path in named:
        data = source[prefix + path]
        stored = changed_byte(data) if path in case["given_changed"] else data
        target = run_folder / hashlib.sha256(data).hexdigest() / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(stored)
    mode = case["earlier_stage_record"]
    if mode != "not_given":
        keys = vector_trust(case["trust_set"])
        statement = verify_run_statement(source[prefix + RUN_STATEMENT_FILE_NAME], keys, es256_signature_verifies)
        earlier_stage = statement.statement.predicate.units[0].stages[0]
        (earlier,) = earlier_stage.accepted_records
        (record_name,) = [name for name in source if name.startswith(prefix) and name.endswith(RECORD_FILE_NAME)]
        forged = json.loads(source[record_name])
        forged["change"]["digest"] = "sha256:" + "e" * 64
        files = {
            "not_a_record": b"these bytes are no record",
            "too_large": b" " * (MAX_OTHER_RECORD_BYTES + 1),
            "fails_integrity": canonical_bytes(forged),
            "another_record": source[record_name],
        }
        earlier_folder = run_folder / earlier.digest.removeprefix("sha256:")
        earlier_folder.mkdir()
        (earlier_folder / RECORD_FILE_NAME).write_bytes(files[mode])
    return folder


def _archive_of(case: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The archive of the case's package, trusting the keys that sign it.

    A case whose package leaves out its other records is the vectors' sample package without the files in its
    other-records folders, signed again with a key made for the test, since no vector archive holds such a package.
    """
    if case["other_records"] == "held":
        trust_these_keys(monkeypatch, vector_trust(case["trust_set"]))
        return ARCHIVES / case["archive"]
    package, files = archive_files(case["archive"], case["trust_set"], es256_signature_verifies)
    kept = {name: data for name, data in files.items() if f"/{OTHER_RECORDS_FOLDER}/" not in name}
    trust_these_keys(monkeypatch, throwaway_keys(package.statement.predicate.server))
    folder = tmp_path / "left-out"
    folder.mkdir()
    return signed_archive(folder, kept, package.statement.predicate)


def _expected_exit(case: dict[str, Any]) -> ExitCode:
    # A cited file that is not the file the record names, or a file given for an accepted record that is not that
    # record, fails the package.
    if case["problems"] or case["unit_record_problems"]:
        return ExitCode.INTEGRITY_FAILED
    # A file that is not held, or an accepted record of the unit that is not given, leaves the package not fully
    # checked. The sample package also holds no run list for its months.
    return ExitCode.COVERAGE_GAP


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["name"])
def test_the_contract_s_cases_of_files_given_beside_a_package_are_read_as_the_contract_reads_them(
    case: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    archive = _archive_of(case, tmp_path, monkeypatch)
    folder = _given_folder(case, tmp_path / "given")
    argv = verify_argv(tmp_path, archive, "--cited-files", str(folder), "--format", "json")
    code, out, _ = run_cli(monkeypatch, capsys, *argv)
    document = json.loads(out)
    (run,) = document["runs"]
    (unit,) = run["units"]
    assert code == _expected_exit(case), out
    assert unit["cited_file_sources"] == case["sources"]
    not_held = [f"{file['path']} {file['digest']} {file['size']}" for file in case["not_held"]]
    assert unit["files_not_held"] == not_held
    if case["problems"]:
        assert unit["problems"] == [found["problem"] for found in case["problems"]]
    assert document["given_files"]["not_used"] == case["given_not_cited"]
    if unit["other_records"] is not None:
        wrong = unit["other_records"]["wrong_files"]
        assert [each["reason"] for each in wrong] == [each["reason"] for each in case["unit_record_problems"]]
        assert [each["digest"] for each in wrong] == [each["digest"] for each in case["unit_record_problems"]]
    shown = unit["verification"]["trust_level"] if unit["verification"] else None
    if case["complete"]:
        assert shown == case["trust_level"]
    elif case["problems"]:
        # A file that is not the file the record names fails the record, and its own check says so.
        assert shown is not None and shown["reason"] == "integrity_failed"
    else:
        # A file that is not held leaves the record unchecked, so it has no trust level.
        assert shown is None
