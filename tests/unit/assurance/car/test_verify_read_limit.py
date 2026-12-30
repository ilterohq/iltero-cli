"""Verify refuses files that hold more than a record may cite, before it reads any of them."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from iltero.assurance.car import record_package, verify
from iltero.assurance.car.loaded_record import Record, load_record
from iltero.assurance.car.record_package import CAR_FILE, read_record, record_package_name, write_record_package
from iltero.assurance.car.verify import check_record
from iltero.core.exceptions import IntegrityError
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_helper import signing_keys_source


def _on_disk(folder: Path) -> int:
    return sum(path.lstat().st_size for path in folder.rglob("*") if path.is_file())


def test_a_record_within_the_limit_is_checked(recorded: Path) -> None:
    assert check_record(load_record(recorded / "units" / "root"), signing_keys_source()).problems == ()


def test_cited_files_over_the_limit_are_refused_before_any_is_read(
    recorded: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record = load_record(recorded / "units" / "root")
    monkeypatch.setattr(verify, "MAX_READ_BYTES", 1)
    # Every read of a file beside the record goes through this one reader, so none happens before the refusal.
    monkeypatch.setattr(record_package, "read_capped", _never_read)
    with pytest.raises(IntegrityError, match="more than 1 bytes") as raised:
        check_record(record, signing_keys_source())
    assert raised.value.code is ExitCode.INTEGRITY_FAILED


def test_files_only_the_manifest_lists_count_toward_the_limit(
    recorded: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    car, _ = read_record(recorded / "units" / "root" / CAR_FILE)
    package = write_record_package(car, source_root=recorded, dest=tmp_path / record_package_name(car))
    record = load_record(package.directory)
    cited = sum((package.directory / name).lstat().st_size for name in _cited_names(record))
    assert cited < _on_disk(package.directory)
    # Between what the record cites and what the package holds: only the files the manifest lists push it over.
    monkeypatch.setattr(verify, "MAX_READ_BYTES", cited)
    with pytest.raises(IntegrityError, match="more than"):
        check_record(record, signing_keys_source())


def test_the_size_on_disk_counts_not_the_size_the_record_states(
    recorded: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    unit = recorded / "units" / "root"
    record = load_record(unit)
    stated = sum(ref.size_bytes for ref in record.car.evidence_refs)
    artifact = next((unit / "artifacts").iterdir())
    artifact.write_bytes(artifact.read_bytes() + b" " * (stated + 1))
    monkeypatch.setattr(verify, "MAX_READ_BYTES", stated + 1)
    with pytest.raises(IntegrityError, match="more than"):
        check_record(record, signing_keys_source())


@pytest.mark.skipif(sys.platform == "win32", reason="making a link needs extra rights on Windows")
def test_a_linked_file_is_left_to_the_checks_that_read_it(recorded: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    unit = recorded / "units" / "root"
    artifact = next((unit / "artifacts").iterdir())
    huge = recorded.parent / "huge"
    huge.write_bytes(b" " * 4096)
    artifact.unlink()
    artifact.symlink_to(huge)
    monkeypatch.setattr(verify, "MAX_READ_BYTES", _on_disk(unit) + 1024)
    problems = check_record(load_record(unit), signing_keys_source()).problems
    assert any(artifact.name in str(problem) for problem in problems)


def test_a_missing_file_is_left_to_the_checks_that_read_it(recorded: Path) -> None:
    unit = recorded / "units" / "root"
    next((unit / "plan" / "contexts").iterdir()).unlink()
    problems = check_record(load_record(unit), signing_keys_source()).problems
    assert any("cannot be read" in str(problem) for problem in problems)


def _cited_names(record: Record) -> set[str]:
    return {ref.path for ref in record.car.evidence_refs}


def _never_read(*_: object, **__: object) -> bytes:
    raise AssertionError("verify read a file before it checked the total size")
