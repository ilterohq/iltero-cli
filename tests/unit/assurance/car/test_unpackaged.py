"""``record verify`` of a package works out the record as it was written from the paths the manifest keeps."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from iltero_schemas.canonical import canonical_bytes, digest

from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.pack import build_record_package
from iltero.assurance.car.record_package import (
    CAR_FILE,
    MANIFEST_FILE,
    read_record,
    record_package_name,
    write_record_package,
)
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.unpackaged import UNPACKAGED_DIGEST
from iltero.assurance.car.verified import VerifyReport, verify_record
from iltero.core.exceptions import IntegrityError
from tests.signing_keys_helper import signing_keys_source

WHERE = f"{MANIFEST_FILE}.unpackaged_paths"


def _package(recorded: Path, tmp_path: Path) -> Path:
    car, _ = read_record(recorded / "units" / "root" / CAR_FILE)
    return write_record_package(car, source_root=recorded, dest=tmp_path / record_package_name(car)).directory


def _with_paths(directory: Path, change: dict[str, str | None]) -> None:
    manifest = json.loads((directory / MANIFEST_FILE).read_bytes())
    for pointer, path in change.items():
        if path is None:
            del manifest["unpackaged_paths"][pointer]
        else:
            manifest["unpackaged_paths"][pointer] = path
    (directory / MANIFEST_FILE).write_bytes(canonical_bytes(manifest))


def _verify(directory: Path) -> VerifyReport:
    return verify_record(
        load_record(directory), signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )


def _first_pointer(directory: Path) -> str:
    return sorted(json.loads((directory / MANIFEST_FILE).read_bytes())["unpackaged_paths"])[0]


def _unnamed_pointer(directory: Path) -> str:
    """The pointer of the first register path that no other field of the record names. A stage's events file and
    assertion index are also named by the stage, so a changed path there leaves the stage naming a file the register
    lacks. Which register entry comes first in the package depends on the digests in the packaged paths, which differ
    on every run, so the first pointer can be one of those two."""
    car = json.loads((directory / CAR_FILE).read_bytes())
    named = {
        path
        for stage in car["stages"].values()
        for path in (
            (stage["events"] or {}).get("path"),
            (stage["assertions"] or {}).get("index"),
        )
        if path is not None
    }
    return next(
        f"/evidence_refs/{number}/path" for number, ref in enumerate(car["evidence_refs"]) if ref["path"] not in named
    )


def test_verify_names_the_digest_of_the_record_as_it_was_written(recorded: Path, tmp_path: Path) -> None:
    report = _verify(_package(recorded, tmp_path))
    written = digest((recorded / "units" / "root" / CAR_FILE).read_bytes())
    assert report.problems == ()
    assert UNPACKAGED_DIGEST.format(digest=written) in report.notes


def test_a_manifest_naming_other_path_fields_fails_verification(recorded: Path, tmp_path: Path) -> None:
    directory = _package(recorded, tmp_path)
    _with_paths(directory, {_first_pointer(directory): None})
    report = _verify(directory)
    assert [problem.where for problem in report.problems] == [WHERE]


def test_a_changed_path_still_verifies_and_names_another_digest(recorded: Path, tmp_path: Path) -> None:
    """The manifest is not signed: a changed path is found only when the digest is compared with a run statement."""
    directory = _package(recorded, tmp_path)
    _with_paths(directory, {_unnamed_pointer(directory): "artifacts/elsewhere.json"})
    report = _verify(directory)
    written = digest((recorded / "units" / "root" / CAR_FILE).read_bytes())
    assert report.problems == ()
    assert UNPACKAGED_DIGEST.format(digest=written) not in report.notes


def test_a_path_before_packaging_is_never_read(recorded: Path, tmp_path: Path) -> None:
    """The paths are only put back into the record to work out its digest. A path that names no file anywhere is not
    a problem, and a path that would leave the package is refused as a path, never opened."""
    directory = _package(recorded, tmp_path)
    pointer = _unnamed_pointer(directory)
    _with_paths(directory, {pointer: "artifacts/no-such-file.json"})
    assert _verify(directory).problems == ()
    _with_paths(directory, {pointer: "../../outside.json"})
    assert [problem.where for problem in _verify(directory).problems] == [WHERE]


def test_one_path_before_packaging_with_two_places_in_the_package_fails_verification(
    recorded: Path, tmp_path: Path
) -> None:
    directory = _package(recorded, tmp_path)
    paths = json.loads((directory / MANIFEST_FILE).read_bytes())["unpackaged_paths"]
    packaged = json.loads((directory / CAR_FILE).read_bytes())
    places = {ref["path"] for ref in packaged["evidence_refs"]}
    first, second = [pointer for pointer in sorted(paths) if pointer.startswith("/evidence_refs/")][:2]
    assert len(places) > 1
    _with_paths(directory, {second: paths[first]})
    report = _verify(directory)
    assert [(problem.where, problem.message) for problem in report.problems] == [
        (WHERE, "gives two places in the package to one path from before packaging")
    ]


def test_a_record_not_in_the_contract_s_form_is_not_packaged(recorded: Path) -> None:
    """A package keeps the record as the contract reads it, so a record file in another form would change in it."""
    unit = recorded / "units" / "root" / CAR_FILE
    document = json.loads(unit.read_bytes())
    unit.write_bytes(json.dumps(document, indent=2).encode())
    with pytest.raises(IntegrityError, match="not written as the contract writes one"):
        build_record_package(recorded, "root", partial=True)
