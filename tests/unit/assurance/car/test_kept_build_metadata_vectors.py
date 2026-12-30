"""The contract's kept build-metadata cases, read the way ``record verify`` reads a record's folder.

Each case names an image build record, the values it changes in it, the metadata file its reader is given and the
problems the contract lists. The CLI finds the metadata file in the record's folder by the register entry the build
names, and leaves out a file that is not there, so the contract reports it.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.change_types.image.build import ImageBuild
from iltero_schemas.change_types.image.kept_build_metadata import kept_build_metadata_problems
from iltero_schemas.vectors import kept_files_of
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.plans import set_pointer

from iltero.assurance.car.kept_files import record_kept_files
from iltero.assurance.car.loaded_record import Record, load_record
from tests.unit.assurance.car.conftest import write_kept_files

_VECTORS = Path(str(VECTORS))
CASES: list[dict[str, Any]] = json.loads(
    (_VECTORS / "kept_build_metadata" / "image" / "cases.json").read_text(encoding="utf-8")
)


def _given(case: dict[str, Any], kept: bytes) -> bytes | None:
    """The metadata file the reader is given: the kept one, none, the kept one with ``set`` changed and written as
    Buildx writes it, or the bytes of ``text``."""
    given = case["metadata"]
    if given == "kept":
        return kept
    if given == "none":
        return None
    if "text" in given:
        return str(given["text"]).encode("utf-8")
    document = json.loads(kept)
    for pointer, value in given["set"].items():
        set_pointer(document, pointer, copy.deepcopy(value))
    return json.dumps(document, indent=2).encode("utf-8")


def _recorded(case: dict[str, Any], tmp_path: Path) -> Record:
    """The case's record laid out as a record's folder, holding the metadata file the case gives its reader."""
    document = json.loads((_VECTORS / "records" / case["vector"]).read_text(encoding="utf-8"))
    root = write_kept_files(tmp_path, kept_files_of(case["vector"]))
    (ref,) = [ref for ref in document["evidence_refs"] if ref["path"].endswith("/plan/build-metadata.json")]
    for pointer, value in case["set"].items():
        set_pointer(document, pointer, copy.deepcopy(value))
    path = root / ref["path"]
    data = _given(case, path.read_bytes())
    if data is None:
        path.unlink()
    else:
        path.write_bytes(data)
    if isinstance(case["metadata"], dict) and case["metadata"]["register_follows"]:
        assert data is not None
        ref.update(digest=digest(data), size_bytes=len(data))
        ref["source"] = {**ref["source"], "digest": digest(data)}
    car = root / "car.json"
    car.write_bytes(canonical_bytes(document))
    return load_record(car)


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_the_cli_finds_the_kept_metadata_file_the_contract_checks_and_lists_its_problems(
    case: dict[str, Any], tmp_path: Path
) -> None:
    record = _recorded(case, tmp_path)
    build = record.car.change
    assert isinstance(build, ImageBuild)
    found = kept_build_metadata_problems(record.car, build, record_kept_files(record))
    assert [list(problem) for problem in found] == case["problems"]


def test_a_record_of_another_activity_gives_no_metadata_file(tmp_path: Path) -> None:
    document = json.loads((_VECTORS / "records" / "iac" / "local_run.json").read_text(encoding="utf-8"))
    root = write_kept_files(tmp_path, kept_files_of("iac/local_run.json"))
    (root / "car.json").write_bytes(canonical_bytes(document))
    assert record_kept_files(load_record(root / "car.json")).build_metadata == {}
