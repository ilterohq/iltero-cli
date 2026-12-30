"""The contract's kept attestation cases, read the way ``record verify`` reads a record's folder.

Each case names an image build record, the values it changes in it, the attestation its reader is given and the
problems the contract lists. The CLI finds the attestation in the record's folder by the register entry the build
names, and leaves out a file that is not there, so the contract reports it.
"""

from __future__ import annotations

import base64
import copy
import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.change_types.image.build import ImageBuild
from iltero_schemas.change_types.image.kept_attestation import kept_attestation_problems
from iltero_schemas.vectors import kept_files_of
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.plans import set_pointer
from iltero_schemas.vectors.record_cases import case_document

from iltero.assurance.car.kept_files import record_kept_files
from iltero.assurance.car.loaded_record import Record, load_record
from iltero.assurance.image.build.record_checks import image_build_problems
from tests.unit.assurance.car.conftest import write_kept_files

_VECTORS = Path(str(VECTORS))
CASES: list[dict[str, Any]] = json.loads(
    (_VECTORS / "kept_attestations" / "image" / "cases.json").read_text(encoding="utf-8")
)


def _given(case: dict[str, Any], kept: bytes) -> bytes | None:
    """The attestation the reader is given: the kept one, none, or the kept bundle with the values of
    ``set_statement`` changed in its statement and those of ``set_bundle`` changed in the bundle."""
    given = case["attestation"]
    if given == "kept":
        return kept
    if given == "none":
        return None
    bundle = json.loads(kept)
    statement = json.loads(base64.b64decode(bundle["dsseEnvelope"]["payload"]))
    for pointer, value in given["set_statement"].items():
        set_pointer(statement, pointer, copy.deepcopy(value))
    bundle["dsseEnvelope"]["payload"] = base64.b64encode(json.dumps(statement).encode("utf-8")).decode("ascii")
    for pointer, value in given["set_bundle"].items():
        set_pointer(bundle, pointer, copy.deepcopy(value))
    return json.dumps(bundle, indent=2).encode("utf-8")


def _recorded(case: dict[str, Any], tmp_path: Path) -> Record:
    """The case's record laid out as a record's folder, holding the attestation the case gives its reader."""
    document = json.loads((_VECTORS / "records" / case["vector"]).read_text(encoding="utf-8"))
    root = write_kept_files(tmp_path, kept_files_of(case["vector"]))
    named = document["change"]["attestation"]["evidence_ref"]
    (ref,) = [ref for ref in document["evidence_refs"] if ref["ref_id"] == named]
    for pointer, value in case["set"].items():
        set_pointer(document, pointer, copy.deepcopy(value))
    path = root / ref["path"]
    data = _given(case, path.read_bytes())
    if data is None:
        path.unlink()
    else:
        path.write_bytes(data)
    if isinstance(case["attestation"], dict) and case["attestation"]["register_follows"]:
        assert data is not None
        ref.update(digest=digest(data), size_bytes=len(data))
        ref["source"] = {**ref["source"], "digest": digest(data)}
    car = root / "car.json"
    car.write_bytes(canonical_bytes(document))
    return load_record(car)


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_the_cli_finds_the_kept_attestation_the_contract_checks_and_lists_its_problems(
    case: dict[str, Any], tmp_path: Path
) -> None:
    record = _recorded(case, tmp_path)
    build = record.car.change
    assert isinstance(build, ImageBuild)
    found = kept_attestation_problems(record.car, build, record_kept_files(record))
    assert [list(problem) for problem in found] == case["problems"]


def test_a_record_of_another_activity_gives_no_attestation(tmp_path: Path) -> None:
    document = json.loads((_VECTORS / "records" / "iac" / "local_run.json").read_text(encoding="utf-8"))
    root = write_kept_files(tmp_path, kept_files_of("iac/local_run.json"))
    (root / "car.json").write_bytes(canonical_bytes(document))
    assert record_kept_files(load_record(root / "car.json")).attestations == {}


def _case_with(attestation: Any, vector: str = "image/tracked_run_build.json") -> dict[str, Any]:
    return {"vector": vector, "set": {}, "attestation": attestation, "problems": []}


def test_an_image_build_that_keeps_no_attestation_gives_none(tmp_path: Path) -> None:
    case = next(
        case
        for case in json.loads((_VECTORS / "records_valid" / "image" / "cases.json").read_text(encoding="utf-8"))
        if case["name"] == "image_build_with_no_tag_no_build_commit_and_no_attestation"
    )
    root = write_kept_files(tmp_path, kept_files_of(case["vector"]))
    (root / "car.json").write_bytes(canonical_bytes(case_document(case)))
    record = load_record(root / "car.json")
    assert isinstance(record.car.change, ImageBuild) and record.car.change.attestation is None
    assert record_kept_files(record).attestations == {}


def test_a_kept_attestation_that_is_a_link_reads_as_not_given(tmp_path: Path) -> None:
    case = _case_with("kept")
    record = _recorded(case, tmp_path)
    change = record.car.change
    assert isinstance(change, ImageBuild) and change.attestation is not None
    named = change.attestation.evidence_ref
    ref = next(ref for ref in record.car.evidence_refs if ref.ref_id == named)
    path = record.root / ref.path
    real = tmp_path / "elsewhere.json"
    real.write_bytes(path.read_bytes())
    path.unlink()
    try:
        path.symlink_to(real)
    except OSError:
        pytest.skip("this system does not allow a link here")
    assert record_kept_files(record).attestations == {}


def test_a_kept_attestation_over_the_size_limit_gets_the_contracts_size_problem(tmp_path: Path) -> None:
    padded = {"set_bundle": {"/padding": "x" * 1_048_576}, "set_statement": {}, "register_follows": True}
    record = _recorded(_case_with(padded), tmp_path)
    build = record.car.change
    assert isinstance(build, ImageBuild)
    found = kept_attestation_problems(record.car, build, record_kept_files(record))
    assert [(where, "1048576" in message) for where, message in found] == [("change.attestation.evidence_ref", True)]


@pytest.mark.parametrize(
    "given",
    [
        pytest.param({"set_bundle": {"/__redacted": "x"}, "set_statement": {}}, id="in the bundle"),
        pytest.param({"set_bundle": {}, "set_statement": {"/__redacted": "x"}}, id="in the statement"),
    ],
)
def test_a_kept_attestation_holding_a_key_reserved_for_redaction_markers_is_a_problem(
    given: dict[str, Any], tmp_path: Path
) -> None:
    record = _recorded(_case_with({**given, "register_follows": True}), tmp_path)
    problems = image_build_problems(record)
    assert any(p.where == "change.attestation" and "reserved for redaction markers" in p.message for p in problems)
