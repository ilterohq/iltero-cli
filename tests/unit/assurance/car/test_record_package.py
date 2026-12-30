"""A bundle holds the record, every file it cites and a manifest; nothing in it points outside itself."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest
from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.statement import package_record, unpackaged_record_digest
from iltero_schemas.vectors import kept_files_of
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.car import record_package
from iltero.assurance.car.completeness import missing_stages
from iltero.assurance.car.record_package import (
    ARTIFACTS_DIR,
    ASSERTIONS_DIR,
    BUNDLE_DIR,
    CAR_FILE,
    MANIFEST_FILE,
    README_FILE,
    member_path,
    read_member,
    read_member_up_to,
    read_record,
    read_record_package,
    record_package_name,
    resolve_member,
    write_record_package,
)
from iltero.core.exceptions import IntegrityError, InvalidInputError
from tests.unit.assurance.car.conftest import write_kept_files


def _bundle(recorded: Path, dest: Path) -> tuple[Path, dict[str, str]]:
    car, document = read_record(recorded / "units" / "root" / CAR_FILE)
    written = write_record_package(car, source_root=recorded, dest=dest / record_package_name(car))
    return written.directory, written.files


def test_a_bundle_holds_every_cited_file_and_names_it_in_the_manifest(recorded: Path, tmp_path: Path) -> None:
    car, _ = read_record(recorded / "units" / "root" / CAR_FILE)
    directory, files = _bundle(recorded, tmp_path)
    assert directory.name == f"car-{car.metadata.uuid}"
    assert {CAR_FILE, README_FILE, f"{BUNDLE_DIR}/manifest.json"} <= set(files)
    assert len(files) == len(car.evidence_refs) + 3  # every cited file, plus the record, readme and bundle manifest
    for name, expected in files.items():
        assert digest((directory / name).read_bytes()) == expected
    assert MANIFEST_FILE not in files  # the manifest cannot name its own digest


def test_each_rule_is_in_the_bundle_under_its_own_name_and_stored_once(recorded: Path, tmp_path: Path) -> None:
    directory, files = _bundle(recorded, tmp_path)
    index = json.loads(read_member(directory, f"{ASSERTIONS_DIR}/plan/compiled.json"))
    named = {name for name in files if name.startswith(f"{ASSERTIONS_DIR}/")}
    for entry in index["assertions"]:
        for key in ("document_file", "module_file", "ast_file"):
            assert f"{ASSERTIONS_DIR}/{entry[key]}" in named
    # An assertion file is kept once, under its readable name, never also by digest.
    by_digest = {name for name in files if name.startswith(f"{ARTIFACTS_DIR}/")}
    assert len(by_digest) + len(named) == len(files) - 3
    assert files[f"{ASSERTIONS_DIR}/{index['assertions'][0]['document_file']}"]


def test_the_bundled_record_names_the_bundle_s_own_paths(recorded: Path, tmp_path: Path) -> None:
    directory, files = _bundle(recorded, tmp_path)
    bundled = json.loads((directory / CAR_FILE).read_bytes())
    for ref in bundled["evidence_refs"]:
        assert ref["path"] in files and files[ref["path"]] == ref["digest"]
        assert not ref["path"].startswith("/") and ".." not in ref["path"]
    assert (directory / CAR_FILE).read_bytes() == canonical_bytes(bundled)
    assert read_record_package(directory).manifest == files


def test_a_cited_file_that_does_not_match_its_digest_stops_the_bundle(recorded: Path, tmp_path: Path) -> None:
    car, document = read_record(recorded / "units" / "root" / CAR_FILE)
    artifact = recorded / car.evidence_refs[0].path
    artifact.write_bytes(artifact.read_bytes() + b" ")
    with pytest.raises(IntegrityError, match="does not match the digest"):
        write_record_package(car, source_root=recorded, dest=tmp_path / "bundle")


def test_an_assertion_index_that_does_not_match_its_digest_stops_the_bundle(recorded: Path, tmp_path: Path) -> None:
    car, document = read_record(recorded / "units" / "root" / CAR_FILE)
    index = recorded / car.stages["plan"].assertions.index
    index.write_bytes(index.read_bytes() + b" ")
    with pytest.raises(IntegrityError, match="does not match the digest"):
        write_record_package(car, source_root=recorded, dest=tmp_path / "bundle")


@pytest.mark.parametrize(
    "name",
    ["../escape", "/absolute", "with space", "x" * 256, "..", ".", "a/../b", "", "a\\b"],
    ids=["up", "absolute", "space", "long", "dots", "dot", "inner up", "empty", "backslash"],
)
def test_a_path_a_bundle_may_not_name_is_refused(name: str) -> None:
    with pytest.raises(InvalidInputError, match="A record package may not name this path"):
        member_path(name)


def test_a_manifest_that_names_a_path_outside_the_bundle_is_refused(recorded: Path, tmp_path: Path) -> None:
    directory, _ = _bundle(recorded, tmp_path)
    manifest = json.loads((directory / MANIFEST_FILE).read_bytes())
    manifest["files"]["../escape"] = "sha256:" + "0" * 64
    (directory / MANIFEST_FILE).write_bytes(canonical_bytes(manifest))
    with pytest.raises(InvalidInputError, match="A record package may not name this path"):
        read_record_package(directory)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX symlinks")
def test_a_directory_that_is_a_link_cannot_carry_a_member(tmp_path: Path) -> None:
    """A name of plain components still must not reach outside: every level is checked, not just the last."""
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret").write_bytes(b"not yours")
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    os.symlink(outside, bundle / ARTIFACTS_DIR)
    with pytest.raises(InvalidInputError, match="is a link"):
        resolve_member(bundle, f"{ARTIFACTS_DIR}/secret")
    with pytest.raises(InvalidInputError, match="is a link"):
        read_member(bundle, f"{ARTIFACTS_DIR}/secret")
    with pytest.raises(InvalidInputError, match="is a link"):
        read_member_up_to(bundle, f"{ARTIFACTS_DIR}/secret", 4)


def test_a_member_read_up_to_a_limit_is_cut_there_and_a_shorter_one_is_read_whole(tmp_path: Path) -> None:
    """Reading one byte past the size a caller expects shows that a member grew, without holding the rest of it."""
    (tmp_path / "member").write_bytes(b"abcdef")
    assert read_member_up_to(tmp_path, "member", 4) == b"abcd"
    assert read_member_up_to(tmp_path, "member", 10) == b"abcdef"


def test_the_stages_a_record_still_expects_are_named(recorded: Path) -> None:
    car, _ = read_record(recorded / "units" / "root" / CAR_FILE)
    assert missing_stages(car) == ["post_deploy", "post_verify"]


def test_a_bundled_record_names_each_stage_s_copy_of_the_served_exceptions_where_the_bundle_keeps_it(
    tmp_path: Path,
) -> None:
    name = "iac/tracked_run_every_failure_excepted.json"
    document = json.loads((Path(str(VECTORS)) / "records" / name).read_bytes())
    recorded = write_kept_files(tmp_path / "recorded", kept_files_of(name))
    (recorded / "units" / document["unit"]).mkdir(parents=True, exist_ok=True)
    (recorded / "units" / document["unit"] / CAR_FILE).write_bytes(canonical_bytes(document))
    directory, files = _bundle(recorded, tmp_path / "bundled")
    bundled = json.loads((directory / CAR_FILE).read_bytes())
    copies = [stage["served_exceptions"] for stage in bundled["stages"].values() if stage["served_exceptions"]]
    assert copies
    for copy in copies:
        assert files[copy["copy_path"]] == copy["digest"]


def test_the_paths_before_packaging_give_back_the_record_as_it_was_written(recorded: Path, tmp_path: Path) -> None:
    """A run statement names the digest of the record as it was written, so the package keeps how to work it out."""
    unit = recorded / "units" / "root" / CAR_FILE
    directory, _ = _bundle(recorded, tmp_path)
    loaded = read_record_package(directory)
    assert loaded.unpackaged_paths == json.loads((directory / MANIFEST_FILE).read_bytes())["unpackaged_paths"]
    assert unpackaged_record_digest(loaded.car, loaded.unpackaged_paths) == digest(unit.read_bytes())


def test_the_packaged_record_is_the_one_the_contract_packages(recorded: Path, tmp_path: Path) -> None:
    car, _ = read_record(recorded / "units" / "root" / CAR_FILE)
    directory, _ = _bundle(recorded, tmp_path)
    # The package keeps its register in order of the new paths, so each old path is found by its place in it.
    loaded = read_record_package(directory)
    moved = {
        before: loaded.car.evidence_refs[int(pointer.split("/")[2])].path
        for pointer, before in loaded.unpackaged_paths.items()
        if pointer.startswith("/evidence_refs/")
    }
    expected = package_record(car, moved).record.model_dump(mode="json", by_alias=True)
    assert (directory / CAR_FILE).read_bytes() == canonical_bytes(expected)


def test_a_manifest_without_its_paths_before_packaging_is_refused(recorded: Path, tmp_path: Path) -> None:
    directory, _ = _bundle(recorded, tmp_path)
    manifest = json.loads((directory / MANIFEST_FILE).read_bytes())
    del manifest["unpackaged_paths"]
    (directory / MANIFEST_FILE).write_bytes(canonical_bytes(manifest))
    with pytest.raises(InvalidInputError):
        read_record_package(directory)


def test_a_record_the_contract_cannot_package_stops_the_package(recorded: Path, tmp_path: Path) -> None:
    """Every path a stage names must be a file the record cites, or the package could not keep it."""
    car, _ = read_record(recorded / "units" / "root" / CAR_FILE)
    events = car.stages["plan"].events.model_copy(update={"path": "artifacts/not-cited.json"})
    stage = car.stages["plan"].model_copy(update={"events": events})
    uncited = car.model_copy(update={"stages": {**car.stages, "plan": stage}})
    with pytest.raises(IntegrityError, match="The record cannot be packaged"):
        write_record_package(uncited, source_root=recorded, dest=tmp_path / "bundle")


def test_a_file_larger_than_a_later_stage_reads_is_refused_before_it_is_kept(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(record_package, "MAX_MEMBER_BYTES", 3)
    record_package.refuse_what_no_stage_reads("facts", b"abc")
    with pytest.raises(InvalidInputError, match="facts would take 4 bytes, and a later stage reads at most 3"):
        record_package.refuse_what_no_stage_reads("facts", b"abcd")
