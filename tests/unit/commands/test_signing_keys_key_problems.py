"""A revoked bundle key beside missing files, and a record that names its kept bundle's entry otherwise."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path

import pytest
from iltero_schemas.canonical.common.encoding import canonical_bytes
from iltero_schemas.models.common.run_statement import RunStatement
from iltero_schemas.statement.envelope import read_envelope
from iltero_schemas.trust import SigningKey
from iltero_schemas.vectors.paths import VECTORS

from iltero import cli
from iltero.core.exit_codes import ExitCode
from tests.unit.assurance.car.audit_package.packages import (
    RECORD,
    run_cli,
    signed_package,
    signed_run_statement,
    throwaway_keys,
    trust_these_keys,
    verify_argv,
)
from tests.unit.assurance.car.run_list.vectors import (
    CHAIN_CASES,
    record_folder,
    run_list_trust,
    run_runs,
    write_envelope,
)

_BUNDLE_KEY_ID = "dev-signing-key-vectors"


def run_iltero(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str, str]:
    monkeypatch.setattr("sys.argv", ["iltero", *argv])
    code = cli._run()
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def _flat(text: str) -> str:
    return " ".join(text.split())


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _revoked(keys: Mapping[str, SigningKey]) -> dict[str, SigningKey]:
    revoked = replace(keys[_BUNDLE_KEY_ID], status="revoked", revoked_at="2026-10-01T00:00:00Z")
    return dict(keys) | {_BUNDLE_KEY_ID: revoked}


def _without_the_bundle_key(keys: Mapping[str, SigningKey]) -> dict[str, SigningKey]:
    return {key_id: key for key_id, key in keys.items() if key_id != _BUNDLE_KEY_ID}


def _with_renamed_bundle_entries(record: bytes) -> bytes:
    """The record, with each entry that keeps a served bundle named otherwise. The contract then finds it by digest."""
    document = json.loads(record)
    renamed = 0
    for entry in document["evidence_refs"]:
        if entry["ref_id"].endswith("/bundle.tar.gz"):
            entry["ref_id"], renamed = f"kept-bundle-{renamed}", renamed + 1
    assert renamed
    return canonical_bytes(document)


@pytest.mark.parametrize("command", ["audit package", "storage fetch"])
def test_a_revoked_bundle_key_beside_missing_files_fails_the_record(
    command: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, _revoked(throwaway_keys()))
    archive = signed_package(tmp_path, cited_files=False).archive
    argv = verify_argv(tmp_path, archive)
    if command == "storage fetch":
        argv = ["storage", "fetch", "--package", str(archive), "--from", "s3://bucket/kept/"]
        argv += ["--out", str(tmp_path / "out")]
    code, text, errors = run_cli(monkeypatch, capsys, *argv)
    said = _flat(text + errors)
    assert code == ExitCode.INTEGRITY_FAILED, said
    if command == "storage fetch":
        assert "has a record that does not verify" in said and "nothing was fetched" in said
        return
    assert f"lists key {_BUNDLE_KEY_ID}, which an assertion bundle names as its signer, as revoked" in said
    assert "This record does not verify." in said and "differs in nothing" not in said
    code, document, _ = run_cli(monkeypatch, capsys, *argv, "--format", "json")
    (unit,) = json.loads(document)["runs"][0]["units"]
    assert (code, unit["state"]) == (ExitCode.INTEGRITY_FAILED, "does_not_verify")
    assert unit["files_not_held"] and unit["sentence"] is None


def test_record_verify_finds_the_key_of_a_bundle_whose_entry_is_named_otherwise(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    case = next(each for each in CHAIN_CASES if each["records"])
    trust_these_keys(monkeypatch, _without_the_bundle_key(run_list_trust(case["trust_set"])))
    unit = record_folder(tmp_path, case["records"][0])
    (unit / "car.json").write_bytes(_with_renamed_bundle_entries((unit / "car.json").read_bytes()))
    code, text, errors = run_iltero(monkeypatch, capsys, "record", "verify", str(unit))
    said = _flat(text + errors)
    assert code == ExitCode.INTEGRITY_FAILED, said
    assert f"does not list key {_BUNDLE_KEY_ID}, which the bundle names as its signer" in said


def test_audit_package_finds_the_key_of_a_bundle_whose_entry_is_named_otherwise(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, _without_the_bundle_key(throwaway_keys()))
    record = canonical_bytes(json.loads((Path(str(VECTORS)) / "records" / RECORD).read_text(encoding="utf-8")))
    renamed = _with_renamed_bundle_entries(record)
    # A run statement that lists the renamed record, so the run holds and the record is verified.
    signed = (Path(str(VECTORS)) / "run_statements" / RECORD).read_bytes()
    listed = read_envelope(signed).payload.decode("utf-8").replace(_sha256(record), _sha256(renamed))
    statement = signed_run_statement(RunStatement.model_validate_json(listed))
    package = signed_package(tmp_path, record_bytes=renamed, run_statement=statement)
    code, out, _ = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, package.archive, "--format", "json"))
    (unit,) = json.loads(out)["runs"][0]["units"]
    assert code == ExitCode.INTEGRITY_FAILED, unit
    assert f"does not list key {_BUNDLE_KEY_ID}" in json.dumps(unit)


def test_audit_runs_finds_the_key_of_a_bundle_whose_entry_is_named_otherwise(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    case = next(each for each in CHAIN_CASES if each["records"])
    trust_these_keys(monkeypatch, _without_the_bundle_key(run_list_trust(case["trust_set"])))
    unit = record_folder(tmp_path, case["records"][0])
    (unit / "car.json").write_bytes(_with_renamed_bundle_entries((unit / "car.json").read_bytes()))
    lists = [write_envelope(tmp_path, f"list-{i}.json", each) for i, each in enumerate(case["run_lists"])]
    code, out, _ = run_runs(monkeypatch, capsys, *map(str, lists), "--record", str(unit), "--format", "json")
    (refused,) = json.loads(out)["refused_inputs"]
    assert code == ExitCode.INTEGRITY_FAILED
    assert "was not checked" in refused["message"]


def test_a_record_that_differs_and_lacks_files_also_names_its_revoked_bundle_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, _revoked(throwaway_keys()))
    # A run statement that lists the record and names another environment than the record does.
    signed = (Path(str(VECTORS)) / "run_statements" / RECORD).read_bytes()
    said = read_envelope(signed).payload.decode("utf-8")
    assert '"environment":"production"' in said
    changed = said.replace('"environment":"production"', '"environment":"staging"')
    statement = signed_run_statement(RunStatement.model_validate_json(changed))
    package = signed_package(tmp_path, cited_files=False, run_statement=statement)
    code, out, _ = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, package.archive, "--format", "json"))
    (unit,) = json.loads(out)["runs"][0]["units"]
    assert (code, unit["state"]) == (ExitCode.INTEGRITY_FAILED, "differs_from_statement"), unit
    assert any(f"lists key {_BUNDLE_KEY_ID}" in problem for problem in unit["problems"])
