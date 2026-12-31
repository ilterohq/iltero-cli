"""``iltero storage fetch``: its options, its exit codes, its output, and that ``audit package`` reads what it wrote."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest
from iltero_schemas.audit_package import run_store_files
from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common.car import CAR
from iltero_schemas.statement import read_run_statement
from iltero_schemas.statement.envelope import read_envelope
from iltero_schemas.vectors import kept_files_of
from iltero_schemas.vectors.earlier_records import earlier_records_by_digest
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.car.storage_fetch import fetch as fetch_module
from iltero.assurance.car.storage_fetch.fetch import limit_bytes, readable_size
from iltero.cloud.artifacts import registry
from iltero.commands import storage
from tests.unit.assurance.car.audit_package.packages import (
    RECORD,
    record_with_a_wrong_verdict,
    run_cli,
    signed_package,
    throwaway_keys,
    trust_these_keys,
    verify_argv,
)
from tests.unit.assurance.car.audit_package.population_cases import CASES, case_files
from tests.unit.assurance.car.storage_fetch.readers import MemoryReader

_VECTOR: dict[str, Any] = json.loads((Path(str(VECTORS)) / "records" / RECORD).read_text(encoding="utf-8"))
_LOCATION = "s3://acme-evidence/kept/"
_RECORD_BYTES = canonical_bytes(_VECTOR)
_VECTORS = Path(str(VECTORS))
_RUN_ID = _VECTOR["run"]["id"]
_UNSIGNED_CASE = "an_unsigned_package_of_the_current_month"


def _held() -> dict[str, bytes]:
    """The keys and bytes a store of the sample run holds: the record and every file it cites."""
    car = CAR.model_validate(_VECTOR)
    files = kept_files_of(RECORD)
    folder = _VECTOR["run"]["id"]
    held = {f"{folder}/{r.digest.removeprefix('sha256:')}/{r.path}": files[r.path] for r in car.evidence_refs}
    held[f"{folder}/{digest(_RECORD_BYTES).removeprefix('sha256:')}/car.json"] = _RECORD_BYTES
    return held


@pytest.fixture
def reader(monkeypatch: pytest.MonkeyPatch) -> Iterator[MemoryReader]:
    """The storage the command reads, in memory. It records every key asked for."""
    held = MemoryReader(_held(), location=_LOCATION, provider="aws")
    monkeypatch.setattr(storage, "reader_for", lambda location, owner: held)
    trust_these_keys(monkeypatch, throwaway_keys())
    yield held


def _record(tmp_path: Path, data: bytes = _RECORD_BYTES) -> Path:
    path = tmp_path / "car.json"
    path.write_bytes(data)
    return path


def _argv(tmp_path: Path, *options: str) -> list[str]:
    scratch = ["--scratch-dir", str(tmp_path / "scratch")]
    return [*scratch, "storage", "fetch", "--from", _LOCATION, "--out", str(tmp_path / "out"), *options]


def test_a_record_s_files_are_fetched_and_the_output_says_what_it_shows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], reader: MemoryReader
) -> None:
    code, out, _ = run_cli(monkeypatch, capsys, *_argv(tmp_path, "--record", str(_record(tmp_path))))
    assert code == 0, out
    flat = " ".join(out.split())
    assert "A fetched file has the digest the record names. This shows nothing more." in flat
    assert "No signed document names the location that was read." in flat
    assert f"Record digest: {digest(_RECORD_BYTES)}" in flat
    assert "not listed" not in flat
    assert "verified" not in out.lower()
    assert f"{len(_held())} files: {len(_held())} fetched. Written to {tmp_path / 'out'}" in flat


@pytest.mark.parametrize("given", ["record", "package"])
def test_a_location_that_is_a_run_folder_is_refused_before_anything_is_read(
    given: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    reader: MemoryReader,
) -> None:
    path = _record(tmp_path) if given == "record" else signed_package(tmp_path, cited_files=False).archive
    argv = _argv(tmp_path, f"--{given}", str(path))
    argv[argv.index(_LOCATION)] = f"{_LOCATION}{_RUN_ID}/"
    code, _, err = run_cli(monkeypatch, capsys, *argv)
    assert code == 2
    assert f"--from names the run folder {_RUN_ID}/. Give the folder above it." in " ".join(err.split())
    assert reader.asked == []
    assert not (tmp_path / "out").exists()


def test_a_location_that_ends_with_an_organization_id_is_fetched_from(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], reader: MemoryReader
) -> None:
    argv = _argv(tmp_path, "--record", str(_record(tmp_path)))
    argv[argv.index(_LOCATION)] = "s3://acme-evidence/iltero/artifacts/7f3c1f0e-5a3b-4a56-9d0f-2f7c5a0f3c11/"
    code, out, _ = run_cli(monkeypatch, capsys, *argv)
    assert code == 0, out
    assert reader.asked


def test_the_json_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], reader: MemoryReader
) -> None:
    argv = _argv(tmp_path, "--record", str(_record(tmp_path)), "--format", "json")
    code, out, _ = run_cli(monkeypatch, capsys, *argv)
    document = json.loads(out)
    assert code == document["exit_code"] == 0
    assert sorted(document) == [
        "checked_by",
        "compliance",
        "counts",
        "exit_code",
        "files",
        "files_not_as_named",
        "input",
        "latest_versions",
        "location_note",
        "not_listed",
        "out",
        "runs",
        "shows_only",
        "signing_keys_file",
        "signing_keys_file_notes",
        "size_limit",
        "source",
        "stored_note",
    ]
    assert document["source"] == {"provider": "aws", "location": _LOCATION}
    assert document["input"] == {
        "kind": "record",
        "path": str(_record(tmp_path)),
        "signed": None,
        "record_digest": digest(_RECORD_BYTES),
        "statement_digest": None,
        "signed_by": None,
    }
    assert sorted(document["files"][0]) == [
        "cap",
        "digest",
        "expected_as",
        "key",
        "latest",
        "latest_version",
        "named_sizes",
        "outcome",
        "reason",
        "rejected_version",
        "size",
        "version_id",
    ]
    assert document["counts"]["fetched"] == len(_held())
    assert sum(document["counts"].values()) == len(document["files"])
    assert document["latest_versions"] == {"differs": 0, "deleted": 0}
    assert document["files_not_as_named"] == 0
    assert (document["size_limit"]["reached"], document["size_limit"]["note"]) == (False, None)
    assert document["stored_note"] is None
    assert sorted(document["checked_by"]) == ["checked_at", "cli_version", "contract_version"]


def test_a_folder_filled_from_what_a_run_is_expected_to_hold_is_accepted_by_audit_package(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], reader: MemoryReader
) -> None:
    package = signed_package(tmp_path, cited_files=False)
    car = CAR.model_validate(_VECTOR)
    statement = read_run_statement(read_envelope((_VECTORS / "run_statements" / RECORD).read_bytes()).payload)
    expected = run_store_files([car], cast(Any, SimpleNamespace(statement=statement)))
    # What the storage of the run holds: each file the contract names, the earlier records among them.
    contents = {digest(data): data for data in kept_files_of(RECORD).values()}
    contents[digest(_RECORD_BYTES)] = _RECORD_BYTES
    contents.update({digest(data): data for data in earlier_records_by_digest(car).values()})
    reader.objects = {f"{_RUN_ID}/{each.removeprefix('sha256:')}/{path}": contents[each] for each, path in expected}
    code, out, _ = run_cli(monkeypatch, capsys, *_argv(tmp_path, "--package", str(package.archive), "--format", "json"))
    document = json.loads(out)
    assert code == 0, out
    assert document["counts"]["fetched"] == len(expected)
    argv = verify_argv(tmp_path, package.archive, "--cited-files", str(tmp_path / "out"), "--format", "json")
    audit_code, audited, audit_error = run_cli(monkeypatch, capsys, *argv)
    assert audited, audit_error
    result = json.loads(audited)
    [unit] = result["runs"][0]["units"]
    # The sample package holds no run list for its month, so it is never fully checked.
    assert (audit_code, unit["state"]) == (6, "verified"), audited
    assert result["given_files"]["not_used"] == []
    assert document["input"]["signed"] is True
    assert document["input"]["signed_by"] == result["package"]["signed_by"]
    assert document["input"]["statement_digest"] == result["package"]["statement_digest"]
    [run] = document["runs"]
    assert run["signed_by"] == result["runs"][0]["signed_by"]
    assert run["statement_digest"] == result["runs"][0]["statement_digest"]
    held = statement.predicate.kept_file_storage
    assert run["kept_file_storage_when_opened"] == held.model_dump(mode="json")
    assert sorted(run["kept_file_storage_when_opened"]) == ["latest_check_at", "latest_check_id", "problem", "state"]
    assert all(file["expected_as"] for file in document["files"])
    assert document["location_note"] == (
        "No signed document names the location that was read. What a run statement says of the run's storage is not "
        "about this location."
    )
    assert "nor are refused documents whose path is not known" in document["not_listed"]
    assert document["stored_note"] == "A run statement does not say which files were stored."
    assert document["checked_by"].keys() == result["checked_by"].keys()


def test_the_text_of_a_package_names_it_and_who_signed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], reader: MemoryReader
) -> None:
    package = signed_package(tmp_path)
    code, out, _ = run_cli(monkeypatch, capsys, *_argv(tmp_path, "--package", str(package.archive)))
    assert code == 6, out
    assert "Audit package statement digest: sha256:" in out and f"Run {_RUN_ID}: statement digest sha256:" in out
    assert "expected as: accepted record" in out and "expected as: cited file" in out
    flat = " ".join(out.split())
    assert "is not about this location." in flat
    assert "Run `iltero audit package` to check whether the package's runs are complete." in flat
    assert flat.count("A run statement does not say which files were stored.") == 1
    assert re.search(r"Checked by iltero \S+ with contract version \S+ at \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\.", flat)


@pytest.mark.parametrize("output", ["text", "json"])
def test_an_unsigned_package_is_fetched_and_says_it_is_not_signed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    reader: MemoryReader,
    output: str,
) -> None:
    files = case_files(next(c for c in CASES if c["name"] == _UNSIGNED_CASE), tmp_path, monkeypatch)
    reader.objects = {}
    argv = _argv(tmp_path, "--package", str(files.archive), "--unsigned", "--format", output)
    code, out, error = run_cli(monkeypatch, capsys, *argv)
    # Nothing is in this storage, so each file is missing.
    assert code == 6, error or out
    if output == "json":
        document = json.loads(out)
        assert (document["input"]["signed"], document["input"]["signed_by"]) == (False, None)
        assert "check_location" not in document and document["files"]
    else:
        assert "The audit package is not signed, so its list of files is not the server's word." in out
        assert "Check that --from is the folder above the run folders." in out
        assert "Written to" not in out


def test_a_package_with_no_runs_has_nothing_to_fetch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], reader: MemoryReader
) -> None:
    package = signed_package(tmp_path, with_run=False)
    argv = _argv(tmp_path, "--package", str(package.archive))
    code, out, _ = run_cli(monkeypatch, capsys, *argv)
    assert (code, reader.asked) == (0, [])
    assert "The audit package has no runs, so there was nothing to fetch." in out
    assert "Written to" not in out and "0 files" not in out
    assert "Read from" not in out and "No signed document" not in out


def test_one_file_is_counted_in_the_singular_and_latest_versions_are_counted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], reader: MemoryReader
) -> None:
    keys = sorted(_held())
    reader.older = {keys[0]: [("v1", _held()[keys[0]])], keys[1]: [("v2", _held()[keys[1]])]}
    reader.objects = {**_held(), keys[0]: b"?"}
    reader.deleted = frozenset({keys[1]})
    code, out, _ = run_cli(monkeypatch, capsys, *_argv(tmp_path, "--record", str(_record(tmp_path))))
    assert code == 0, out
    assert "1 file has a latest version that differs." in out
    assert "1 file has a latest version that is a deletion." in out
    assert ": 1 byte with digest sha256:" in out and "1 bytes" not in out


@pytest.mark.parametrize("name", ["kept", "linked"])
def test_an_out_under_the_home_folder_is_checked_where_it_lies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], reader: MemoryReader, name: str
) -> None:
    home = tmp_path / "home"
    (home / "kept").mkdir(parents=True)
    (home / "kept" / "mine").write_bytes(b"x")
    (home / "empty").mkdir()
    (home / "linked").symlink_to(home / "empty", target_is_directory=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    argv = _argv(tmp_path, "--record", str(_record(tmp_path)), f"--out=~/{name}")
    code, _, _ = run_cli(monkeypatch, capsys, *argv)
    assert (code, reader.asked) == (2, [])
    assert [p.name for p in (home / "kept").iterdir()] == ["mine"]
    assert list((home / "empty").iterdir()) == []


def test_a_refused_package_is_printed_as_json_in_the_audit_package_shape(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], reader: MemoryReader
) -> None:
    package = signed_package(tmp_path, signer=("unknown-key", "development"))
    argv = _argv(tmp_path, "--package", str(package.archive), "--format", "json")
    code, out, _ = run_cli(monkeypatch, capsys, *argv)
    audit = verify_argv(tmp_path, package.archive, "--format", "json")
    audit_code, audited, _ = run_cli(monkeypatch, capsys, *audit)
    assert (code, audit_code) == (9, 9)
    assert json.loads(out) == json.loads(audited)


def test_a_record_from_a_record_package_is_refused_as_the_help_says(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], reader: MemoryReader
) -> None:
    # A record taken from a record package cites the package's paths, not paths inside its unit's folder.
    document = json.loads(_RECORD_BYTES)
    document["evidence_refs"][0]["path"] = "files/plan/a.json"
    argv = _argv(tmp_path, "--record", str(_record(tmp_path, canonical_bytes(document))))
    code, _, error = run_cli(monkeypatch, capsys, *argv)
    assert (code, reader.asked) == (5, []), error
    assert "record package" in " ".join(error.split())


def test_a_differing_file_followed_by_the_size_limit_says_both(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], reader: MemoryReader
) -> None:
    keys = sorted(_held())
    reader.objects = {**_held(), keys[0]: b"?"}
    monkeypatch.setattr(fetch_module, "MAX_GIVEN_FILES_BYTES", 1)
    code, out, _ = run_cli(monkeypatch, capsys, *_argv(tmp_path, "--record", str(_record(tmp_path))))
    flat = " ".join(out.split())
    rest = len(keys) - 1
    assert code == 5, out
    assert f"{len(keys)} files: 1 differs, not written; {rest} not fetched, size limit reached." in flat
    assert "1 file in storage is not the file the input names." in flat
    note = (
        "The size limit of 1 byte was reached, so the remaining files were not looked at. Exit 5 does not rule out "
        "files that differ."
    )
    assert note in flat
    argv = _argv(tmp_path, "--record", str(_record(tmp_path)), "--format", "json", f"--out={tmp_path / 'again'}")
    _, out, _ = run_cli(monkeypatch, capsys, *argv)
    document = json.loads(out)
    assert document["files_not_as_named"] == 1
    assert document["size_limit"] == {"limit_bytes": 1, "reached": True, "note": note}
    assert sum(document["counts"].values()) == len(keys)


def test_two_differing_files_are_said_in_the_plural(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], reader: MemoryReader
) -> None:
    keys = sorted(_held())
    reader.objects = {**_held(), keys[0]: b"?", keys[1]: b"?"}
    _, out, _ = run_cli(monkeypatch, capsys, *_argv(tmp_path, "--record", str(_record(tmp_path))))
    assert "2 files in storage are not the files the input names." in out


@pytest.mark.parametrize("deleted", [False, True])
def test_check_the_location_is_said_only_when_nothing_was_ever_found(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    reader: MemoryReader,
    deleted: bool,
) -> None:
    reader.objects = {}
    reader.deleted = frozenset({sorted(_held())[0]} if deleted else ())
    code, out, _ = run_cli(monkeypatch, capsys, *_argv(tmp_path, "--record", str(_record(tmp_path))))
    assert code == 6, out
    assert ("Check that --from" in out) is not deleted


def test_a_refused_package_is_printed_as_text_as_audit_package_prints_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], reader: MemoryReader
) -> None:
    package = signed_package(tmp_path, signer=("unknown-key", "development"))
    code, _, error = run_cli(monkeypatch, capsys, *_argv(tmp_path, "--package", str(package.archive)))
    _, _, audited = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, package.archive))
    assert (code, error) == (9, audited)
    assert "The command was reading" in error


def test_the_help_of_exit_5_names_the_size_limit() -> None:
    said = " ".join(str(storage.fetch_command.__doc__).split())
    limit = readable_size(limit_bytes()).split(" (")[0]
    assert f"5 for an input the CLI refuses, or when the files are larger than the limit of about {limit}" in said


def test_the_help_of_the_options(monkeypatch: pytest.MonkeyPatch) -> None:
    assert storage._FROM.help == (
        "Where the run folders are, for example s3://<bucket>/<folder>/. Leave out the run folder itself."
    )
    assert "the records its run statements name" in str(storage._PACKAGE.help)
    assert "refuses a car.json taken from a record package" in str(storage._RECORD.help)


@pytest.mark.parametrize(
    "options",
    [
        [],
        ["--package", "{record}", "--record", "{record}"],
        ["--record", "{record}", "--unsigned"],
        ["--record", "{record}", "--signing-keys-file", "{record}"],
    ],
)
def test_a_bad_choice_of_options_is_usage_and_reads_nothing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    reader: MemoryReader,
    options: list[str],
) -> None:
    record = str(_record(tmp_path))
    code, _, _ = run_cli(monkeypatch, capsys, *_argv(tmp_path, *(o.replace("{record}", record) for o in options)))
    assert (code, reader.asked) == (2, [])


def test_an_out_folder_with_a_file_is_usage_and_nothing_in_it_is_touched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], reader: MemoryReader
) -> None:
    (tmp_path / "out").mkdir()
    (tmp_path / "out" / "mine").write_bytes(b"x")
    code, _, _ = run_cli(monkeypatch, capsys, *_argv(tmp_path, "--record", str(_record(tmp_path))))
    assert (code, reader.asked) == (2, [])
    assert [p.name for p in (tmp_path / "out").iterdir()] == ["mine"]


@pytest.mark.parametrize(
    ("data", "expected"), [(record_with_a_wrong_verdict(), 9), (b"{}", 5)], ids=["wrong verdict", "empty document"]
)
def test_a_refused_record_reads_nothing_and_makes_no_folder(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    reader: MemoryReader,
    data: bytes,
    expected: int,
) -> None:
    code, _, _ = run_cli(monkeypatch, capsys, *_argv(tmp_path, "--record", str(_record(tmp_path, data))))
    assert (code, reader.asked, (tmp_path / "out").exists()) == (expected, [], False)


@pytest.mark.parametrize(
    "changes", [{"record_bytes": record_with_a_wrong_verdict()}, {"signer": ("unknown-key", "development")}]
)
def test_a_tampered_package_is_refused_with_no_request(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    reader: MemoryReader,
    changes: dict[str, Any],
) -> None:
    package = signed_package(tmp_path, **changes)
    code, _, error = run_cli(monkeypatch, capsys, *_argv(tmp_path, "--package", str(package.archive)))
    assert (code, reader.asked, (tmp_path / "out").exists()) == (9, [], False), error


def test_the_output_shows_each_problem_and_no_provider_message_or_account(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], reader: MemoryReader
) -> None:
    keys = sorted(_held())
    reader.objects = {keys[1]: b"?"}
    reader.failures = {keys[0]: "AccessDenied (request id REQ1)"}
    code, out, _ = run_cli(monkeypatch, capsys, *_argv(tmp_path, "--record", str(_record(tmp_path))))
    assert code == 9
    assert "not read" in out and "AccessDenied (request id REQ1)" in out
    assert "differs, not written" in out and "not in storage" in out


def test_the_bucket_owner_is_handed_to_the_provider(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    given: list[str | None] = []

    def made(location: str, owner: str | None) -> Any:
        given.append(owner)
        return registry.reader_for("unknown://x/", owner)

    monkeypatch.setattr(storage, "reader_for", made)
    argv = _argv(tmp_path, "--record", str(_record(tmp_path)), "--bucket-owner", "not-checked-here")
    code, _, _ = run_cli(monkeypatch, capsys, *argv)
    assert (code, given) == (2, ["not-checked-here"])
