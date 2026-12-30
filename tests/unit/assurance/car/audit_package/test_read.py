"""Reading an audit package's archive: the contract's archive and statement vectors, through the CLI's own reader.

The CLI reaches a package statement only through ``read_audit_package``, with its own signature check, so the statement
vectors are checked here as the first file of an archive. It never calls the contract's payload reader alone, so the
unsigned statement cases (``audit_packages_invalid/cases.json``) are the contract's own to check.
"""

from __future__ import annotations

import json
import os
from collections import namedtuple
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.audit_package import NOT_AN_AUDIT_PACKAGE, RUNS_FOLDER, AuditPackageArchive
from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.car.audit_package import read
from iltero.assurance.car.audit_package.read import AuditPackageRefusedError, unpack_audit_package
from iltero.core.exceptions import IntegrityError, InvalidInputError, RecordNotSavedError
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_helper import signing_keys_source
from tests.unit.assurance.car.audit_package.packages import (
    ARCHIVES,
    THROWAWAY_KEY_ID,
    archive_cases,
    archive_with_statement,
    signed_package,
    throwaway_keys,
    trust_these_keys,
    vector_trust,
)

CASES = archive_cases()
ACCEPTED = [case for case in CASES if "files" in case]
REFUSED = [case for case in CASES if "refused" in case]
SIGNED_STATEMENT_CASES = json.loads(
    (Path(str(VECTORS)) / "audit_packages_invalid" / "signed_cases.json").read_text(encoding="utf-8")
)


@pytest.fixture
def unpacked(tmp_path: Path) -> Path:
    folder = tmp_path / "unpacked"
    folder.mkdir(mode=0o700)
    return folder


def _files_under(folder: Path) -> list[str]:
    return sorted(path.relative_to(folder).as_posix() for path in folder.rglob("*") if path.is_file())


# The exit code each refusal reason gives. 5 is for a first file that is not an audit package statement this version
# reads. Every other reason, from the archive, the key or the signature, gives 9. A reason missing here fails a test.
EXIT_5 = ExitCode.INVALID_INPUT
EXIT_9 = ExitCode.INTEGRITY_FAILED
EXPECTED_CODE: dict[str, ExitCode] = {
    "too_large": EXIT_5,
    "not_json": EXIT_5,
    "not_an_envelope": EXIT_5,
    "another_payload_type": EXIT_5,
    "payload_not_base64": EXIT_5,
    "payload_not_an_audit_package": EXIT_5,
    "payload_not_canonical": EXIT_5,
    "key_not_trusted": EXIT_9,
    "key_revoked": EXIT_9,
    "key_of_another_server": EXIT_9,
    "key_not_valid_at_the_issue": EXIT_9,
    "signature_invalid": EXIT_9,
    "not_exactly_one_signature": EXIT_9,
    "reissued_by_the_replaced_key": EXIT_9,
    "replaced_key_not_trusted": EXIT_9,
    "replaced_key_of_another_server": EXIT_9,
    "replaced_key_not_revoked": EXIT_9,
    "replaced_key_retired_before_the_period_ended": EXIT_9,
    "reissued_before_the_revocation": EXIT_9,
    "archive_not_gzip": EXIT_9,
    "archive_ends_early": EXIT_9,
    "archive_too_large": EXIT_9,
    "archive_unpacks_too_large": EXIT_9,
    "header_checksum_wrong": EXIT_9,
    "header_not_ustar": EXIT_9,
    "header_unreadable": EXIT_9,
    "first_file_not_the_statement": EXIT_9,
    "statement_file_too_large": EXIT_9,
    "not_a_plain_file": EXIT_9,
    "file_not_listed": EXIT_9,
    "path_twice": EXIT_9,
    "file_size_differs": EXIT_9,
    "file_digest_differs": EXIT_9,
    "listed_file_missing": EXIT_9,
    "padding_not_zero": EXIT_9,
    "data_after_the_end": EXIT_9,
}


def _expected_code(reason: str) -> ExitCode:
    return EXPECTED_CODE[reason]


def test_the_archive_vectors_hold_accepted_and_refused_packages() -> None:
    assert ACCEPTED and REFUSED and len(ACCEPTED) + len(REFUSED) == len(CASES)


@pytest.mark.parametrize("case", ACCEPTED, ids=lambda case: case["name"])
def test_an_accepted_archive_vector_is_read_and_its_run_files_are_written(
    case: dict[str, Any], unpacked: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trust_these_keys(monkeypatch, vector_trust(case["trust_set"]))
    package = unpack_audit_package(ARCHIVES / case["archive"], unpacked, signing_keys_source(), unsigned=False)
    assert package.package.digest == case["statement_digest"]
    assert package.package.verified.key.key_id == case["key_id"]
    assert _files_under(unpacked) == sorted(file["path"] for file in case["files"] if file["path"].startswith("runs/"))


@pytest.mark.parametrize("case", ACCEPTED, ids=lambda case: case["name"])
def test_a_file_the_server_added_is_never_written(
    case: dict[str, Any], unpacked: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trust_these_keys(monkeypatch, vector_trust(case["trust_set"]))
    unpack_audit_package(ARCHIVES / case["archive"], unpacked, signing_keys_source(), unsigned=False)
    assert not any(not name.startswith(f"{RUNS_FOLDER}/") for name in _files_under(unpacked))


@pytest.mark.parametrize("case", REFUSED, ids=lambda case: case["name"])
def test_a_refused_archive_vector_is_refused_with_its_reason_and_its_missing_files(
    case: dict[str, Any], unpacked: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trust_these_keys(monkeypatch, vector_trust(case["trust_set"]))
    with pytest.raises(AuditPackageRefusedError) as raised:
        unpack_audit_package(ARCHIVES / case["archive"], unpacked, signing_keys_source(), unsigned=False)
    refusal = raised.value
    assert (refusal.reason, refusal.message) == (case["refused"]["reason"], case["refused"]["message"])
    assert [(f.path, f.digest, f.size) for f in refusal.missing] == [
        (f["path"], f["digest"], f["size"]) for f in case.get("missing", {}).get("files", [])
    ]
    assert refusal.code == _expected_code(refusal.reason)
    if refusal.missing:
        # The statement verified before the archive was found to lack files, so the refusal says when it was signed.
        assert refusal.signed_at is not None


@pytest.mark.parametrize("case", SIGNED_STATEMENT_CASES, ids=lambda case: case["name"])
def test_a_statement_vector_that_does_not_hold_is_refused_as_the_first_file_of_an_archive(
    case: dict[str, Any], tmp_path: Path, unpacked: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trust_these_keys(monkeypatch, vector_trust(case["trust_set"]))
    archive = archive_with_statement(tmp_path / "statement.tar.gz", canonical_bytes(case["envelope"]))
    with pytest.raises(AuditPackageRefusedError) as raised:
        unpack_audit_package(archive, unpacked, signing_keys_source(), unsigned=False)
    assert raised.value.reason == case["reason"]
    if case["reason"] == "key_not_trusted":
        # The CLI says in its own words that the signature was not checked, and by which file.
        assert raised.value.message.startswith("The signature of this audit package was not checked")
    else:
        assert raised.value.message == case["message"]
    assert raised.value.code == _expected_code(case["reason"])


def test_a_file_that_is_not_an_audit_package_statement_is_an_invalid_input(
    tmp_path: Path, unpacked: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trust_these_keys(monkeypatch, vector_trust("development"))
    archive = archive_with_statement(tmp_path / "statement.tar.gz", b"not json")
    with pytest.raises(AuditPackageRefusedError) as raised:
        unpack_audit_package(archive, unpacked, signing_keys_source(), unsigned=False)
    assert raised.value.reason == "not_json"
    assert raised.value.code is ExitCode.INVALID_INPUT


def test_a_statement_signed_by_a_key_the_trust_set_does_not_hold_does_not_hold(
    unpacked: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trust_these_keys(monkeypatch, vector_trust("audit_package_key_not_held"))
    with pytest.raises(AuditPackageRefusedError) as raised:
        unpack_audit_package(ARCHIVES / ACCEPTED[0]["archive"], unpacked, signing_keys_source(), unsigned=False)
    assert raised.value.reason == "key_not_trusted"
    assert raised.value.code is ExitCode.INTEGRITY_FAILED


def test_an_archive_signed_with_the_throwaway_key_is_read_when_that_key_is_trusted(
    tmp_path: Path, unpacked: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trust_these_keys(monkeypatch, throwaway_keys())
    package = signed_package(tmp_path)
    result = unpack_audit_package(package.archive, unpacked, signing_keys_source(), unsigned=False)
    assert result.package.verified.key.key_id == THROWAWAY_KEY_ID
    assert _files_under(unpacked) == sorted(name for name in package.held if name.startswith("runs/"))


def test_an_archive_signed_with_the_throwaway_key_is_refused_when_that_key_is_not_trusted(
    tmp_path: Path, unpacked: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trust_these_keys(monkeypatch, vector_trust("development"))
    package = signed_package(tmp_path)
    with pytest.raises(AuditPackageRefusedError) as raised:
        unpack_audit_package(package.archive, unpacked, signing_keys_source(), unsigned=False)
    assert raised.value.reason == "key_not_trusted"


def test_a_file_the_server_added_is_not_read_by_the_cli(
    tmp_path: Path, unpacked: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The contract's reader hashes the file itself, so the CLI never asks for its bytes."""
    trust_these_keys(monkeypatch, throwaway_keys())
    package = signed_package(tmp_path)
    names: list[str] = []
    real = read.write_listed_file

    def spy(dest: Path, name: str, *args: Any, **kwargs: Any) -> Path:
        names.append(name)
        return real(dest, name, *args, **kwargs)

    monkeypatch.setattr(read, "write_listed_file", spy)
    unpack_audit_package(package.archive, unpacked, signing_keys_source(), unsigned=False)
    assert "server-file.json" in package.held
    assert names != [] and all(name.startswith("runs/") for name in names)


def test_a_scratch_folder_with_too_little_room_is_evidence_not_persisted_before_anything_is_written(
    tmp_path: Path, unpacked: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trust_these_keys(monkeypatch, throwaway_keys())
    package = signed_package(tmp_path)
    usage = namedtuple("usage", "total used free")  # noqa: PYI024 - the shape shutil.disk_usage returns
    monkeypatch.setattr(read.shutil, "disk_usage", lambda path: usage(10, 10, 0))
    with pytest.raises(RecordNotSavedError, match="free"):
        unpack_audit_package(package.archive, unpacked, signing_keys_source(), unsigned=False)
    assert _files_under(unpacked) == []


def test_an_archive_that_is_a_link_is_refused_without_being_followed(
    tmp_path: Path, unpacked: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trust_these_keys(monkeypatch, vector_trust("development"))
    link = tmp_path / "link.tar.gz"
    os.symlink(ARCHIVES / ACCEPTED[0]["archive"], link)
    with pytest.raises(InvalidInputError, match="is a link"):
        unpack_audit_package(link, unpacked, signing_keys_source(), unsigned=False)


def test_a_package_with_more_files_than_the_contract_allows_is_a_refusal_with_a_reason_of_the_cli(
    tmp_path: Path, unpacked: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trust_these_keys(monkeypatch, throwaway_keys())
    package = signed_package(tmp_path)
    monkeypatch.setattr(read, "MAX_AUDIT_PACKAGE_FILES", 1)
    with pytest.raises(AuditPackageRefusedError) as raised:
        unpack_audit_package(package.archive, unpacked, signing_keys_source(), unsigned=False)
    assert (raised.value.reason, raised.value.code) == (read.TOO_MANY_FILES, ExitCode.INTEGRITY_FAILED)


def test_a_package_that_comes_to_more_bytes_than_the_contract_allows_is_refused_while_it_is_written(
    tmp_path: Path, unpacked: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trust_these_keys(monkeypatch, throwaway_keys())
    package = signed_package(tmp_path)
    monkeypatch.setattr(read, "MAX_AUDIT_PACKAGE_UNPACKED_BYTES", 1)
    with pytest.raises(AuditPackageRefusedError) as raised:
        unpack_audit_package(package.archive, unpacked, signing_keys_source(), unsigned=False)
    assert (raised.value.reason, raised.value.code) == (read.TOO_MANY_BYTES, ExitCode.INTEGRITY_FAILED)


def test_a_file_the_writer_refuses_is_a_refusal_of_the_package(
    tmp_path: Path, unpacked: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trust_these_keys(monkeypatch, throwaway_keys())
    package = signed_package(tmp_path)

    def refuse(*args: Any, **kwargs: Any) -> Path:
        raise IntegrityError("archive member name is not portable: 'x'")

    monkeypatch.setattr(read, "write_listed_file", refuse)
    with pytest.raises(AuditPackageRefusedError) as raised:
        unpack_audit_package(package.archive, unpacked, signing_keys_source(), unsigned=False)
    assert (raised.value.reason, raised.value.code) == (read.FILE_CANNOT_BE_UNPACKED, ExitCode.INTEGRITY_FAILED)


def test_an_archive_the_reader_does_not_report_complete_is_a_refusal_of_the_package(
    tmp_path: Path, unpacked: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trust_these_keys(monkeypatch, throwaway_keys())
    package = signed_package(tmp_path)
    monkeypatch.setattr(AuditPackageArchive, "complete", property(lambda self: False))
    with pytest.raises(AuditPackageRefusedError) as raised:
        unpack_audit_package(package.archive, unpacked, signing_keys_source(), unsigned=False)
    assert raised.value.reason == read.NOT_READ_TO_ITS_END


def test_the_reasons_that_give_exit_5_are_exactly_the_contract_s_not_an_audit_package_reasons() -> None:
    gives_5 = {reason for reason, code in EXPECTED_CODE.items() if code is ExitCode.INVALID_INPUT}
    assert gives_5 == NOT_AN_AUDIT_PACKAGE
