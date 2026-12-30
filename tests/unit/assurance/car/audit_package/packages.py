"""Audit packages for the tests: the contract's vector archives, and a package signed at test time.

The vectors hold one sample package, whose record cites files the package leaves out. No vector holds a package whose
record has every cited file, so ``signed_package`` builds one and signs its statement with a key generated here. The key
is never written to a file.
"""

from __future__ import annotations

import hashlib
import json
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from iltero_schemas.audit_package import audit_package_payload, envelope
from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.models.common.audit_package import AuditPackagePredicate, PackageFile
from iltero_schemas.models.common.run_statement import RunStatement
from iltero_schemas.signing.signature import normalized_signature
from iltero_schemas.statement import dsse_signing_input
from iltero_schemas.statement.envelope import envelope as run_statement_envelope
from iltero_schemas.statement.payload import statement_payload
from iltero_schemas.trust import SigningKey
from iltero_schemas.vectors import kept_files_of
from iltero_schemas.vectors.audit_package_archive_writer import archive, gzipped, member
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.vector_run_statements import run_statement_vector_keys
from iltero_schemas.vectors.vector_signing_keys import signing_keys_file
from iltero_schemas.vectors.vector_trust_sets import AUDIT_PACKAGE_TRUST_SETS, vector_trust_sets

from iltero import cli
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_helper import trust_keys
from tests.unit.cloud.signing import ISSUED_AT, key_entry, read_entries

ARCHIVES: Final = Path(str(VECTORS)) / "audit_package_archives"
RECORD: Final = "iac/tracked_run_deployed.json"
STATEMENT_FILE: Final = "audit-package-statement.json"
THROWAWAY_KEY_ID: Final = "dev-throwaway-audit-packages"
RUN_STATEMENT_KEY_ID: Final = "dev-throwaway-run-statements"
OPERATOR_KEY_ID: Final = "operator-audit-packages"
# A key made for this test run only. The package it signs is trusted only by the tests that name it.
_PRIVATE_KEY: Final = ec.generate_private_key(ec.SECP256R1())
# A second key, which signs the run statements the tests write themselves.
_STATEMENT_KEY: Final = ec.generate_private_key(ec.SECP256R1())
# The longest name a ustar header holds without a prefix.
_NAME_BYTES: Final = 100
SAMPLE_RUN: Final = "0b9f3c52-6c1e-4d3a-9f0e-2a7d5b1c8e43"
# What a package that holds no run list, with none given, exits with when nothing else fails: the months of its period
# were not compared with a run list.
NO_RUN_LIST: Final = ExitCode.COVERAGE_GAP


def archive_cases() -> list[dict[str, Any]]:
    """The cases of the contract's archive vectors."""
    return list(json.loads((ARCHIVES / "cases.json").read_text(encoding="utf-8")))


def vector_trust(name: str) -> Mapping[str, SigningKey]:
    """The trust set the vectors name ``name``."""
    return vector_trust_sets(AUDIT_PACKAGE_TRUST_SETS)[name]


def trust_these_keys(monkeypatch: pytest.MonkeyPatch, keys: Mapping[str, SigningKey]) -> None:
    """Give every check of the test a signing keys file that lists ``keys``."""
    trust_keys(monkeypatch, keys)


def throwaway_keys(server: str = "development") -> Mapping[str, SigningKey]:
    """The vectors' run statement keys, and the key that signs ``signed_package``, which belongs to ``server``."""
    entry = key_entry(_PRIVATE_KEY, key_id=THROWAWAY_KEY_ID)
    statements = key_entry(_STATEMENT_KEY, key_id=RUN_STATEMENT_KEY_ID)
    listed = read_entries([entry, statements], development=True, server=server)
    return {**run_statement_vector_keys(), **listed.keys}


def second_server_keys_file(folder: Path) -> Path:
    """The signing keys file of a self-hosted server, which lists the throwaway key under a name that is not a
    development key's. It is private to its owner, as the CLI requires of a trust anchor."""
    entry = key_entry(_PRIVATE_KEY, key_id=OPERATOR_KEY_ID)
    document = signing_keys_file([entry], issued_at=ISSUED_AT, server="operator.example", operator="Example operator")
    path = folder / "signing-keys.json"
    path.write_bytes(json.dumps(document).encode())
    path.chmod(0o600)
    return path


def run_cli(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str, str]:
    """Run the CLI in this process: its exit code, what it printed on stdout and what it printed on stderr."""
    monkeypatch.setattr(sys, "argv", ["iltero", *argv])
    code = cli._run()
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def verify_argv(tmp_path: Path, archive_path: Path, *options: str) -> list[str]:
    """The arguments that verify ``archive_path`` with a scratch folder of its own, outside the working tree."""
    return ["--scratch-dir", str(tmp_path / "scratch"), "audit", "package", str(archive_path), *options]


def archive_with_statement(path: Path, statement: bytes) -> Path:
    """An archive whose first file, the statement, is ``statement``, and nothing else."""
    path.write_bytes(gzipped(archive([member(STATEMENT_FILE, statement)])))
    return path


@dataclass(frozen=True)
class SignedPackage:
    """A package written to ``archive``, and the paths it lists with the bytes each holds."""

    archive: Path
    held: Mapping[str, bytes]
    run_folder: str


def _signature(payload: bytes, key: ec.EllipticCurvePrivateKey = _PRIVATE_KEY) -> bytes:
    der = key.sign(dsse_signing_input(payload), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    return normalized_signature(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


def _member(name: str, data: bytes) -> bytes:
    """A ustar file. A name too long for the 100-byte field is split at its last ``/``."""
    if len(name.encode()) <= _NAME_BYTES:
        return member(name, data)
    prefix, _, short = name.rpartition("/")
    return member(short, data, prefix=prefix)


def _listed(name: str, data: bytes) -> PackageFile:
    return PackageFile.model_validate(
        {"name": name, "digest": {"sha256": hashlib.sha256(data).hexdigest()}, "annotations": {"size": len(data)}}
    )


def signed_run_statement(statement: RunStatement) -> bytes:
    """``statement`` in an envelope signed with the throwaway key, which ``throwaway_keys`` trusts for statements."""
    payload = statement_payload(statement)
    return run_statement_envelope(payload, key_id=RUN_STATEMENT_KEY_ID, signature=_signature(payload, _STATEMENT_KEY))


def signed_package(
    tmp_path: Path,
    *,
    cited_files: bool = True,
    changed_cited_file: str | None = None,
    record_bytes: bytes | None = None,
    run_statement: bytes | None = None,
    extra_files: Mapping[str, bytes] | None = None,
    with_run: bool = True,
    without_statement: bool = False,
    signer: tuple[str, str] = (THROWAWAY_KEY_ID, "development"),
    statement_changes: Mapping[str, str] | None = None,
) -> SignedPackage:
    """A package of the sample run, signed with the throwaway key.

    It holds the run statement the vectors sign, the sample record, a file the server added, and, unless
    ``cited_files`` is false, every file the record cites. ``changed_cited_file`` replaces one cited file with other
    bytes, listed under their own digest. ``record_bytes`` replaces the record's file, and ``run_statement`` the run
    statement. ``extra_files`` adds files by path. With no run, the package holds only the file the server added. With
    ``without_statement``, the run folder holds no run statement.
    ``signer`` is the key id that signs and the server the package names. ``statement_changes`` replaces fields of the
    package's own statement, such as its organization or the end of its period.
    """
    document = json.loads((Path(str(VECTORS)) / "records" / RECORD).read_text(encoding="utf-8"))
    folder = f"runs/{document['run']['id']}"
    statement = (
        (Path(str(VECTORS)) / "run_statements" / RECORD).read_bytes() if run_statement is None else run_statement
    )
    held: dict[str, bytes] = {"server-file.json": b"{}"}
    if with_run:
        if not without_statement:
            held[f"{folder}/run-statement.json"] = statement
        held[f"{folder}/units/root/car.json"] = canonical_bytes(document) if record_bytes is None else record_bytes
    held |= dict(extra_files or {})
    if cited_files and with_run:
        held |= {f"{folder}/{path}": data for path, data in kept_files_of(RECORD).items()}
    if changed_cited_file is not None and with_run:
        held[f"{folder}/{changed_cited_file}"] = b"other bytes than the record names"
    predicate = AuditPackagePredicate.model_validate(
        {
            "package_id": "6e0a1f52-9b3d-4c7e-8a41-5d2c7f9e0b13",
            "server": signer[1],
            "organization_id": "c4b2a9e1-3f58-4d6a-b7c0-1e8d5a2f9c46",
            "period_start": "2026-11-01T00:00:00Z",
            "period_end": "2026-12-01T00:00:00Z",
            "issued_at": "2026-12-02T00:00:00Z",
            "replaces": None,
            **(statement_changes or {}),
        }
    )
    return SignedPackage(signed_archive(tmp_path, held, predicate, signer[0]), held, folder)


def record_naming_an_unlisted_key() -> bytes:
    """The sample record, edited so that each served bundle it kept names a signing key no trust data lists."""
    document = json.loads((Path(str(VECTORS)) / "records" / RECORD).read_text(encoding="utf-8"))
    for stage in document["stages"].values():
        stage["execution"]["bundle"]["key_id"] = "key-no-trust-data-lists"
    return canonical_bytes(document)


def record_with_a_wrong_verdict() -> bytes:
    """The sample record, edited so that its verdict is not what its stages give."""
    document = json.loads((Path(str(VECTORS)) / "records" / RECORD).read_text(encoding="utf-8"))
    document["verdict"]["value"] = "not_met"
    return canonical_bytes(document)


def signed_archive(
    tmp_path: Path, held: Mapping[str, bytes], predicate: AuditPackagePredicate, key_id: str = THROWAWAY_KEY_ID
) -> Path:
    """The archive of a package that lists exactly the files ``held`` under ``predicate``, signed with the throwaway
    key as ``key_id``."""
    built = audit_package_payload([_listed(name, held[name]) for name in sorted(held)], predicate)
    signed = envelope(built.payload, key_id=key_id, signature=_signature(built.payload))
    members = [_member(STATEMENT_FILE, signed), *(_member(name, held[name]) for name in sorted(held))]
    path = tmp_path / "package.tar.gz"
    path.write_bytes(gzipped(archive(members)))
    return path
