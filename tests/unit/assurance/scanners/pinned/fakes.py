"""Fake scanner releases built from fake files, so the installer is tested without the network."""

from __future__ import annotations

import base64
import hashlib
import io
import tarfile
import zipfile
from pathlib import Path
from types import MappingProxyType

from iltero_schemas.scanners import (
    PythonPackageLock,
    PythonPackageRelease,
    ReleaseSignature,
    SignedProgram,
    SignedProgramRelease,
)

from iltero.assurance.scanners.pinned.host import Host

HOST = Host("linux-x86_64", "cp313", frozenset({"manylinux_2_17_x86_64", "linux_x86_64"}))
PROGRAM = b"#!/bin/sh\necho trivy\n"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def signed_program_archive(path: Path, program: bytes = PROGRAM, name: str = "trivy") -> Path:
    """A release archive at ``path`` that holds one program, ``name``, with the bytes ``program``."""
    with tarfile.open(path, "w:gz") as tar:
        info = tarfile.TarInfo(name)
        info.size = len(program)
        tar.addfile(info, io.BytesIO(program))
    return path


# The subject of the identity token that signed the stand-in release. It names a workflow, not a credential.
_SIGNER_SUBJECT = "repo:example/trivy:ref:refs/tags/v0.76.2"


def signed_program_release(archive: Path, program: bytes = PROGRAM, name: str = "trivy") -> SignedProgramRelease:
    """A pinned release whose one platform, this machine's, is ``archive`` holding the program ``name``."""
    entry = SignedProgram(
        platform=HOST.platform,
        archive=archive.name,
        archive_format="tar.gz",
        archive_sha256=sha(archive.read_bytes()),
        archive_size_bytes=archive.stat().st_size,
        program=name,
        program_sha256=sha(program),
        program_size_bytes=len(program),
    )
    signature = ReleaseSignature(
        bundle_file="checksums.txt.sigstore.json",
        certificate_identity="identity",
        certificate_oidc_issuer="issuer",
        source_repository="https://example.test/trivy",
        source_repository_id="1",
        source_repository_owner_id="2",
        source_repository_ref="refs/tags/v0.76.2",
        source_commit="0" * 40,
        build_signer_digest="0" * 40,
        workflow_trigger="push",
        runner_environment="github-hosted",
        token_subject=_SIGNER_SUBJECT,
        transparency_log_index=1,
    )
    return SignedProgramRelease(
        version="0.76.2",
        release_tag="v0.76.2",
        release_commit="0" * 40,
        published_at="2026-11-05T12:50:25Z",
        pinned_at="2026-11-19T14:59:52Z",
        pinned_early_reason=None,
        download_url="https://example.test/trivy/v0.76.2",
        checksums_file="checksums.txt",
        signature=signature,
        platforms=MappingProxyType({HOST.platform: entry}),
    )


def _row(name: str, data: bytes) -> str:
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
    return f"{name},sha256={digest},{len(data)}\n"


def wheel(folder: Path, project: str, files: dict[str, bytes]) -> Path:
    """A wheel of ``project`` 1.0 holding ``files`` and a RECORD that lists them."""
    info = f"{project}-1.0.dist-info"
    path = folder / f"{project}-1.0-py3-none-any.whl"
    record = "".join(_row(name, data) for name, data in files.items()) + f"{info}/RECORD,,\n"
    with zipfile.ZipFile(path, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)
        archive.writestr(f"{info}/RECORD", record)
    return path


def lock_text(wheels: list[Path]) -> bytes:
    lines = sorted(
        f"{path.name.split('-')[0].replace('_', '-')}==1.0 --hash=sha256:{sha(path.read_bytes())}  # {path.name}"
        for path in wheels
    )
    return ("\n".join(lines) + "\n").encode()


def checkov_release(text: bytes) -> PythonPackageRelease:
    lock = PythonPackageLock(
        platform=HOST.platform,
        wheel_platform="manylinux_2_17_x86_64",
        python_version="cp313",
        file="locks/checkov-3.4.3-manylinux_2_17_x86_64-cp313.txt",
        sha256=sha(text),
    )
    return PythonPackageRelease(
        version="3.4.3",
        published_at="2026-11-02T17:21:33Z",
        pinned_at="2026-11-19T14:59:52Z",
        index_url="https://example.test/simple",
        resolved_before="2026-11-05T00:00:00Z",
        wheel_file="checkov-3.4.3-py3-none-any.whl",
        wheel_sha256="0" * 64,
        publisher_repository="bridgecrewio/checkov",
        publisher_workflow="build.yml",
        publisher_environment="release",
        locks=(lock,),
    )


def checkov_packages(folder: Path, main: str) -> Path:
    """A packages folder whose ``checkov.main`` module is ``main``: what the pinned Checkov run starts."""
    package = folder / "checkov"
    package.mkdir(parents=True, exist_ok=True)
    (package / "__init__.py").write_bytes(b"")
    (package / "main.py").write_text(main, encoding="utf-8")
    return folder
