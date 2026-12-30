"""Wheel build hook that vendors the pinned Open Policy Agent binary.

A platform wheel is built with five environment variables set by the release
workflow: ``ILTERO_VENDOR_OPA`` (an absolute path to the binary the workflow
downloaded), ``ILTERO_VENDOR_OPA_SHA256`` (the digest the workflow verified,
read from the pin), ``ILTERO_VENDOR_OPA_LICENSE`` and
``ILTERO_VENDOR_OPA_LICENSE_SHA256`` (the OPA licence file and its digest) and
``ILTERO_WHEEL_TAG`` (one of the supported platform tags). The hook digests
both files itself, refuses a mismatch, copies them into a private temporary
directory with the execute bit set on the binary, includes them under
``iltero/_vendor/`` and marks the wheel platform-specific. Only a standard
wheel is vendored into; an editable install never is. Without any of the
variables — every developer install, every source build, the pure-Python
wheel — the hook does nothing. It never downloads anything and never reads a
binary from the source tree.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
import tempfile
from pathlib import Path
from typing import Any

from hatchling.builders.hooks.plugin.interface import BuildHookInterface

BINARY_ENV = "ILTERO_VENDOR_OPA"
DIGEST_ENV = "ILTERO_VENDOR_OPA_SHA256"
LICENSE_ENV = "ILTERO_VENDOR_OPA_LICENSE"
LICENSE_DIGEST_ENV = "ILTERO_VENDOR_OPA_LICENSE_SHA256"
TAG_ENV = "ILTERO_WHEEL_TAG"
VENDOR_DIR = "iltero/_vendor"
SUPPORTED_TAGS = frozenset(
    {
        "manylinux_2_17_x86_64.manylinux2014_x86_64",
        "manylinux_2_17_aarch64.manylinux2014_aarch64",
        "musllinux_1_2_x86_64",
        "musllinux_1_2_aarch64",
        "macosx_13_0_arm64",
        "macosx_13_0_x86_64",
        "win_amd64",
    }
)
_ALL = (BINARY_ENV, DIGEST_ENV, LICENSE_ENV, LICENSE_DIGEST_ENV, TAG_ENV)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


class VendorOpaHook(BuildHookInterface[Any]):
    PLUGIN_NAME = "custom"

    _staging: Path | None = None

    def initialize(self, version: str, build_data: dict[str, Any]) -> None:
        values = {name: os.environ.get(name) for name in _ALL}
        if not any(values.values()):
            return
        if not all(values.values()):
            raise RuntimeError(f"{', '.join(_ALL)} must be set together")
        if self.target_name != "wheel" or version != "standard":
            return
        binary, expected, licence, expected_licence, tag = (values[name] or "" for name in _ALL)
        if tag not in SUPPORTED_TAGS:
            raise RuntimeError(f"{TAG_ENV} must be one of {sorted(SUPPORTED_TAGS)}")
        sources = {"binary": (Path(binary), expected), "licence": (Path(licence), expected_licence)}
        for label, (source, digest) in sources.items():
            if not source.is_absolute() or not source.is_file():
                raise RuntimeError(f"the vendored {label} must be an absolute path to a regular file")
            actual = _sha256(source)
            if actual != digest.lower():
                raise RuntimeError(f"the vendored {label}'s digest is {actual}, not the expected {digest}")
        staging = Path(tempfile.mkdtemp(prefix="iltero-vendor-"))
        self._staging = staging
        name = "opa.exe" if tag.startswith("win") else "opa"
        staged_binary = staging / name
        staged_licence = staging / "OPA-LICENSE"
        shutil.copyfile(sources["binary"][0], staged_binary)
        shutil.copyfile(sources["licence"][0], staged_licence)
        staged_binary.chmod(stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)
        build_data.setdefault("force_include", {})
        build_data["force_include"][str(staged_binary)] = f"{VENDOR_DIR}/{name}"
        build_data["force_include"][str(staged_licence)] = f"{VENDOR_DIR}/OPA-LICENSE"
        build_data["pure_python"] = False
        build_data["tag"] = f"py3-none-{tag}"

    def finalize(self, version: str, build_data: dict[str, Any], artifact_path: str) -> None:
        if self._staging is not None:
            shutil.rmtree(self._staging, ignore_errors=True)
            self._staging = None
