"""Locating and verifying the Open Policy Agent (OPA) binary before it runs.

The CLI ships a pinned OPA release inside its platform wheels at
``iltero/_vendor/opa`` (``opa.exe`` on Windows). Before every invocation the
binary's SHA-256 is compared with the pin the shared contract publishes for
this platform; a mismatch is an integrity failure, whatever the reason. A
different binary may be supplied with ``ILTERO_OPA_PATH`` (air-gapped
installs with their own artifact store) and is held to exactly the same
digest. A pure-Python installation has no vendored binary; then the
evaluator is simply unavailable until a matching one is supplied.
"""

from __future__ import annotations

import os
import platform
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from iltero_schemas.opa import OPA_RELEASE_PIN, platform_key
from iltero_schemas.opa import OpaBinary as PinnedBinary

import iltero
from iltero.core.exceptions import EvaluatorError, IntegrityError, InvalidInputError
from iltero.core.fs import sha256_of
from iltero.core.subprocess import minimal_env, run, sanitize_tool_output

_VERSION_TIMEOUT_SECONDS = 10.0
_VERSION_OUTPUT_CAP = 16 * 1024
_VENDOR_DIR = Path(iltero.__file__).resolve().parent / "_vendor"
_EXE = ".exe" if sys.platform == "win32" else ""

Source = Literal["vendored", "override"]


@dataclass(frozen=True)
class OpaBinary:
    """A binary whose digest matched the pin for this platform."""

    path: Path
    sha256: str
    version: str
    source: Source

    @property
    def digest(self) -> str:
        return f"sha256:{self.sha256}"


def vendored_path() -> Path:
    """Where the platform wheel places the binary, whether or not it is there."""
    return _VENDOR_DIR / f"opa{_EXE}"


def host_platform() -> str:
    """The pin key for this host, e.g. ``linux-x86_64``."""
    try:
        return platform_key(platform.system(), platform.machine())
    except KeyError as exc:
        raise EvaluatorError(
            f"The CLI has no pinned OPA release for this platform: {platform.system()} {platform.machine()}."
        ) from exc


def pinned_binary() -> PinnedBinary:
    """The pin entry for this host."""
    return OPA_RELEASE_PIN.binaries[host_platform()]


def resolve_opa(override: Path | None) -> OpaBinary | None:
    """The binary to run: the override if given, else the vendored copy; ``None`` if neither exists.

    Whichever is chosen must match the pinned digest for this platform. A
    present binary with the wrong digest is an integrity failure, never a
    fallback to the other source.
    """
    source: Source = "override" if override is not None else "vendored"
    if override is None:
        path = vendored_path()
    else:
        if not override.is_absolute():
            raise InvalidInputError(f"{override} is not an absolute path. Set ILTERO_OPA_PATH to an absolute path.")
        path = Path(os.path.realpath(override))
        if path.name != vendored_path().name:
            raise InvalidInputError(
                f"ILTERO_OPA_PATH must point at a copy named {vendored_path().name}, but {override} resolves to "
                f"{path.name}."
            )
    if not path.exists():
        if override is not None:
            raise InvalidInputError(f"ILTERO_OPA_PATH names {path}, which does not exist.")
        return None
    expected = pinned_binary()
    actual = sha256_of(path)
    if actual != expected.sha256:
        raise IntegrityError(
            f"The {source} OPA program at {path} does not match the pinned release {OPA_RELEASE_PIN.release_tag} "
            f"for {expected.platform}. Its digest is sha256:{actual}."
        )
    return OpaBinary(path=path, sha256=actual, version=OPA_RELEASE_PIN.version, source=source)


def reported_version(binary: OpaBinary, *, scratch: Path) -> str:
    """What the binary says it is (``opa version``); the digest is the control, this is a consistency check.

    Raises :class:`EvaluatorError` when the binary cannot be run or does not
    report a version.
    """
    result = run(
        [str(binary.path), "version"],
        env=minimal_env(home=scratch, tmp=scratch),
        cwd=scratch,
        timeout_seconds=_VERSION_TIMEOUT_SECONDS,
        mem_bytes=None,
        max_stdout=_VERSION_OUTPUT_CAP,
        max_stderr=_VERSION_OUTPUT_CAP,
        expected_sha256=binary.sha256,
    )
    if result.returncode != 0 or result.timed_out:
        detail = sanitize_tool_output(result.stderr, cap=120) or "no output"
        raise EvaluatorError(f"The command `opa version` failed ({detail}).")
    for line in result.stdout.decode("utf-8", "replace").splitlines():
        key, _, value = line.partition(":")
        if key.strip() == "Version":
            return value.strip()
    raise EvaluatorError("The command `opa version` reported no version.")
