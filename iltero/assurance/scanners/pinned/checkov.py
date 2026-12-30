"""Installing the pinned Checkov from the Python packages its hash lock names, and starting it.

A wheel is the file a Python package is published as. A wheel platform names the systems a wheel runs on, such as
``manylinux_2_17_x86_64``. A hash lock names one wheel and its SHA-256 digest for every package Checkov needs, for one
platform, wheel platform and Python version. The CLI uses no installer such as pip. It keeps each checked wheel in the
cache and unpacks them all into one folder (``core.wheel``). Before every run, it checks each wheel against the lock
again. From the wheels, it works out what the folder must hold. It then compares the folder with that list.

Checkov runs under this Python interpreter, the one the CLI runs under, with the arguments of the contract's pinned
run. The ``-I`` flag makes it ignore the ``PYTHON*`` environment variables and the user's own packages. ``-S`` leaves
out the interpreter's own installed packages, ``-B`` stops it writing bytecode, and ``-X utf8`` makes it read text as
UTF-8. The run adds the packages folder after the standard library, so no package can stand in for a standard module.
Only this interpreter is ever started. Before each start, the CLI checks that it is the file it was when the
CLI installed Checkov for it.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType

from iltero_schemas.scanners import PythonPackageLock, PythonPackageRelease

from iltero.assurance.scanners.pinned.host import Host
from iltero.assurance.scanners.pinned.scanner import (
    IndexPage,
    InstalledScanner,
    NeededFile,
    build_into_cache,
    install_folder,
    is_installed,
    only_entries,
    refuse_changed,
    require_download,
    require_installed,
)
from iltero.core.checked_copy import copy_checked
from iltero.core.exceptions import EvaluatorError, IlteroError, IntegrityError
from iltero.core.fs import secure_mkdir, sha256_of
from iltero.core.wheel import WheelCaps, merged_files, unpack_wheel, unpacked_problems, wheel_files

# The limits on one wheel, chosen well above the largest wheel the pinned locks name.
MAX_WHEEL_DOWNLOAD_BYTES = 64 * 1024 * 1024
WHEEL_CAPS = WheelCaps(max_members=10_000, max_member_bytes=64 * 1024 * 1024, max_total_bytes=256 * 1024 * 1024)
# The folders of an installed Checkov: the checked wheels, and the folder they are unpacked into.
WHEELS_FOLDER = "wheels"
PACKAGES_FOLDER = "packages"
# One line of a hash lock: the package, its exact version, the wheel's digest and the wheel's file name.
_LOCK_LINE = re.compile(
    r"(?P<project>[a-z0-9]+(?:[._-][a-z0-9]+)*)==(?P<version>[A-Za-z0-9.+!_-]+) "
    r"--hash=sha256:(?P<sha256>[0-9a-f]{64})  # (?P<file>[A-Za-z0-9._+-]+\.whl)"
)
# The exit codes that mean Checkov ran. It exits 1 when a check fails, and its report says what it found.
_EXIT_CODES_WHEN_RAN = frozenset({0, 1})


@dataclass(frozen=True)
class LockedWheel:
    """One line of a hash lock: the wheel to install for a package, by its file name and SHA-256 digest."""

    project: str
    file: str
    sha256: str


def locked_wheels(text: bytes) -> tuple[LockedWheel, ...]:
    """Every wheel a hash lock names, in its order. A line of any other shape is refused."""
    wheels: list[LockedWheel] = []
    for line in text.decode("utf-8").splitlines():
        found = _LOCK_LINE.fullmatch(line)
        if found is None:
            raise IntegrityError(f"A line of the Checkov hash lock is not one wheel of one package: {line[:80]!r}")
        # The index names a project in lower case, with one hyphen for each run of separators.
        project = re.sub(r"[-_.]+", "-", found["project"])
        wheels.append(LockedWheel(project, found["file"], found["sha256"]))
    if len({wheel.file for wheel in wheels}) != len(wheels):
        raise IntegrityError("The Checkov hash lock names a wheel twice.")
    return tuple(wheels)


class PinnedCheckov:
    """Checkov as the scanner pin names it, run under ``interpreter``, which must be this Python interpreter.

    ``lock_text`` reads a hash lock's file from the contract.
    """

    def __init__(
        self, release: PythonPackageRelease, lock_text: Callable[[PythonPackageLock], bytes], interpreter: Path
    ) -> None:
        self._release = release
        self._lock_text = lock_text
        self._interpreter = interpreter

    @property
    def tool(self) -> str:
        return "checkov"

    def _lock(self, host: Host) -> PythonPackageLock:
        """The one lock for this platform and Python version whose wheel platform this Python can install."""
        found = [
            lock
            for lock in self._release.locks
            if lock.platform == host.platform
            and lock.python_version == host.interpreter_tag
            and lock.wheel_platform in host.wheel_platforms
        ]
        if len(found) > 1:
            raise EvaluatorError(
                f"The pinned Checkov {self._release.version} has {len(found)} hash locks this machine could use, "
                "but the pin must name one."
            )
        if not found:
            python = f"Python {host.interpreter_tag}" if host.interpreter_tag else "a Python that is not CPython"
            raise EvaluatorError(
                f"The pinned Checkov {self._release.version} has no hash lock this machine can use: {host.platform}, "
                f"{python}, and the C library this Python was built for."
            )
        return found[0]

    def _wheels(self, lock: PythonPackageLock) -> tuple[LockedWheel, ...]:
        text = self._lock_text(lock)
        if hashlib.sha256(text).hexdigest() != lock.sha256:
            raise IntegrityError(f"The Checkov hash lock {lock.file} does not have the digest the pin gives.")
        return locked_wheels(text)

    def _final(self, cache_root: Path, lock: PythonPackageLock, interpreter_sha256: str) -> Path:
        return install_folder(cache_root, self.tool, lock.sha256, interpreter_sha256)

    def needed_files(self, host: Host, cache_root: Path) -> tuple[NeededFile, ...]:
        lock = self._lock(host)
        wheels = self._wheels(lock)
        if is_installed(self._final(cache_root, lock, sha256_of(self._interpreter))):
            return ()
        index = self._release.index_url.rstrip("/")
        return tuple(
            NeededFile(wheel.file, wheel.sha256, MAX_WHEEL_DOWNLOAD_BYTES, IndexPage(f"{index}/{wheel.project}/"))
            for wheel in wheels
        )

    def install(self, host: Host, downloads: Path, cache_root: Path) -> InstalledScanner:
        lock = self._lock(host)
        wheels = self._wheels(lock)
        final = self._final(cache_root, lock, sha256_of(self._interpreter))
        if not is_installed(final):
            build_into_cache(cache_root, final, self.tool, lambda staging: _fill(staging, downloads, wheels))
        return self.installed(host, cache_root)

    def installed(self, host: Host, cache_root: Path) -> InstalledScanner:
        lock = self._lock(host)
        wheels = self._wheels(lock)
        interpreter_sha256 = sha256_of(self._interpreter)
        final = self._final(cache_root, lock, interpreter_sha256)
        what = f"the pinned Checkov {self._release.version}"
        require_installed(cache_root, final, what, self.tool)
        refuse_changed(final, what, self.tool, _problems(final, wheels))
        return InstalledScanner(
            tool=self.tool,
            version=self._release.version,
            digest=lock.sha256,
            platform=host.platform,
            python_version=lock.python_version,
            program=self._interpreter,
            program_sha256=interpreter_sha256,
            run_values=MappingProxyType({"packages_folder": str(final / PACKAGES_FOLDER)}),
            run_file_names={},
            exit_codes_when_ran=_EXIT_CODES_WHEN_RAN,
        )


def _fill(staging: Path, downloads: Path, wheels: tuple[LockedWheel, ...]) -> None:
    """Copy each checked wheel into the staging folder and unpack it into the packages folder."""
    for folder in (WHEELS_FOLDER, PACKAGES_FOLDER):
        secure_mkdir(staging / folder, base=staging)
    for wheel in wheels:
        kept = staging / WHEELS_FOLDER / wheel.file
        require_download(downloads / wheel.file)
        copy_checked(downloads / wheel.file, kept, expected_sha256=wheel.sha256, max_bytes=MAX_WHEEL_DOWNLOAD_BYTES)
        unpack_wheel(kept, staging / PACKAGES_FOLDER, expected_sha256=wheel.sha256, caps=WHEEL_CAPS)


def _problems(final: Path, wheels: tuple[LockedWheel, ...]) -> list[str]:
    """Every way the installed folder differs from what the locked wheels hold. The wheels are checked first."""
    problems = only_entries(final, {WHEELS_FOLDER, PACKAGES_FOLDER})
    problems += [f"{WHEELS_FOLDER}/{p}" for p in only_entries(final / WHEELS_FOLDER, {w.file for w in wheels})]
    if problems:
        return problems
    try:
        expected = merged_files(
            wheel_files(final / WHEELS_FOLDER / wheel.file, expected_sha256=wheel.sha256, caps=WHEEL_CAPS)
            for wheel in wheels
        )
    except IlteroError as exc:
        # A wheel that is a link or cannot be read is a change to the cache, like a wheel of another digest.
        return [exc.message.rstrip(".")]
    return [f"{PACKAGES_FOLDER}/{p}" for p in unpacked_problems(final / PACKAGES_FOLDER, expected)]
