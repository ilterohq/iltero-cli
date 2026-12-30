"""A pinned scanner shipped as one signed program, such as Trivy or Grype, taken out of the release archive the scanner
pin names for this platform.

What differs between such scanners is small: the name a message gives the scanner, the names it expects for the files
of its pinned runs, and the exit codes that mean it ran. Each scanner states these in its own module.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from iltero_schemas.scanners import SignedProgram, SignedProgramRelease

from iltero.assurance.scanners.pinned.host import Host
from iltero.assurance.scanners.pinned.scanner import (
    DirectLink,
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
from iltero.core.archive import ArchiveFormat, extract_program
from iltero.core.exceptions import EvaluatorError, IlteroError, IntegrityError
from iltero.core.fs import is_link, sha256_of, writable_by_another_user


@dataclass(frozen=True)
class ProgramSettings:
    """What one signed-program scanner states of itself: its name as a person writes it, the name it expects for each
    file of its pinned runs, and the exit codes that mean it ran, whatever it found."""

    display_name: str
    run_file_names: Mapping[str, str]
    exit_codes_when_ran: frozenset[int]


class PinnedSignedProgram:
    """A scanner shipped as one signed program, as the scanner pin names it. Its installed folder holds the program and
    nothing else."""

    def __init__(self, tool: str, release: SignedProgramRelease, settings: ProgramSettings) -> None:
        self._tool = tool
        self._release = release
        self._settings = settings

    @property
    def tool(self) -> str:
        return self._tool

    def _program(self, host: Host) -> SignedProgram:
        program = self._release.platforms.get(host.platform)
        if program is None:
            raise EvaluatorError(
                f"The pinned {self._settings.display_name} {self._release.version} has no program for {host.platform}."
            )
        return program

    def _final(self, cache_root: Path, program: SignedProgram) -> Path:
        return install_folder(cache_root, self.tool, program.program_sha256)

    def needed_files(self, host: Host, cache_root: Path) -> tuple[NeededFile, ...]:
        program = self._program(host)
        if is_installed(self._final(cache_root, program)):
            return ()
        url = f"{self._release.download_url}/{program.archive}"
        return (NeededFile(program.archive, program.archive_sha256, program.archive_size_bytes, DirectLink(url)),)

    def install(self, host: Host, downloads: Path, cache_root: Path) -> InstalledScanner:
        program = self._program(host)
        final = self._final(cache_root, program)
        if not is_installed(final):
            build_into_cache(cache_root, final, self.tool, lambda staging: self._fill(staging, downloads, program))
        return self.installed(host, cache_root)

    def _fill(self, staging: Path, downloads: Path, program: SignedProgram) -> None:
        require_download(downloads / program.archive)
        extract_program(
            downloads / program.archive,
            staging / _name(program),
            archive_format=_archive_format(program, self._settings.display_name),
            expected_sha256=program.archive_sha256,
            member=program.program,
            max_bytes=program.program_size_bytes,
        )

    def installed(self, host: Host, cache_root: Path) -> InstalledScanner:
        program = self._program(host)
        final = self._final(cache_root, program)
        what = f"the pinned {self._settings.display_name} {self._release.version}"
        require_installed(cache_root, final, what, self.tool)
        path = final / _name(program)
        refuse_changed(final, what, self.tool, only_entries(final, {path.name}) or _program_problems(path, program))
        return InstalledScanner(
            tool=self.tool,
            version=self._release.version,
            digest=program.program_sha256,
            platform=host.platform,
            python_version=None,
            program=path,
            program_sha256=program.program_sha256,
            run_values={},
            run_file_names=self._settings.run_file_names,
            exit_codes_when_ran=self._settings.exit_codes_when_ran,
        )


def _name(program: SignedProgram) -> str:
    """The program's file name, without the folder the archive keeps it in."""
    return PurePosixPath(program.program).name


def _archive_format(program: SignedProgram, display_name: str) -> ArchiveFormat:
    if program.archive_format == "zip":
        return "zip"
    if program.archive_format == "tar.gz":
        return "tar.gz"
    raise IntegrityError(f"The pinned {display_name} archive {program.archive} has a format the CLI cannot read.")


def _program_problems(path: Path, program: SignedProgram) -> list[str]:
    try:
        st = os.lstat(path)
        if is_link(st) or not stat.S_ISREG(st.st_mode) or writable_by_another_user(st):
            return [f"{path.name} is not a plain file that only its owner can change"]
        if st.st_size != program.program_size_bytes or sha256_of(path) != program.program_sha256:
            return [f"{path.name} has changed since it was installed"]
    except (OSError, IlteroError) as exc:
        return [f"{path.name} cannot be read: {str(exc).rstrip('.')}"]
    return []
