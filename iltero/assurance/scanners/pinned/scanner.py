"""The rules every pinned scanner follows: which files it needs, how it goes into the cache, and what runs.

The scanner pin is the list of scanner releases, with their digests, that the shared contract fixes. A pinned scanner
is one of those releases. In a run the server opened, the CLI runs only these. A setup step downloads and installs
them into the cache (``iltero scanners install``). A stage never does. Before every run the stage checks the
installed copy against the pin again, because a cache can be restored from elsewhere. A scanner that is not
installed stops the stage with exit 4. An installed copy that differs from the pin stops it with exit 9. The install
command stops with exit 9 too. The CLI never repairs or removes such a copy, so the operator can find out what
changed it.

The cache is trusted no more than the user account that owns it, like the CLI's other folders under ``~/.iltero``.
"""

from __future__ import annotations

import hashlib
import os
import stat
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from iltero.assurance.scanners.pinned.host import Host
from iltero.assurance.scanners.run_stages import install_command_for
from iltero.core.cache import discard, publish, staging_folder
from iltero.core.exceptions import MAX_PROBLEMS_NAMED, EvaluatorError, IntegrityError
from iltero.core.fs import is_link, writable_by_another_user

# The folder of the cache that holds the pinned scanners.
SCANNERS_FOLDER = "scanners"
# How many hexadecimal characters of a digest name an installed scanner's folder. Short, so the deep paths of a
# Python package stay within the path length Windows allows; the folder's content is checked against the pin anyway.
FOLDER_KEY_LENGTH = 16


@dataclass(frozen=True)
class DirectLink:
    """A file downloaded from this HTTPS address."""

    url: str


@dataclass(frozen=True)
class IndexPage:
    """A file found by its exact name on this package index page (the JSON form of the Python package index)."""

    url: str


@dataclass(frozen=True)
class NeededFile:
    """A file a pinned scanner is installed from. ``name`` is the file's name in the downloads folder. The CLI refuses
    the file unless it has this SHA-256 digest (hexadecimal), and never reads it past ``max_bytes``."""

    name: str
    sha256: str
    max_bytes: int
    location: DirectLink | IndexPage


@dataclass(frozen=True)
class InstalledScanner:
    """A pinned scanner whose installed copy matched the pin just now, and how to start it.

    ``digest`` is the digest the record names: of Trivy's program, or of the hash lock of Checkov's packages.
    ``platform`` is the platform it runs on. ``python_version`` is set only for a scanner installed as Python
    packages. The stage starts ``program``, whose SHA-256 digest must still be ``program_sha256``, with the pinned run
    of the scanner. ``run_values`` fills the places of that run that only the installed copy knows, such as the folder
    of Checkov's packages. ``run_file_names`` names each file the run lists by its role, as the scanner expects it,
    such as ``trivy.yaml`` for Trivy's configuration file. ``exit_codes_when_ran`` are the exit codes that mean the
    scanner ran, whatever it found.
    """

    tool: str
    version: str
    digest: str
    platform: str
    python_version: str | None
    program: Path
    program_sha256: str
    run_values: Mapping[str, str]
    run_file_names: Mapping[str, str]
    exit_codes_when_ran: frozenset[int]


class PinnedScanner(Protocol):
    """One scanner the CLI runs itself, installed from the release the scanner pin names."""

    @property
    def tool(self) -> str:
        """The scanner's name, as the contract's scanner list names it."""
        ...

    def needed_files(self, host: Host, cache_root: Path) -> tuple[NeededFile, ...]:
        """The files to download before :meth:`install` runs on ``host``. None when the scanner is in the cache
        already: :meth:`install` then checks the copy there and downloads nothing."""
        ...

    def install(self, host: Host, downloads: Path, cache_root: Path) -> InstalledScanner:
        """Install the scanner into the cache from the files in ``downloads``, unless it is installed already, and
        check what is there."""
        ...

    def installed(self, host: Host, cache_root: Path) -> InstalledScanner:
        """The installed scanner, checked against the pin. Nothing is downloaded or written."""
        ...


def pinned_name(scanner: InstalledScanner) -> str:
    """The scanner as a message names it, such as "the pinned trivy 0.76.2"."""
    return f"the pinned {scanner.tool} {scanner.version}"


def install_folder(cache_root: Path, tool: str, *digests: str) -> Path:
    """Where ``tool`` is installed in the cache, named after the digests of what is installed there."""
    key = hashlib.sha256(":".join(digests).encode("ascii")).hexdigest()[:FOLDER_KEY_LENGTH]
    return cache_root / SCANNERS_FOLDER / tool / key


def is_installed(final: Path) -> bool:
    """Whether anything is at ``final``. What is there is checked by :func:`require_installed`."""
    return os.path.lexists(final)


def require_installed(cache_root: Path, final: Path, what: str, tool: str) -> None:
    """Refuse unless every folder from ``cache_root`` down to ``final`` is a plain folder only its owner can change.

    A folder that is missing means the scanner is not installed: exit 4, naming the install command. A link, anything
    other than a folder, or a folder another user can change, on the way, means the cache was changed: exit 9.
    """
    if not _existing_levels_checked(cache_root, final, tool):
        raise EvaluatorError(
            f"{what} is not installed in the cache at {cache_root}. Run `{install_command_for(tool)}` earlier in the "
            "same job, before this stage."
        )


def _existing_levels_checked(cache_root: Path, final: Path, tool: str) -> bool:
    """Check each folder from ``cache_root`` down to ``final`` that exists; ``True`` when every one of them does.

    The first missing folder ends the check. A level that is not a plain folder only its owner can change raises
    :class:`IntegrityError`.
    """
    level = cache_root
    for part in (None, *final.relative_to(cache_root).parts):
        level = level if part is None else level / part
        try:
            st = os.lstat(level)
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise IntegrityError(f"The CLI cannot read {level} in the cache: {exc.strerror}.") from exc
        if is_link(st) or not stat.S_ISDIR(st.st_mode) or writable_by_another_user(st):
            raise IntegrityError(
                f"{level} in the cache is not a plain folder that only its owner can change. Find out what made it "
                f"so, then remove it and run `{install_command_for(tool)}` again."
            )
    return True


def require_download(path: Path) -> None:
    """Refuse a download that is missing (exit 4), or that is a link or not a plain file (exit 9)."""
    try:
        st = os.lstat(path)
    except FileNotFoundError as exc:
        raise EvaluatorError(f"The file {path.name} was not downloaded before the install.") from exc
    except OSError as exc:
        raise IntegrityError(f"The CLI cannot read {path.name} in the downloads folder: {exc.strerror}.") from exc
    if is_link(st) or not stat.S_ISREG(st.st_mode):
        raise IntegrityError(f"The file {path.name} in the downloads folder is not a plain file.")


def first_problems(problems: Sequence[str]) -> str:
    """The first problems as a message names them, and how many more there are."""
    more = len(problems) - MAX_PROBLEMS_NAMED
    return "; ".join(problems[:MAX_PROBLEMS_NAMED]) + (f" and {more} more" if more > 0 else "")


def refuse_changed(final: Path, what: str, tool: str, problems: list[str]) -> None:
    """Refuse an installed copy that differs from the pin, naming the first differences.

    The differences come last. A long message is cut short, and the cut must never remove what to do next.
    """
    if not problems:
        return
    raise IntegrityError(
        f"The copy of {what} in the cache at {final} differs from the pinned release. The CLI does not repair a cache. "
        f"Find out what changed it, then remove that folder and run `{install_command_for(tool)}` again. "
        f"It differs in these ways: {first_problems(problems)}."
    )


def only_entries(folder: Path, expected: set[str]) -> list[str]:
    """Every entry of ``folder`` that is not one of ``expected``, and every expected one that is missing. A
    ``folder`` that is a link, not a folder, or a folder another user can change is a problem too."""
    try:
        st = os.lstat(folder)
        if is_link(st) or not stat.S_ISDIR(st.st_mode) or writable_by_another_user(st):
            return [f"{folder.name} is not a plain folder that only its owner can change"]
        found = set(os.listdir(folder))
    except OSError as exc:
        return [f"{folder.name} cannot be read: {exc.strerror}"]
    return [f"{name} is not part of the pinned release" for name in sorted(found - expected)] + [
        f"{name} is missing" for name in sorted(expected - found)
    ]


def build_into_cache(cache_root: Path, final: Path, tool: str, fill: Callable[[Path], None]) -> None:
    """Build ``final`` with ``fill`` in a private staging folder, then rename it into place.

    When another job put a folder there first, this job's copy is discarded, and the caller checks the one there.
    A failure while building leaves nothing at ``final``.
    """
    # A level that is already there is checked as a stage checks it, so the install refuses a changed cache the
    # same way.
    _existing_levels_checked(cache_root, final, tool)
    staging = staging_folder(final, base=cache_root)
    try:
        fill(staging)
    except BaseException:
        discard(staging)
        raise
    publish(staging, final)
