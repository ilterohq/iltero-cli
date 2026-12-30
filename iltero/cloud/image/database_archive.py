"""Downloading the vulnerability database archives a build run needs, before its stage starts.

The server names every vulnerability database the scans of a run use. Some scanners download theirs themselves, from a
container registry. For the others the CLI downloads an archive, which the scanner then imports. The CLI checks the
archive against the size and digest the server names.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Final

from iltero_schemas.models.image.served_databases import SCANNER_WORDS, ServedVulnerabilityDatabase

from iltero.assurance.image.vulnerability_databases.database_runs import DatabaseInputs
from iltero.cloud.download import Downloader
from iltero.cloud.network import scanner_network_settings
from iltero.core.exceptions import EvaluatorError

# The kinds of archive the CLI passes on. A scanner tells the kind of an archive by the end of its name.
ARCHIVE_ENDINGS: Final = (".tar.zst", ".tar.gz", ".tar.xz")


def fetch_database_archives(
    downloader: Downloader, served: Iterable[ServedVulnerabilityDatabase], downloads: Path
) -> dict[str, Path]:
    """Download into ``downloads`` the archive of each of ``served`` that is one, and return their paths by scanner.

    ``downloads`` is a private folder the caller removes, whatever happens. A database the server names by the digest
    of its manifest is in a container registry, so the scanner downloads it.
    """
    return {
        database.tool: downloader.fetch_database_archive(
            database.registry,
            name=_archive_name(database),
            sha256=database.digest.removeprefix("sha256:"),
            size_bytes=database.size_bytes,
            downloads=downloads,
        )
        for database in served
        if database.manifest_digest is None
    }


def database_inputs(
    environ: Mapping[str, str], served: Iterable[ServedVulnerabilityDatabase], tool: str, downloads: Path
) -> DatabaseInputs:
    """What ``tool`` needs to prepare its databases among ``served``: the archive, downloaded into ``downloads``, or
    the job's proxy and certificate settings when the scanner downloads them itself."""
    mine = [database for database in served if database.tool == tool]
    if any(database.manifest_digest is not None for database in mine):
        return DatabaseInputs(None, scanner_network_settings(environ))
    with Downloader(environ) as downloader:
        return DatabaseInputs(fetch_database_archives(downloader, mine, downloads).get(tool), {})


def _archive_name(database: ServedVulnerabilityDatabase) -> str:
    """The name the archive is kept under: the scanner's, and the ending of the archive's own name."""
    # The contract refuses an address with a query or a fragment, so its end is the end of the archive's name.
    ending = next((ending for ending in ARCHIVE_ENDINGS if database.registry.endswith(ending)), None)
    if ending is None:
        raise EvaluatorError(
            f"The address of {SCANNER_WORDS[database.tool]}'s vulnerability database does not end in one of "
            f"{', '.join(ARCHIVE_ENDINGS)}."
        )
    return f"{database.tool}-database{ending}"
