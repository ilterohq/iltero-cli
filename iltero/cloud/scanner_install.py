"""Installing the pinned scanners into the cache: download what is missing, check it, and unpack it.

A setup step of the job runs this through ``iltero scanners install``, before the stage. It needs no token and never
talks to the server. A scanner already in the cache is checked against the pin and nothing is downloaded for it. The
downloads go to a private folder under the cache, which the CLI removes when the install ends.
"""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import Final

from iltero.assurance.scanners.pinned import PINNED_SCANNERS, InstalledScanner, this_host
from iltero.cloud.download import Downloader
from iltero.core.cache import discard, staging_folder

# The folder of the cache that holds the downloads while an install runs. Each install downloads into a new private
# folder in it, which the install removes when it ends.
DOWNLOADS_FOLDER: Final = "downloads"
# The name a download folder is created beside. The folder gets a unique name of its own.
_DOWNLOADS_NAME: Final = "files"


def install_pinned_scanners(
    downloader: Downloader, cache_dir: Path, tools: Iterable[str]
) -> tuple[InstalledScanner, ...]:
    """Install each of the pinned scanners ``tools`` into ``cache_dir`` with ``downloader``, and return each one as
    checked against the pin."""
    host = this_host()
    downloads = staging_folder(cache_dir / DOWNLOADS_FOLDER / _DOWNLOADS_NAME, base=cache_dir)
    installed: list[InstalledScanner] = []
    try:
        for tool in tools:
            scanner = PINNED_SCANNERS[tool]
            for needed in scanner.needed_files(host, cache_dir):
                downloader.fetch(needed, downloads)
            installed.append(scanner.install(host, downloads, cache_dir))
    finally:
        discard(downloads)
    return tuple(installed)
