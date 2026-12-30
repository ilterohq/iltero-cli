"""Installing every pinned scanner into the cache, downloading only what is not there yet."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from iltero.assurance.scanners.pinned import NeededFile
from iltero.assurance.scanners.pinned.signed_program import PinnedSignedProgram
from iltero.assurance.scanners.pinned.trivy import TRIVY
from iltero.cloud import scanner_install
from iltero.cloud.download import Downloader
from iltero.cloud.scanner_install import DOWNLOADS_FOLDER, install_pinned_scanners
from tests.unit.assurance.scanners.pinned.fakes import HOST, PROGRAM, signed_program_archive, signed_program_release


class _Downloader(Downloader):
    """Serves each needed file from a folder of release files, and counts what it was asked for."""

    def __init__(self, releases: Path) -> None:
        super().__init__({})
        self.releases = releases
        self.fetched: list[str] = []

    def fetch(self, needed: NeededFile, downloads: Path) -> Path:
        self.fetched.append(needed.name)
        return Path(shutil.copy(self.releases / needed.name, downloads / needed.name))


@pytest.fixture
def downloader(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> _Downloader:
    releases = tmp_path / "releases"
    releases.mkdir()
    archive = signed_program_archive(releases / "trivy_0.76.2_Linux-64bit.tar.gz")
    monkeypatch.setattr(
        scanner_install,
        "PINNED_SCANNERS",
        {"trivy": PinnedSignedProgram("trivy", signed_program_release(archive), TRIVY)},
    )
    monkeypatch.setattr(scanner_install, "this_host", lambda: HOST)
    return _Downloader(releases)


@pytest.fixture
def cache(tmp_path: Path) -> Path:
    folder = tmp_path / "cache"
    folder.mkdir(mode=0o700)
    return folder


def test_every_pinned_scanner_is_downloaded_and_installed(downloader: _Downloader, cache: Path) -> None:
    (trivy,) = install_pinned_scanners(downloader, cache, ("trivy",))
    assert trivy.program.read_bytes() == PROGRAM
    assert downloader.fetched == ["trivy_0.76.2_Linux-64bit.tar.gz"]


def test_a_scanner_already_in_the_cache_is_checked_and_not_downloaded_again(
    downloader: _Downloader, cache: Path
) -> None:
    install_pinned_scanners(downloader, cache, ("trivy",))
    downloader.fetched.clear()
    (trivy,) = install_pinned_scanners(downloader, cache, ("trivy",))
    assert downloader.fetched == [] and trivy.program.read_bytes() == PROGRAM


def test_the_downloads_are_removed_when_the_install_ends(downloader: _Downloader, cache: Path) -> None:
    install_pinned_scanners(downloader, cache, ("trivy",))
    assert list((cache / DOWNLOADS_FOLDER).iterdir()) == []
