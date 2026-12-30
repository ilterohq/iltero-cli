"""Downloading the database archives a build run needs."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from iltero.cloud.download import Downloader
from iltero.cloud.image import database_archive
from iltero.cloud.image.database_archive import database_inputs, fetch_database_archives
from iltero.core.exceptions import EvaluatorError
from tests.unit.assurance.image.vulnerability_databases.samples import (
    ARCHIVE,
    ARCHIVE_URL,
    grype_database,
    trivy_database,
)
from tests.unit.cloud.conftest import raw_response


def _fetch(tmp_path: Path, *urls: str) -> tuple[dict[str, Path], list[str]]:
    asked: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        asked.append(str(request.url))
        return raw_response(200, ARCHIVE, {})

    served = [*(grype_database(url=url) for url in urls), trivy_database(), trivy_database("java_database")]
    with Downloader({}, mock=httpx.MockTransport(answer)) as downloader:
        return fetch_database_archives(downloader, served, tmp_path), asked


def test_only_a_database_that_is_an_archive_is_downloaded(tmp_path: Path) -> None:
    archives, asked = _fetch(tmp_path, ARCHIVE_URL)
    assert asked == [ARCHIVE_URL]
    assert archives == {"grype": tmp_path / "grype-database.tar.zst"}
    assert archives["grype"].read_bytes() == ARCHIVE


def test_no_request_is_made_when_no_archive_is_needed(tmp_path: Path) -> None:
    assert _fetch(tmp_path) == ({}, [])


def test_an_address_that_does_not_name_an_archive_is_refused_before_any_request(tmp_path: Path) -> None:
    with pytest.raises(EvaluatorError, match="does not end in one of .tar.zst, .tar.gz, .tar.xz"):
        _fetch(tmp_path, "https://grype.anchore.io/databases/v6/latest")


PROXY = {"HTTPS_PROXY": "http://proxy.example:3128"}


def test_a_scanner_that_downloads_its_own_databases_gets_the_proxy_settings_and_no_archive(tmp_path: Path) -> None:
    inputs = database_inputs(PROXY, [grype_database(), trivy_database()], "trivy", tmp_path)
    assert inputs.archive is None and dict(inputs.network_settings) == {"https_proxy": PROXY["HTTPS_PROXY"]}
    assert list(tmp_path.glob("*database*")) == []


def test_a_scanner_that_imports_an_archive_gets_it_and_no_network_settings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    given: list[object] = []

    def downloader(environ: object) -> Downloader:
        given.append(environ)
        return Downloader({}, mock=httpx.MockTransport(lambda request: raw_response(200, ARCHIVE, {})))

    monkeypatch.setattr(database_archive, "Downloader", downloader)
    inputs = database_inputs(PROXY, [grype_database(), trivy_database()], "grype", tmp_path)
    assert inputs.archive == tmp_path / "grype-database.tar.zst" and dict(inputs.network_settings) == {}
    assert given == [PROXY]
