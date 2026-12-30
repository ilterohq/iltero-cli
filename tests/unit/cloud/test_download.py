"""The download client: every rule for downloading a pinned scanner's files, each with a named test, over a fake
network that records what it is sent."""

from __future__ import annotations

import gzip
import hashlib
import itertools
import json
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from typing import Any, Final

import httpx
import pytest

import iltero.cloud.download as download_module
from iltero.assurance.scanners.pinned import DirectLink, IndexPage, NeededFile
from iltero.cloud.download import (
    INDEX_PAGE_MEDIA_TYPE,
    MAX_DATABASE_ARCHIVE_BYTES,
    MAX_DATABASE_DOWNLOAD_SECONDS,
    MAX_INDEX_PAGE_BYTES,
    MAX_REDIRECTS,
    Downloader,
)
from iltero.core.exceptions import EvaluatorError, IntegrityError
from tests.unit.cloud.conftest import raw_response

CONTENT: Final = b"the pinned release file"
SHA256: Final = hashlib.sha256(CONTENT).hexdigest()
RELEASE_URL: Final = "https://releases.example.test/v1.0.0/tool.tar.gz"
INDEX_URL: Final = "https://index.example.test/simple/tool/"
WHEEL: Final = "tool-1.0.0-py3-none-any.whl"
WHEEL_URL: Final = f"https://files.example.test/packages/ab/{WHEEL}"
ARCHIVE: Final = "database.tar.zst"
DATABASE_URL: Final = "https://databases.example.test/v6/database_2026-12-27.tar.zst"

Answers = Mapping[str, Callable[[httpx.Request], httpx.Response]]


class FakeNetwork:
    """Answers each address it knows, and records every request it is sent."""

    def __init__(self, answers: Answers) -> None:
        self.answers = answers
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        address = str(request.url.copy_with(fragment=None))
        if address not in self.answers:
            return httpx.Response(404)
        return self.answers[address](request)

    def fetch(self, needed: NeededFile, downloads: Path) -> Path:
        with Downloader({}, mock=httpx.MockTransport(self)) as downloader:
            return downloader.fetch(needed, downloads)

    def fetch_database(
        self, downloads: Path, *, url: str = DATABASE_URL, sha256: str = SHA256, size_bytes: int = len(CONTENT)
    ) -> Path:
        with Downloader({}, mock=httpx.MockTransport(self)) as downloader:
            return downloader.fetch_database_archive(
                url, name=ARCHIVE, sha256=sha256, size_bytes=size_bytes, downloads=downloads
            )


def file_answer(content: bytes = CONTENT, **headers: str) -> Callable[[httpx.Request], httpx.Response]:
    return lambda _: raw_response(200, content, dict(headers))


def redirect_to(location: str, status: int = 302) -> Callable[[httpx.Request], httpx.Response]:
    return lambda _: httpx.Response(status, headers={"Location": location})


def index_answer(
    files: list[dict[str, Any]], *, version: str = "1.1", media_type: str = INDEX_PAGE_MEDIA_TYPE
) -> Callable[[httpx.Request], httpx.Response]:
    page = {"meta": {"api-version": version}, "name": "tool", "files": files}
    return lambda _: raw_response(200, json.dumps(page).encode(), {"Content-Type": media_type})


def direct(url: str = RELEASE_URL, *, sha256: str = SHA256, max_bytes: int = 1024) -> NeededFile:
    return NeededFile(name="tool.tar.gz", sha256=sha256, max_bytes=max_bytes, location=DirectLink(url))


def on_index(*, name: str = WHEEL) -> NeededFile:
    return NeededFile(name=name, sha256=SHA256, max_bytes=1024, location=IndexPage(INDEX_URL))


@pytest.fixture
def downloads(tmp_path: Path) -> Path:
    """An empty folder to download into."""
    folder = tmp_path / "downloads"
    folder.mkdir()
    return folder


class TestDirectLinks:
    def test_a_file_with_the_pinned_digest_is_kept_under_its_own_name(self, downloads: Path) -> None:
        path = FakeNetwork({RELEASE_URL: file_answer()}).fetch(direct(), downloads)
        assert path == downloads / "tool.tar.gz"
        assert path.read_bytes() == CONTENT

    def test_no_credential_is_sent_and_no_compression_is_asked_for(self, downloads: Path) -> None:
        network = FakeNetwork({RELEASE_URL: file_answer()})
        network.fetch(direct(), downloads)
        (request,) = network.requests
        assert "Authorization" not in request.headers
        assert "Cookie" not in request.headers
        assert request.headers["Accept-Encoding"] == "identity"

    def test_a_file_with_another_digest_is_an_integrity_failure_and_is_not_kept(self, downloads: Path) -> None:
        with pytest.raises(IntegrityError, match="is not the pinned file"):
            FakeNetwork({RELEASE_URL: file_answer(b"another file")}).fetch(direct(), downloads)
        assert list(downloads.iterdir()) == []

    def test_a_file_larger_than_its_limit_is_an_integrity_failure_and_is_not_kept(self, downloads: Path) -> None:
        with pytest.raises(IntegrityError, match="larger than 4 bytes"):
            FakeNetwork({RELEASE_URL: file_answer()}).fetch(direct(max_bytes=4), downloads)
        assert list(downloads.iterdir()) == []

    @pytest.mark.parametrize(
        "url",
        ["http://releases.example.test/tool.tar.gz", "https://user:secret@releases.example.test/tool.tar.gz"],
        ids=["plain HTTP", "a user name and password"],
    )
    def test_an_address_without_https_or_with_a_password_is_refused_before_any_request(
        self, url: str, downloads: Path
    ) -> None:
        network = FakeNetwork({})
        with pytest.raises(EvaluatorError, match="does not use HTTPS"):
            network.fetch(direct(url), downloads)
        assert network.requests == []

    def test_a_status_other_than_success_fails_the_download(self, downloads: Path) -> None:
        with pytest.raises(EvaluatorError, match="status 404"):
            FakeNetwork({}).fetch(direct(), downloads)

    def test_a_compressed_answer_is_refused(self, downloads: Path) -> None:
        answer = file_answer(gzip.compress(CONTENT), **{"Content-Encoding": "gzip"})
        with pytest.raises(EvaluatorError, match="compressed"):
            FakeNetwork({RELEASE_URL: answer}).fetch(direct(), downloads)

    @pytest.mark.parametrize(
        ("error", "message"),
        [(httpx.ConnectError("refused"), "could not be reached"), (httpx.ReadTimeout("slow"), "in time")],
        ids=["connection failure", "time limit"],
    )
    def test_a_network_failure_fails_the_download(self, error: Exception, message: str, downloads: Path) -> None:
        def fail(_: httpx.Request) -> httpx.Response:
            raise error

        with pytest.raises(EvaluatorError, match=message):
            FakeNetwork({RELEASE_URL: fail}).fetch(direct(), downloads)

    @pytest.mark.parametrize("name", ["../tool.tar.gz", "sub/tool.tar.gz", ".."])
    def test_a_file_name_that_is_not_plain_is_refused_before_any_request(self, name: str, downloads: Path) -> None:
        network = FakeNetwork({RELEASE_URL: file_answer()})
        needed = NeededFile(name=name, sha256=SHA256, max_bytes=1024, location=DirectLink(RELEASE_URL))
        with pytest.raises(EvaluatorError, match="not a plain file name"):
            network.fetch(needed, downloads)
        assert network.requests == []


class TestRedirects:
    @pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
    def test_a_redirect_to_another_https_host_is_followed(self, status: int, downloads: Path) -> None:
        mirror = "https://objects.example.test/tool.tar.gz"
        network = FakeNetwork({RELEASE_URL: redirect_to(mirror, status), mirror: file_answer()})
        assert network.fetch(direct(), downloads).read_bytes() == CONTENT
        assert [str(request.url) for request in network.requests] == [RELEASE_URL, mirror]

    def test_a_redirect_to_plain_http_is_refused_without_following_it(self, downloads: Path) -> None:
        network = FakeNetwork({RELEASE_URL: redirect_to("http://objects.example.test/tool.tar.gz")})
        with pytest.raises(EvaluatorError, match="does not use HTTPS"):
            network.fetch(direct(), downloads)
        assert len(network.requests) == 1

    def test_a_relative_redirect_stays_on_the_same_host(self, downloads: Path) -> None:
        moved = "https://releases.example.test/moved/tool.tar.gz"
        network = FakeNetwork({RELEASE_URL: redirect_to("/moved/tool.tar.gz"), moved: file_answer()})
        assert network.fetch(direct(), downloads).read_bytes() == CONTENT

    def test_the_cli_stops_after_the_last_redirect_it_follows(self, downloads: Path) -> None:
        hops = [f"https://releases.example.test/hop/{number}" for number in range(MAX_REDIRECTS + 1)]
        network = FakeNetwork(
            {RELEASE_URL: redirect_to(hops[0])} | dict(zip(hops[:-1], map(redirect_to, hops[1:]), strict=True))
        )
        with pytest.raises(EvaluatorError, match=f"after {MAX_REDIRECTS} redirects"):
            network.fetch(direct(), downloads)
        assert len(network.requests) == MAX_REDIRECTS + 1

    def test_a_redirect_that_names_no_address_fails_the_download(self, downloads: Path) -> None:
        with pytest.raises(EvaluatorError, match="names no address"):
            FakeNetwork({RELEASE_URL: lambda _: httpx.Response(302)}).fetch(direct(), downloads)

    @pytest.mark.parametrize("location", ["https://objects.example.test:99999/tool.tar.gz", "https://[::1/tool.tar.gz"])
    def test_a_redirect_to_an_invalid_address_fails_the_download(self, location: str, downloads: Path) -> None:
        with pytest.raises(EvaluatorError):
            FakeNetwork({RELEASE_URL: redirect_to(location)}).fetch(direct(), downloads)

    def test_a_cookie_a_host_sets_is_never_sent_back(self, downloads: Path) -> None:
        moved = "https://releases.example.test/moved/tool.tar.gz"
        network = FakeNetwork(
            {
                RELEASE_URL: lambda _: httpx.Response(302, headers={"Location": moved, "Set-Cookie": "session=abc"}),
                moved: file_answer(),
            }
        )
        network.fetch(direct(), downloads)
        assert ["Cookie" in request.headers for request in network.requests] == [False, False]

    def test_each_host_gets_the_proxy_the_settings_name_for_it(
        self, downloads: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        asked: list[str] = []

        def proxy_for(host: str, environ: Mapping[str, str]) -> None:
            asked.append(host)

        monkeypatch.setattr(download_module, "proxy_for", proxy_for)
        mirror = "https://objects.example.test/tool.tar.gz"
        FakeNetwork({RELEASE_URL: redirect_to(mirror), mirror: file_answer()}).fetch(direct(), downloads)
        assert asked == ["releases.example.test", "objects.example.test"]

    @pytest.mark.parametrize("spaces", [" {}", "{} "])
    def test_a_connection_can_be_prepared_for_a_proxy_with_spaces_around_it(self, spaces: str) -> None:
        proxy = spaces.format("http://user:not-a-real-password@proxy.example:3128")
        with Downloader({"HTTPS_PROXY": proxy}) as downloader:
            # Nothing is sent: a connection is opened only by the first request.
            assert not downloader._client("releases.example.test").is_closed


class TestPackageIndex:
    def test_a_wheel_is_found_by_its_exact_name_and_downloaded(self, downloads: Path) -> None:
        files = [
            {"filename": "tool-1.0.0.tar.gz", "url": "https://files.example.test/packages/cd/tool-1.0.0.tar.gz"},
            {"filename": WHEEL, "url": WHEEL_URL},
        ]
        network = FakeNetwork({INDEX_URL: index_answer(files), WHEEL_URL: file_answer()})
        assert network.fetch(on_index(), downloads).read_bytes() == CONTENT
        assert network.requests[0].headers["Accept"] == INDEX_PAGE_MEDIA_TYPE
        assert str(network.requests[1].url) == WHEEL_URL

    def test_a_relative_link_is_read_against_the_page_s_address_after_its_redirects(self, downloads: Path) -> None:
        moved = "https://index.example.test/simple/moved-tool/"
        wheel_url = f"https://index.example.test/simple/moved-tool/files/{WHEEL}"
        network = FakeNetwork(
            {
                INDEX_URL: redirect_to(moved, 301),
                moved: index_answer([{"filename": WHEEL, "url": f"files/{WHEEL}#sha256={SHA256}"}]),
                wheel_url: file_answer(),
            }
        )
        assert network.fetch(on_index(), downloads).read_bytes() == CONTENT

    def test_a_wheel_the_page_does_not_list_is_not_downloaded(self, downloads: Path) -> None:
        listed = [{"filename": "tool-1.0.1-py3-none-any.whl", "url": WHEEL_URL}]
        with pytest.raises(EvaluatorError, match=f"does not list {WHEEL}"):
            FakeNetwork({INDEX_URL: index_answer(listed)}).fetch(on_index(), downloads)

    def test_a_wheel_the_page_lists_twice_is_not_downloaded(self, downloads: Path) -> None:
        listed = [{"filename": WHEEL, "url": WHEEL_URL}] * 2
        with pytest.raises(EvaluatorError, match="more than once"):
            FakeNetwork({INDEX_URL: index_answer(listed)}).fetch(on_index(), downloads)

    def test_a_link_to_a_file_of_another_name_is_refused(self, downloads: Path) -> None:
        listed = [{"filename": WHEEL, "url": "https://files.example.test/packages/ab/other.whl"}]
        network = FakeNetwork({INDEX_URL: index_answer(listed)})
        with pytest.raises(EvaluatorError, match="a file of another name"):
            network.fetch(on_index(), downloads)
        assert len(network.requests) == 1

    @pytest.mark.parametrize(
        "link",
        [
            f"http://files.example.test/packages/ab/{WHEEL}",
            f"https://user:secret@files.example.test/packages/ab/{WHEEL}",
        ],
        ids=["plain HTTP", "a user name and password"],
    )
    def test_a_link_without_https_or_with_a_password_is_refused_before_it_is_requested(
        self, link: str, downloads: Path
    ) -> None:
        network = FakeNetwork({INDEX_URL: index_answer([{"filename": WHEEL, "url": link}])})
        with pytest.raises(EvaluatorError, match="does not use HTTPS"):
            network.fetch(on_index(), downloads)
        assert len(network.requests) == 1

    def test_a_download_that_cannot_be_written_fails_with_exit_four(self, downloads: Path) -> None:
        network = FakeNetwork({RELEASE_URL: file_answer()})
        with pytest.raises(EvaluatorError, match="could not keep the download"):
            network.fetch(direct(), downloads / "missing")

    def test_a_listed_wheel_with_no_address_is_refused(self, downloads: Path) -> None:
        with pytest.raises(EvaluatorError, match="gives no address"):
            FakeNetwork({INDEX_URL: index_answer([{"filename": WHEEL}])}).fetch(on_index(), downloads)

    def test_a_page_in_another_media_type_is_refused(self, downloads: Path) -> None:
        answer = index_answer([{"filename": WHEEL, "url": WHEEL_URL}], media_type="text/html")
        with pytest.raises(EvaluatorError, match="not application/vnd.pypi.simple.v1"):
            FakeNetwork({INDEX_URL: answer}).fetch(on_index(), downloads)

    def test_a_page_of_another_major_version_is_refused(self, downloads: Path) -> None:
        answer = index_answer([{"filename": WHEEL, "url": WHEEL_URL}], version="2.0")
        with pytest.raises(EvaluatorError, match="version 1 of the package index JSON format"):
            FakeNetwork({INDEX_URL: answer}).fetch(on_index(), downloads)

    @pytest.mark.parametrize(
        "content",
        [b"{not json", b'{"meta": {"api-version": "1.0"}, "meta": {}, "files": []}'],
        ids=["broken", "repeated key"],
    )
    def test_a_page_that_is_not_strict_json_is_refused(self, content: bytes, downloads: Path) -> None:
        answer = file_answer(content, **{"Content-Type": INDEX_PAGE_MEDIA_TYPE})
        with pytest.raises(EvaluatorError, match="not valid JSON, or repeats a key"):
            FakeNetwork({INDEX_URL: answer}).fetch(on_index(), downloads)

    def test_a_page_larger_than_its_limit_fails_the_download(self, downloads: Path) -> None:
        answer = file_answer(b" " * (MAX_INDEX_PAGE_BYTES + 1), **{"Content-Type": INDEX_PAGE_MEDIA_TYPE})
        with pytest.raises(EvaluatorError, match="larger than"):
            FakeNetwork({INDEX_URL: answer}).fetch(on_index(), downloads)


class TestDatabaseArchives:
    def test_an_archive_with_the_named_size_and_digest_is_kept(self, downloads: Path) -> None:
        path = FakeNetwork({DATABASE_URL: file_answer()}).fetch_database(downloads)
        assert path == downloads / ARCHIVE
        assert path.read_bytes() == CONTENT

    def test_an_archive_with_another_digest_is_an_integrity_failure_and_leaves_nothing(self, downloads: Path) -> None:
        with pytest.raises(IntegrityError, match="is not the vulnerability database the server named"):
            FakeNetwork({DATABASE_URL: file_answer(b"X" * len(CONTENT))}).fetch_database(downloads)
        assert list(downloads.iterdir()) == []

    def test_an_archive_over_the_named_size_is_an_integrity_failure_and_leaves_nothing(self, downloads: Path) -> None:
        with pytest.raises(IntegrityError, match="larger than 4 bytes"):
            FakeNetwork({DATABASE_URL: file_answer()}).fetch_database(downloads, size_bytes=4)
        assert list(downloads.iterdir()) == []

    def test_an_archive_under_the_named_size_is_an_integrity_failure_even_with_its_digest(
        self, downloads: Path
    ) -> None:
        with pytest.raises(IntegrityError, match="is not the vulnerability database the server named"):
            FakeNetwork({DATABASE_URL: file_answer()}).fetch_database(downloads, size_bytes=len(CONTENT) + 1)
        assert list(downloads.iterdir()) == []

    def test_a_named_size_over_the_cli_s_limit_is_refused_before_any_request(self, downloads: Path) -> None:
        network = FakeNetwork({DATABASE_URL: file_answer()})
        with pytest.raises(EvaluatorError, match="The CLI downloads at most"):
            network.fetch_database(downloads, size_bytes=MAX_DATABASE_ARCHIVE_BYTES + 1)
        assert network.requests == []

    @pytest.mark.parametrize(
        "location",
        ["https://other.example.test/database.tar.zst", "https://databases.example.test:8443/database.tar.zst"],
        ids=["another host", "another port"],
    )
    def test_a_redirect_to_another_host_or_port_is_refused_without_following_it(
        self, location: str, downloads: Path
    ) -> None:
        network = FakeNetwork({DATABASE_URL: redirect_to(location), location: file_answer()})
        with pytest.raises(EvaluatorError, match="redirects to another host or port"):
            network.fetch_database(downloads)
        assert len(network.requests) == 1

    @pytest.mark.parametrize(
        "moved",
        [
            "https://databases.example.test/moved.tar.zst",
            "https://databases.example.test:443/moved.tar.zst",
            "https://DATABASES.example.test/moved.tar.zst",
        ],
        ids=["no port", "the default port", "capital letters"],
    )
    def test_a_redirect_on_the_same_host_and_port_is_followed(self, moved: str, downloads: Path) -> None:
        network = FakeNetwork(
            {DATABASE_URL: redirect_to(moved), "https://databases.example.test/moved.tar.zst": file_answer()}
        )
        assert network.fetch_database(downloads).read_bytes() == CONTENT

    def test_an_address_without_https_is_refused_before_any_request(self, downloads: Path) -> None:
        network = FakeNetwork({})
        with pytest.raises(EvaluatorError, match="does not use HTTPS"):
            network.fetch_database(downloads, url="http://databases.example.test/database.tar.zst")
        assert network.requests == []

    def test_a_download_that_takes_too_long_stops_and_leaves_nothing(
        self, downloads: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The clock moves on by half the limit each time it is read, so the limit passes while the body arrives.
        times = itertools.count(step=MAX_DATABASE_DOWNLOAD_SECONDS / 2)
        monkeypatch.setattr(download_module.time, "monotonic", lambda: next(times))

        class Slow(httpx.SyncByteStream):
            def __iter__(self) -> Iterator[bytes]:
                yield from (CONTENT[i : i + 1] for i in range(len(CONTENT)))

        network = FakeNetwork({DATABASE_URL: lambda _: httpx.Response(200, stream=Slow())})
        with pytest.raises(EvaluatorError, match="took longer than 15 minutes"):
            network.fetch_database(downloads)
        assert len(network.requests) == 1
        assert list(downloads.iterdir()) == []

    def test_a_connection_that_fails_while_the_archive_arrives_leaves_nothing(self, downloads: Path) -> None:
        class Broken(httpx.SyncByteStream):
            def __iter__(self) -> Iterator[bytes]:
                yield CONTENT[:5]
                raise httpx.ReadError("cut")

        network = FakeNetwork({DATABASE_URL: lambda _: httpx.Response(200, stream=Broken())})
        with pytest.raises(EvaluatorError, match="could not be reached"):
            network.fetch_database(downloads)
        assert list(downloads.iterdir()) == []

    @pytest.mark.parametrize("url", ["https://databases.example.test:99999/database", "https://[::1/database"])
    def test_an_invalid_address_is_refused_with_a_clear_message(self, url: str, downloads: Path) -> None:
        with pytest.raises(EvaluatorError, match="names an invalid host or port"):
            FakeNetwork({}).fetch_database(downloads, url=url)

    def test_a_redirect_to_plain_http_is_refused_without_following_it(self, downloads: Path) -> None:
        network = FakeNetwork({DATABASE_URL: redirect_to("http://databases.example.test/moved.tar.zst")})
        with pytest.raises(EvaluatorError, match="does not use HTTPS"):
            network.fetch_database(downloads)
        assert len(network.requests) == 1

    def test_a_relative_redirect_on_an_internationalized_host_is_followed(self, downloads: Path) -> None:
        network = FakeNetwork(
            {
                "https://xn--bcher-kva.example/a": redirect_to("/b"),
                "https://xn--bcher-kva.example/b": file_answer(),
                "https://b\u00fccher.example/a": redirect_to("/b"),
                "https://b\u00fccher.example/b": file_answer(),
            }
        )
        assert network.fetch_database(downloads, url="https://b\u00fccher.example/a").read_bytes() == CONTENT

    def test_the_time_limit_counts_from_the_first_request_across_redirects(
        self, downloads: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        clock = [0.0]
        monkeypatch.setattr(download_module.time, "monotonic", lambda: clock[0])

        def slow_redirect(_: httpx.Request) -> httpx.Response:
            clock[0] += MAX_DATABASE_DOWNLOAD_SECONDS + 1
            return httpx.Response(302, headers={"Location": "/moved.tar.zst"})

        network = FakeNetwork({DATABASE_URL: slow_redirect})
        with pytest.raises(EvaluatorError, match="took longer than"):
            network.fetch_database(downloads)
        assert len(network.requests) == 1

    def test_an_archive_that_ends_after_the_time_limit_is_not_kept(
        self, downloads: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        clock = [0.0]
        monkeypatch.setattr(download_module.time, "monotonic", lambda: clock[0])

        class LateEnd(httpx.SyncByteStream):
            def __iter__(self) -> Iterator[bytes]:
                yield CONTENT
                clock[0] += MAX_DATABASE_DOWNLOAD_SECONDS + 1

        network = FakeNetwork({DATABASE_URL: lambda _: httpx.Response(200, stream=LateEnd())})
        with pytest.raises(EvaluatorError, match="took longer than"):
            network.fetch_database(downloads)
        assert list(downloads.iterdir()) == []

    def test_an_archive_is_written_as_it_arrives_and_gets_its_name_only_at_the_end(self, downloads: Path) -> None:
        # Larger than the file's write buffer, so the first part is on disk before the second one arrives.
        part = b"x" * (1024 * 1024)
        seen: list[tuple[str, int]] = []

        class InTwoParts(httpx.SyncByteStream):
            def __iter__(self) -> Iterator[bytes]:
                yield part
                seen.extend((path.name, path.stat().st_size) for path in downloads.iterdir())
                yield part

        network = FakeNetwork({DATABASE_URL: lambda _: httpx.Response(200, stream=InTwoParts())})
        sha256 = hashlib.sha256(part * 2).hexdigest()
        path = network.fetch_database(downloads, sha256=sha256, size_bytes=2 * len(part))
        ((name, size),) = seen
        assert name != ARCHIVE and size == len(part)
        assert list(downloads.iterdir()) == [path]
