"""Downloading the files a pinned scanner needs, each checked by its digest before it is kept.

Most are the public release files a scanner is installed from: a program's archive from its release page, or Python
packages (wheels) from a package index. The scanner pin names their digests. In a run the server opened, the CLI can
also download the vulnerability database archive the server names. The CLI applies these rules to every download:

- Every address must use HTTPS, name a host and carry no user name or password. That includes each address a
  redirect leads to. The CLI follows at most ``MAX_REDIRECTS`` redirects.
- The CLI never sends a credential, an ``Authorization`` header or a cookie.
- The CLI asks for files without compression and refuses a compressed answer, so the size limit counts the bytes
  it reads. It stops reading at the file's size limit.
- The CLI keeps a file only when its SHA-256 digest (a fingerprint of its bytes) is the expected one. It writes
  the file to a temporary name while it downloads. It renames the file only after that check, so a file under its
  final name is always whole and checked.
- A wheel is found on the package index's JSON page for its project, by its exact file name. The CLI refuses a link
  that leads to a file of another name.

A database archive has stricter rules. The CLI downloads it only from the host and port of the address the server
names, so it refuses a redirect to another one. The archive must have exactly the size the server names, which may not
be over ``MAX_DATABASE_ARCHIVE_BYTES``. The CLI also checks ``MAX_DATABASE_DOWNLOAD_SECONDS`` before each request,
after each part of the archive and at its end.

A download that fails, or cannot be written, stops with exit 4. A file that is not the expected one stops with exit 9.
"""

from __future__ import annotations

import hashlib
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from http.cookiejar import CookieJar, DefaultCookiePolicy
from pathlib import Path
from typing import Any, Final
from urllib.parse import unquote, urlparse

import httpx

from iltero.assurance.scanners.pinned import DirectLink, IndexPage, NeededFile
from iltero.cloud.network import (
    CONNECT_TIMEOUT_SECONDS,
    POOL_TIMEOUT_SECONDS,
    READ_TIMEOUT_SECONDS,
    SEND_TIMEOUT_SECONDS,
    proxy_for,
    tls_context,
)
from iltero.core.exceptions import EvaluatorError, IlteroError, IntegrityError, RecordNotSavedError
from iltero.core.fs import private_replacement
from iltero.core.net import redact_presigned_url
from iltero.core.strict_json import DuplicateKeyError, strict_loads
from iltero.version import __version__

# How many redirects the CLI follows for one download. Release pages and package indexes use one or two.
MAX_REDIRECTS: Final = 5
# The largest package index page the CLI reads. A project with many releases lists thousands of files.
MAX_INDEX_PAGE_BYTES: Final = 16 * 1024 * 1024
# The largest vulnerability database archive the CLI downloads, whatever size the server names. Grype's was about 250 MB
# in December 2026.
MAX_DATABASE_ARCHIVE_BYTES: Final = 2 * 1024 * 1024 * 1024
# How long the download of a database archive may take. The CLI checks it before each request, after each part of the
# archive that arrives and at its end. It does not interrupt a wait in between, such as a host slow to send its headers.
MAX_DATABASE_DOWNLOAD_SECONDS: Final = 15 * 60.0
# The media type of a package index page in its JSON form, version 1 (Python Enhancement Proposal 691).
INDEX_PAGE_MEDIA_TYPE: Final = "application/vnd.pypi.simple.v1+json"
_INDEX_API_MAJOR: Final = "1"
# A release file may be served with any media type.
_ANY_MEDIA_TYPE: Final = "*/*"
# The CLI asks for and accepts only uncompressed answers.
_IDENTITY: Final = "identity"
_OK: Final = 200
_REDIRECTS: Final = frozenset({301, 302, 303, 307, 308})
_HTTPS_PORT: Final = 443


class Downloader:
    """Downloads checked files over HTTPS, with one connection pool for each host it reaches.

    ``environ`` gives the proxy and certificate settings. ``mock`` replaces the network in tests.
    """

    def __init__(self, environ: Mapping[str, str], *, mock: httpx.BaseTransport | None = None) -> None:
        self._environ = environ
        self._tls = tls_context(environ)
        self._mock = mock
        self._clients: dict[str, httpx.Client] = {}

    def __enter__(self) -> Downloader:
        return self

    def __exit__(self, *_: object) -> None:
        for client in self._clients.values():
            client.close()
        self._clients.clear()

    def fetch(self, needed: NeededFile, downloads: Path) -> Path:
        """Download ``needed`` into the folder ``downloads`` under its own name, and return its path.

        The file is kept only when it holds at most ``needed.max_bytes`` and has the pinned digest.
        """
        _check_plain_name(needed.name)
        location = needed.location
        url = location.url if isinstance(location, DirectLink) else self._file_url(needed.name, location)
        target = downloads / needed.name
        with self._opened(url, accept=_ANY_MEDIA_TYPE) as (response, _):
            _keep(response, target, url, sha256=needed.sha256, cap=needed.max_bytes, expected="the pinned file")
        return target

    def fetch_database_archive(self, url: str, *, name: str, sha256: str, size_bytes: int, downloads: Path) -> Path:
        """Download the vulnerability database archive the server names into ``downloads`` as ``name``, and return its
        path.

        ``url``, ``sha256`` (hexadecimal) and ``size_bytes`` are what the server names. The archive is kept only when
        it has that size and digest.
        """
        _check_plain_name(name)
        _checked_host(url)
        shown = redact_presigned_url(url)
        if size_bytes > MAX_DATABASE_ARCHIVE_BYTES:
            raise EvaluatorError(
                f"The vulnerability database at {shown} has {size_bytes} bytes. The CLI downloads at most "
                f"{MAX_DATABASE_ARCHIVE_BYTES} bytes."
            )
        target = downloads / name
        deadline = time.monotonic() + MAX_DATABASE_DOWNLOAD_SECONDS
        with self._opened(url, accept=_ANY_MEDIA_TYPE, same_origin=True, deadline=deadline) as (response, _):
            _keep(
                response,
                target,
                url,
                sha256=sha256,
                cap=size_bytes,
                expected="the vulnerability database the server named",
                exact=True,
                deadline=deadline,
            )
        return target

    def _file_url(self, name: str, page: IndexPage) -> str:
        """The address the package index ``page`` gives for the file ``name``, found by its exact file name."""
        with self._opened(page.url, accept=INDEX_PAGE_MEDIA_TYPE) as (response, page_url):
            shown = redact_presigned_url(page_url)
            data = b"".join(_capped(response.iter_raw(), MAX_INDEX_PAGE_BYTES, shown, EvaluatorError))
        listed = [entry for entry in _index_files(data, shown) if entry.get("filename") == name]
        if not listed:
            raise EvaluatorError(f"The package index page {shown} does not list {name}.")
        if len(listed) > 1:
            raise EvaluatorError(f"The package index page {shown} lists {name} more than once.")
        link = listed[0].get("url")
        if not isinstance(link, str) or not link:
            raise EvaluatorError(f"The package index page {shown} gives no address for {name}.")
        url = _joined(page_url, link, shown)
        if unquote(urlparse(url).path.rsplit("/", 1)[-1]) != name:
            raise EvaluatorError(
                f"The package index page {shown} links {name} to a file of another name: {redact_presigned_url(url)}."
            )
        return url

    @contextmanager
    def _opened(
        self, url: str, *, accept: str, same_origin: bool = False, deadline: float | None = None
    ) -> Iterator[tuple[httpx.Response, str]]:
        """The accepted answer at ``url``, after following any redirects, and the address it came from. The caller
        reads its body inside the block, so a connection that fails while the body arrives is reported here too.

        With ``same_origin`` a redirect to another host or port is refused. ``deadline`` is a time of
        ``time.monotonic``, checked before each request.
        """
        first = url
        for _ in range(MAX_REDIRECTS + 1):
            host = _checked_host(url)
            shown = redact_presigned_url(url)
            if same_origin and _origin(url) != _origin(first):
                raise EvaluatorError(f"{redact_presigned_url(first)} redirects to another host or port, {shown}.")
            _check_deadline(deadline, shown)
            try:
                with self._client(host).stream("GET", url, headers={"Accept": accept}) as response:
                    if response.status_code in _REDIRECTS:
                        location = response.headers.get("Location")
                        if not location:
                            raise EvaluatorError(f"{shown} answered with a redirect that names no address.")
                        url = _joined(url, location, shown)
                        continue
                    _check_answer(response, shown, accept)
                    yield response, url
                    return
            except httpx.TimeoutException:
                raise EvaluatorError(f"{shown} did not answer in time.") from None
            except httpx.TransportError as exc:
                raise EvaluatorError(f"{shown} could not be reached ({type(exc).__name__}).") from None
            except httpx.InvalidURL:
                raise EvaluatorError(f"{shown} is not an address the CLI can request.") from None
        raise EvaluatorError(f"The download stopped after {MAX_REDIRECTS} redirects, at {redact_presigned_url(url)}.")

    def _client(self, host: str) -> httpx.Client:
        """The connection pool for ``host``, which goes through the proxy the settings name for that host."""
        client = self._clients.get(host)
        if client is None:
            client = httpx.Client(
                verify=self._tls,
                proxy=proxy_for(host, self._environ),
                trust_env=False,
                follow_redirects=False,
                timeout=httpx.Timeout(
                    connect=CONNECT_TIMEOUT_SECONDS,
                    write=SEND_TIMEOUT_SECONDS,
                    read=READ_TIMEOUT_SECONDS,
                    pool=POOL_TIMEOUT_SECONDS,
                ),
                headers={"User-Agent": f"iltero/{__version__}", "Accept-Encoding": _IDENTITY},
                transport=self._mock,
                # No cookie is kept or sent back, so no request carries anything a server handed out.
                cookies=CookieJar(policy=DefaultCookiePolicy(allowed_domains=[])),
            )
            self._clients[host] = client
        return client


def _joined(base: str, link: str, shown: str) -> str:
    """The address ``link`` names, read against the address ``base``, which a message shows as ``shown``."""
    try:
        return str(httpx.URL(base).join(link))
    except httpx.InvalidURL:
        raise EvaluatorError(f"{shown} links to something that is not an address.") from None


def _checked_host(url: str) -> str:
    """The host ``url`` names, once it is known to use HTTPS, name a host and carry no user name or password."""
    try:
        address = urlparse(url)
        address.port  # noqa: B018 - reading the port refuses one that is not a number from 0 to 65535
    except ValueError:
        raise EvaluatorError("A download address names an invalid host or port.") from None
    if address.scheme != "https" or not address.hostname or address.username is not None or address.password:
        raise EvaluatorError(
            f"The download address {redact_presigned_url(url)} does not use HTTPS, names no host, or carries a user "
            "name or password."
        )
    return address.hostname.lower()


def _origin(url: str) -> tuple[str, int]:
    """The host and port of ``url``, an address :func:`_checked_host` accepted. An internationalized host name is
    compared in its encoded form, whichever way ``url`` spells it."""
    try:
        address = httpx.URL(url)
    except httpx.InvalidURL:
        raise EvaluatorError(f"{redact_presigned_url(url)} is not an address the CLI can request.") from None
    return address.raw_host.decode("ascii").lower(), _HTTPS_PORT if address.port is None else address.port


def _check_plain_name(name: str) -> None:
    if Path(name).name != name or name in {"", ".", ".."}:
        raise EvaluatorError(f"{name!r} is not a plain file name.")


def _check_deadline(deadline: float | None, shown: str) -> None:
    if deadline is not None and time.monotonic() > deadline:
        raise EvaluatorError(
            f"The download from {shown} took longer than {MAX_DATABASE_DOWNLOAD_SECONDS / 60:.0f} minutes."
        )


def _keep(
    response: httpx.Response,
    target: Path,
    url: str,
    *,
    sha256: str,
    cap: int,
    expected: str,
    exact: bool = False,
    deadline: float | None = None,
) -> None:
    """Write the body of ``response`` to ``target`` as it arrives. The file is kept only when it holds at most ``cap``
    bytes, or exactly that many with ``exact``, and has the digest ``sha256``.

    ``url`` is the address the download started from, and ``expected`` says what the file should be. A message names
    both.
    """
    shown = redact_presigned_url(url)
    digest = hashlib.sha256()
    written = 0
    try:
        with private_replacement(target, durable=False) as handle:
            for chunk in _capped(response.iter_raw(), cap, shown, IntegrityError):
                _check_deadline(deadline, shown)
                digest.update(chunk)
                written += handle.write(chunk)
            _check_deadline(deadline, shown)
            if digest.hexdigest() != sha256 or (exact and written != cap):
                raise IntegrityError(
                    f"{target.name}, downloaded from {shown}, is not {expected}. It has {written} "
                    f"bytes and the digest sha256:{digest.hexdigest()}."
                )
    except RecordNotSavedError as exc:
        raise EvaluatorError(f"The CLI could not keep the download: {exc.message}") from None


def _check_answer(response: httpx.Response, shown: str, accept: str) -> None:
    """Refuse an answer other than a whole, uncompressed file of the media type asked for."""
    if response.status_code != _OK:
        raise EvaluatorError(f"{shown} answered with status {response.status_code}.")
    if response.headers.get("Content-Encoding", _IDENTITY).strip().lower() != _IDENTITY:
        raise EvaluatorError(f"{shown} compressed its answer, which the CLI did not ask for.")
    media_type = response.headers.get("Content-Type", "").split(";")[0].strip().lower()
    if accept != _ANY_MEDIA_TYPE and media_type != accept:
        raise EvaluatorError(f"{shown} answered with {media_type or 'no media type'}, not {accept}.")


def _capped(chunks: Iterator[bytes], cap: int, shown: str, too_large: Callable[[str], IlteroError]) -> Iterator[bytes]:
    total = 0
    for chunk in chunks:
        total += len(chunk)
        if total > cap:
            raise too_large(f"{shown} is larger than {cap} bytes.")
        yield chunk


def _index_files(data: bytes, shown: str) -> list[dict[str, Any]]:
    """The file entries of a package index page in its JSON form, version 1."""
    try:
        document = strict_loads(data)
    except (DuplicateKeyError, UnicodeDecodeError, ValueError, RecursionError):
        raise EvaluatorError(f"The package index page {shown} is not valid JSON, or repeats a key.") from None
    meta = document.get("meta") if isinstance(document, dict) else None
    version = meta.get("api-version") if isinstance(meta, dict) else None
    if not isinstance(version, str) or version.split(".")[0] != _INDEX_API_MAJOR:
        raise EvaluatorError(
            f"The package index page {shown} does not use version {_INDEX_API_MAJOR} of the package index JSON format."
        )
    files = document.get("files")
    if not isinstance(files, list):
        raise EvaluatorError(f"The package index page {shown} has no list of files.")
    return [entry for entry in files if isinstance(entry, dict)]
