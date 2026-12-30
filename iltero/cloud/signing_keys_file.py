"""Downloading the signing keys file a server publishes: the public keys that may sign what that server serves.

The request carries no token and no cookie. It goes over a connection of its own, which is closed afterwards. The file
is read by the CLI's one reader of a signing keys file, so a file with a development key is refused.
"""

from __future__ import annotations

import time
from collections.abc import Mapping
from http import HTTPStatus
from typing import Any, Final

from iltero_schemas.trust import MAX_SIGNING_KEYS_FILE_BYTES, SigningKeysFile, SigningKeysFileError

from iltero.assurance.bundle import signing_keys
from iltero.assurance.bundle.signing_keys import DownloadedSigningKeys, SigningKeysSource
from iltero.cloud.credentials import NoCredential
from iltero.cloud.file_answers import FileAnswer
from iltero.cloud.route import Route
from iltero.cloud.transport import SERVER, Transport, linked_server_url, shown_address
from iltero.cloud.transport_errors import ServerDefectError
from iltero.config.schema import PlatformConfig
from iltero.core.console import print_note
from iltero.core.settings import IlteroSettings

_REFUSED_REQUEST: Final = "refused the request (status {status})."
_BUSY: Final = "is too busy to answer (status {status}). Try again later."
_NOT_PUBLISHED: Final = "publishes no signing keys file (status {status}). Trying again will not help."

GET_SIGNING_KEYS: Final[Route[Any, FileAnswer, NoCredential, Any]] = Route(
    name="get_signing_keys",
    purpose="downloading the signing keys file",
    peer=SERVER,
    method="GET",
    path="signing/keys",
    credential=NoCredential,
    query=None,
    request=None,
    answer=FileAnswer,
    success=HTTPStatus.OK,
    statuses=frozenset(
        {
            HTTPStatus.OK,
            HTTPStatus.UNAUTHORIZED,
            HTTPStatus.FORBIDDEN,
            HTTPStatus.NOT_FOUND,
            HTTPStatus.TOO_MANY_REQUESTS,
            HTTPStatus.SERVICE_UNAVAILABLE,
        }
    ),
    answer_cap=MAX_SIGNING_KEYS_FILE_BYTES,
    idempotent=True,
    body_is_file=False,
    other_answers={},
    request_cap=None,
    headers={"Cache-Control": "no-cache"},
    status_errors={
        HTTPStatus.UNAUTHORIZED: _REFUSED_REQUEST.format(status=HTTPStatus.UNAUTHORIZED),
        HTTPStatus.FORBIDDEN: _REFUSED_REQUEST.format(status=HTTPStatus.FORBIDDEN),
        HTTPStatus.NOT_FOUND: _NOT_PUBLISHED.format(status=HTTPStatus.NOT_FOUND),
        HTTPStatus.TOO_MANY_REQUESTS: _BUSY.format(status=HTTPStatus.TOO_MANY_REQUESTS),
        HTTPStatus.SERVICE_UNAVAILABLE: _BUSY.format(status=HTTPStatus.SERVICE_UNAVAILABLE),
    },
)


def download_signing_keys_file(transport: Transport, api_url: str) -> DownloadedSigningKeys:
    """The signing keys file of the server at ``api_url``, which ``transport`` is open for: the bytes it sent and what
    they hold."""
    data = transport.answered(GET_SIGNING_KEYS, NoCredential()).file
    if data is None:
        raise AssertionError("unreachable: the route's one success answer is a file")
    try:
        file = signing_keys.read_given_file(data)
    except SigningKeysFileError as exc:
        raise ServerDefectError(
            f"While {GET_SIGNING_KEYS.purpose}, {SERVER}'s answer is not a signing keys file this CLI accepts: {exc}"
        ) from exc
    return DownloadedSigningKeys(data, file, shown_address(api_url))


def fetch_from_linked_server(link: PlatformConfig, environ: Mapping[str, str]) -> DownloadedSigningKeys:
    """Download the signing keys file of the server the project is linked to, which ``ILTERO_API_URL`` must name."""
    return fetch_signing_keys_file(linked_server_url(IlteroSettings().api_url, link), environ)


def fetch_signing_keys_file(api_url: str, environ: Mapping[str, str]) -> DownloadedSigningKeys:
    """Download the signing keys file of the server at ``api_url`` over a connection of its own."""
    with Transport(api_url, environ, sleep=time.sleep) as transport:
        return download_signing_keys_file(transport, api_url)


def download_into(source: SigningKeysSource, api_url: str, environ: Mapping[str, str]) -> None:
    """Download the file for ``source``, keep it in memory only, and say on standard error which file it is."""
    downloaded = fetch_signing_keys_file(api_url, environ)
    source.take_download(downloaded)
    file = downloaded.file
    print_note(
        f"Downloaded the signing keys file of the server {file.server} from {downloaded.address}. It names "
        f"{file.operator} as its operator and has the digest {file.file_digest}."
    )


def signing_keys_for_a_statement(
    source: SigningKeysSource, link: PlatformConfig, environ: Mapping[str, str], now: str
) -> SigningKeysFile:
    """The file ``image statement`` checks with at ``now``: the given one, or else a downloaded one, which ``source``
    then holds. A given file inside the git repository is refused, as for a run. A file that has expired is an input
    error."""
    signing_keys.refuse_empty_setting(environ)
    if source.path is None:
        download_into(source, linked_server_url(IlteroSettings().api_url, link), environ)
    source.refuse_inside_the_repository()
    return source.current_file(now)
