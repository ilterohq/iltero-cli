"""The one way the CLI talks to the server. Every rule for a connection is here, so no route can skip one.

- The server's address must use HTTPS. There is no exception for a local address.
- The CLI never follows a redirect. A redirect answer is an error.
- Each request has a time limit, and each answer a size limit. The CLI asks for answers without compression and
  refuses a compressed one, so the size limit counts the bytes it reads.
- An answer is read as strict JSON: UTF-8 only, no repeated key, no ``NaN`` or ``Infinity``. Then its model checks it.
- A body is sent as canonical JSON with its length. A record with files is one multipart body, written by the CLI
  and sent byte for byte, the same bytes again when the request is repeated.
- The credential goes only in the ``Authorization`` header. No error message carries a header or an answer's body.
  A route with no credential (``NoCredential``) sends no ``Authorization`` header and no cookie on any attempt.
- A status the route does not list is an error.
- A route may name statuses whose answer is not an error (``other_answers``), such as "not ready yet". Such an
  answer is read like a success, never sent again, and comes back typed from ``answered``.
- A route may answer a file's exact bytes. The file is served as the type its answer model names, read within the size
  limit and returned as is.
- Proxy and certificate settings come only from the variables ``iltero.cloud.network`` names. Certificate checks
  cannot be turned off.
- Only a request sent with a run token or with no credential, to a route marked safe to send twice, is sent again
  here. It is sent again when the server answers ``429`` or ``503`` with ``Retry-After``, after that wait and a little
  more at random, or when the connection failed before the request went out. If the connection fails after the request
  went out, it is sent again at most once. A ``429`` or ``503`` without ``Retry-After`` is final.
- The CLI never sends a CI identity token twice, so a request sent with one is never sent again here. When the
  server asks to try later, ``RetryLaterError`` says how long to wait, and the caller may send the request again
  with a new identity token.
"""

from __future__ import annotations

import random
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from http import HTTPStatus
from typing import Any, Final, Generic
from urllib.parse import urlparse

import httpx
from iltero_schemas.canonical.common.encoding import canonical_bytes
from pydantic import BaseModel

from iltero.assurance.run.explain import plural
from iltero.cloud.answer_reading import IDENTITY, read_answer, read_answer_bytes
from iltero.cloud.credentials import NoCredential
from iltero.cloud.file_answers import JSON_ANSWER, FileAnswer
from iltero.cloud.multipart import MultipartBody
from iltero.cloud.network import (
    CONNECT_TIMEOUT_SECONDS,
    POOL_TIMEOUT_SECONDS,
    SEND_TIMEOUT_SECONDS,
    SERVER_ANSWER_TIMEOUT_SECONDS,
    proxy_for,
    tls_context,
)
from iltero.cloud.request_size import check_request_size
from iltero.cloud.retry_after import retry_after_seconds
from iltero.cloud.route import (
    CLIENT_DEFECTS,
    REFUSED,
    TOO_LARGE,
    TOO_MANY,
    AnswerT,
    CredentialT,
    OtherT,
    RequestT,
    Route,
)
from iltero.cloud.route_url import route_url
from iltero.cloud.transport_errors import NotStoredError, RefusedError, RetryLaterError, ServerDefectError
from iltero.config.schema import PlatformConfig
from iltero.core.exceptions import InvalidInputError, UsageError
from iltero.core.net import enforce_https_only
from iltero.version import __version__

# How a message names the server, as the one who answers its routes.
SERVER: Final = "the server"
# The variable that names the server's API, with its version path.
API_URL_VARIABLE: Final = "ILTERO_API_URL"
# The port of an https address that names none.
_HTTPS_PORT: Final = 443
# How many times a request that may be repeated is sent in all.
MAX_ATTEMPTS: Final = 4
# The longest wait the CLI accepts from a ``Retry-After``, before the jitter is added. A longer one is not waited for.
MAX_RETRY_WAIT_SECONDS: Final = 60.0
# The most the CLI adds, at random, to a wait the server asks for.
RETRY_JITTER_SECONDS: Final = 1.0
# The first wait after a connection failure. It doubles on each further attempt.
FIRST_BACKOFF_SECONDS: Final = 1.0
# The media type of a body that is a file's exact bytes, whatever the file holds.
_FILE = "application/octet-stream"
_UNAVAILABLE = 503
# The failures that happen before the request leaves the CLI, so the server cannot have acted on it.
_NOT_SENT = (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout)

# The largest answer that is not the route's success. Such an answer is a short notice.
MAX_OTHER_ANSWER_BYTES: Final = 4096


def server_url(url: str | None) -> str:
    """The server's API as the settings give it. Raise when it is not set."""
    if url is None:
        raise UsageError(f"{API_URL_VARIABLE} is not set. Set it to the address of the server's API.")
    enforce_https_only(url)
    return url


def _server_of(url: str) -> tuple[str, int, str]:
    """A server's API address in one form, so two spellings of the same address compare equal."""
    address = urlparse(url)
    try:
        port = address.port or _HTTPS_PORT
    except ValueError:
        raise UsageError(f"{API_URL_VARIABLE} names a port that is not a number from 0 to 65535.") from None
    return (address.hostname or "").lower(), port, address.path.rstrip("/")


def _shown(server: tuple[str, int, str]) -> str:
    """A server's address as a message shows it: host, port and path only, never a query."""
    host, port, path = server
    return f"https://{host}{'' if port == _HTTPS_PORT else f':{port}'}{path}"


def shown_address(url: str) -> str:
    """The server's API address as a message and an output show it: host, port and path only."""
    return _shown(_server_of(url))


def linked_server_url(url: str | None, link: PlatformConfig) -> str:
    """The server's API as ``ILTERO_API_URL`` gives it, when it is the server the project is linked to.

    The address always comes from the pipeline's setting, never from the project's file, which a change can edit.
    The file's address only has to agree with it, so a project linked to one server never talks to another.
    """
    address = server_url(url)
    named, linked = _server_of(address), _server_of(str(link.api_url))
    if named != linked:
        raise UsageError(
            f"{API_URL_VARIABLE} names {_shown(named)}, and the project's configuration is linked to "
            f"{_shown(linked)}. Set {API_URL_VARIABLE} to the server the project is linked to, or correct "
            "platform.api_url."
        )
    return address


@dataclass(frozen=True)
class Exchange(Generic[AnswerT]):
    """An answer, the document it was read from, and the exact bytes of the request body (empty with no body).

    ``received`` is the answer as parsed from the response body, every member as the server sent it. An upload that
    names the digest of what the server sent (``reply_digest``) takes it from here, never from the model, which may
    drop or rename.
    """

    sent: bytes
    answer: AnswerT
    received: Any


@dataclass(frozen=True)
class Answered(Generic[AnswerT, OtherT]):
    """What a route with other answers or a file answer got: the status, and the one thing that status carries.

    ``answer`` is set for the success status of a route that answers a document, ``file`` for one that answers a
    file, and ``other`` for a status the route lists in ``other_answers``. ``retry_after`` is the seconds the
    ``Retry-After`` header asked for, when it was sent and readable.
    """

    status: int
    answer: AnswerT | None
    file: bytes | None
    other: OtherT | None
    received: Any
    retry_after: float | None


class Transport:
    """A connection to one server, with every rule above applied to every request."""

    def __init__(
        self,
        base_url: str,
        environ: Mapping[str, str],
        *,
        sleep: Callable[[float], None],
        mock: httpx.BaseTransport | None = None,
    ) -> None:
        enforce_https_only(base_url)
        host = urlparse(base_url).hostname or ""
        self._sleep = sleep
        self._client = httpx.Client(
            base_url=base_url.rstrip("/") + "/",
            verify=tls_context(environ),
            proxy=proxy_for(host, environ),
            trust_env=False,
            follow_redirects=False,
            timeout=httpx.Timeout(
                connect=CONNECT_TIMEOUT_SECONDS,
                write=SEND_TIMEOUT_SECONDS,
                read=SERVER_ANSWER_TIMEOUT_SECONDS,
                pool=POOL_TIMEOUT_SECONDS,
            ),
            headers={"User-Agent": f"iltero/{__version__}", "Accept": JSON_ANSWER, "Accept-Encoding": IDENTITY},
            transport=mock,
        )

    def __enter__(self) -> Transport:
        return self

    def __exit__(self, *_: object) -> None:
        self._client.close()

    def _stays_on_host(self, route: Route[Any, Any, Any, Any], url: str) -> None:
        """Refuse a request that would leave the host this transport was opened for, or leave HTTPS."""
        base = self._client.base_url
        target = base.join(url)
        if target.scheme != "https" or (target.host, target.port) != (base.host, base.port):
            raise UsageError(f"While {route.purpose}, the CLI refused a request that would leave {base.host}.")

    def call(
        self,
        route: Route[RequestT, AnswerT, CredentialT, OtherT],
        credential: CredentialT,
        *,
        body: RequestT | None = None,
        path: Mapping[str, str] | None = None,
        query: BaseModel | None = None,
    ) -> AnswerT:
        """Send one request and return the server's answer, checked by the route's model."""
        return self.exchange(route, credential, body=body, path=path, query=query).answer

    def exchange(
        self,
        route: Route[RequestT, AnswerT, CredentialT, OtherT],
        credential: CredentialT,
        *,
        body: RequestT | None = None,
        path: Mapping[str, str] | None = None,
        query: BaseModel | None = None,
        file: bytes | None = None,
        form: MultipartBody | None = None,
    ) -> Exchange[AnswerT]:
        """Send one request and return the server's answer with the exact body sent, to check the answer against.

        ``file`` is the body of a route whose body is a file, sent byte for byte. ``form`` is the multipart body of a
        route that may send files, sent byte for byte, so the same bytes go out again when the request is repeated. A
        route with other answers or a file answer is sent with ``answered`` instead.
        """
        if route.other_answers or route.answer_is_file:
            raise TypeError(f"{route.name} has other answers or a file answer: use answered")
        sent, got = self._send(route, credential, body=body, path=path, query=query, file=file, form=form)
        if got.answer is None:
            raise AssertionError("unreachable: a route with no other answers returns its answer or raises")
        return Exchange(sent, got.answer, got.received)

    def answered(
        self,
        route: Route[RequestT, AnswerT, CredentialT, OtherT],
        credential: CredentialT,
        *,
        body: RequestT | None = None,
        path: Mapping[str, str] | None = None,
        query: BaseModel | None = None,
        file: bytes | None = None,
    ) -> Answered[AnswerT, OtherT]:
        """Send one request. Return the success answer, the file, or the typed answer of an other status.

        Any other status is an error, as ``exchange`` treats it.
        """
        return self._send(route, credential, body=body, path=path, query=query, file=file, form=None)[1]

    def _send(
        self,
        route: Route[RequestT, AnswerT, CredentialT, OtherT],
        credential: CredentialT,
        *,
        body: RequestT | None,
        path: Mapping[str, str] | None,
        query: BaseModel | None,
        file: bytes | None,
        form: MultipartBody | None,
    ) -> tuple[bytes, Answered[AnswerT, OtherT]]:
        if not isinstance(credential, route.credential):
            raise TypeError(f"{route.name} takes a {route.credential.__name__}")
        if form is not None:
            if route.with_files is None or body is not None or file is not None:
                raise TypeError(f"{route.name} takes no multipart body")
        elif (body is None) != (route.request is None):
            raise TypeError(f"{route.name} takes {'no body' if route.request is None else 'a body'}")
        if (file is None) == route.body_is_file:
            raise TypeError(f"{route.name} takes {'a file' if route.body_is_file else 'no file'}")
        if (query is None) != (route.query is None):
            raise TypeError(f"{route.name} takes {'no query' if route.query is None else 'a query'}")
        if route.query is not None and not isinstance(query, route.query):
            raise TypeError(f"{route.name} takes a {route.query.__name__}")
        params = None if query is None else query.model_dump(mode="json")
        url = route_url(route.purpose, route.name, route.path, path or {})
        self._stays_on_host(route, url)
        headers = dict(route.headers)
        anonymous = isinstance(credential, NoCredential)
        if not isinstance(credential, NoCredential):
            headers["Authorization"] = f"Bearer {credential.reveal()}"
        content = None
        answer_model = route.answer
        if form is not None and route.with_files is not None:
            content, answer_model = form.content, route.with_files.answer
            check_request_size(route.purpose, content, route.with_files.max_body_bytes)
            headers["Content-Type"] = form.content_type
        if body is not None:
            content = canonical_bytes(body.model_dump(mode="json", by_alias=True))
            check_request_size(route.purpose, content, route.request_cap)
            headers["Content-Type"] = JSON_ANSWER
        if file is not None:
            content = file
            check_request_size(route.purpose, content, route.request_cap)
            headers["Content-Type"] = _FILE
        resent_after_sending = False
        for attempt in range(1, MAX_ATTEMPTS + 1):
            last = attempt == MAX_ATTEMPTS or not route.repeatable
            server_asked_wait = False
            if anonymous:
                # A cookie an earlier attempt set is not sent back.
                self._client.cookies.clear()
            try:
                with self._client.stream(
                    route.method, url, params=params, content=content, headers=headers
                ) as response:
                    if response.status_code == route.success:
                        return content or b"", _success(route, response, answer_model)
                    other = route.other_answers.get(response.status_code)
                    if other is not None:
                        return content or b"", _other(route, response, other)
                    wait, server_asked_wait = _wait(route, response), True
            except _NOT_SENT as exc:
                if last:
                    raise NotStoredError(
                        f"While {route.purpose}, {route.peer} could not be reached ({type(exc).__name__})."
                    ) from None
                wait = FIRST_BACKOFF_SECONDS * 2 ** (attempt - 1)
            except httpx.TimeoutException:
                if last or resent_after_sending:
                    raise NotStoredError(f"While {route.purpose}, {route.peer} did not answer in time.") from None
                resent_after_sending, wait = True, FIRST_BACKOFF_SECONDS * 2 ** (attempt - 1)
            except httpx.TransportError as exc:
                if last or resent_after_sending:
                    raise NotStoredError(
                        f"While {route.purpose}, the connection failed ({type(exc).__name__})."
                    ) from None
                resent_after_sending, wait = True, FIRST_BACKOFF_SECONDS * 2 ** (attempt - 1)
            if server_asked_wait and not route.repeatable:
                raise RetryLaterError(
                    f"While {route.purpose}, {route.peer} asked the CLI to try again in {wait:.0f} seconds.", wait
                )
            if last:
                raise NotStoredError(
                    f"While {route.purpose}, {route.peer} was busy. "
                    f"The CLI sent the request {plural(attempt, 'time', 'times')}."
                )
            self._sleep(wait)
        raise AssertionError("unreachable: the last attempt always returns or raises")


def _success(
    route: Route[Any, AnswerT, Any, Any], response: httpx.Response, answer_model: type[AnswerT]
) -> Answered[AnswerT, Any]:
    """The route's success answer: its file's exact bytes, or its document checked by ``answer_model``."""
    if issubclass(route.answer, FileAnswer):
        kind, body = route.answer.media_type, response.iter_raw()
        data = read_answer_bytes(route.purpose, route.peer, response.headers, body, route.answer_cap, media_type=kind)
        return Answered(response.status_code, None, data, None, None, None)
    model, document = read_answer(
        route.purpose, route.peer, response.headers, response.iter_raw(), answer_model, route.answer_cap
    )
    return Answered(response.status_code, model, None, None, document, None)


def _other(route: Route[Any, Any, Any, OtherT], response: httpx.Response, model: type[OtherT]) -> Answered[Any, OtherT]:
    """The typed answer of a status the route lists in ``other_answers``, read by the same rules as a success."""
    answer, document = read_answer(
        route.purpose, route.peer, response.headers, response.iter_raw(), model, MAX_OTHER_ANSWER_BYTES
    )
    return Answered(
        response.status_code, None, None, answer, document, retry_after_seconds(response.headers.get("Retry-After"))
    )


def _wait(route: Route[Any, Any, Any, Any], response: httpx.Response) -> float:
    """How long to wait before sending again, or the error the status means."""
    status = response.status_code
    if status not in route.statuses:
        raise NotStoredError(
            f"While {route.purpose}, {route.peer} answered with status {status}, which the CLI does not handle."
        )
    said = route.status_errors.get(status)
    if said is not None and status in (REFUSED, HTTPStatus.FORBIDDEN):
        raise RefusedError(f"While {route.purpose}, {route.peer} {said}")
    if said is not None and status not in (TOO_MANY, _UNAVAILABLE):
        raise NotStoredError(f"While {route.purpose}, {route.peer} {said}")
    if status == TOO_LARGE:
        raise InvalidInputError(
            f"While {route.purpose}, {route.peer} answered that the request is larger than it accepts."
        )
    if status in CLIENT_DEFECTS:
        raise ServerDefectError(f"While {route.purpose}, {route.peer} could not read the request (status {status}).")
    if status == REFUSED:
        advice = "" if route.refusal_advice is None else f" {route.refusal_advice}"
        raise RefusedError(
            f"While {route.purpose}, {route.peer} refused the request (status {status}). "
            f"The credential may have expired, or may not permit this request.{advice}"
        )
    if status not in (TOO_MANY, _UNAVAILABLE):
        raise NotStoredError(f"While {route.purpose}, {route.peer} answered with status {status}.")
    asked = retry_after_seconds(response.headers.get("Retry-After"))
    if said is not None and (asked is None or asked > MAX_RETRY_WAIT_SECONDS):
        raise NotStoredError(f"While {route.purpose}, {route.peer} {said}")
    if asked is None and status == TOO_MANY:
        raise NotStoredError(
            f"While {route.purpose}, {route.peer} accepts no more requests for this run (status {status})."
        )
    if asked is None:
        raise NotStoredError(f"While {route.purpose}, {route.peer} is unavailable (status {status}).")
    if asked > MAX_RETRY_WAIT_SECONDS:
        raise NotStoredError(f"While {route.purpose}, {route.peer} asked the CLI to wait {asked:.0f} seconds.")
    # A little more than asked, at random, so jobs refused together do not all come back at once.
    return asked + random.uniform(0, RETRY_JITTER_SECONDS)  # noqa: S311 - spreading retries, not a secret
