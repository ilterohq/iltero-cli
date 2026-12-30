"""Downloading the signing keys file: what is sent, what is accepted, and how each failure ends."""

from __future__ import annotations

import gzip

import httpx
import pytest
from iltero_schemas.trust import MAX_SIGNING_KEYS_FILE_BYTES
from iltero_schemas.vectors.vector_signing_keys import VECTOR_SIGNING_KEYS_FILE

from iltero.cloud.signing_keys_file import fetch_signing_keys_file
from iltero.core.exceptions import IlteroError
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_server import KeysServer, keys_answer
from tests.unit.cloud.conftest import API_URL
from tests.unit.cloud.signing import signing_keys_bytes


def _fails(monkeypatch: pytest.MonkeyPatch, *answers: httpx.Response | Exception) -> tuple[IlteroError, KeysServer]:
    server = KeysServer(monkeypatch, *answers)
    with pytest.raises(IlteroError) as caught:
        fetch_signing_keys_file(API_URL, {})
    return caught.value, server


def test_the_bytes_received_are_kept_and_the_address_names_host_and_path(monkeypatch: pytest.MonkeyPatch) -> None:
    sent = signing_keys_bytes()
    KeysServer(monkeypatch, keys_answer(sent))
    downloaded = fetch_signing_keys_file(API_URL, {})
    assert downloaded.data == sent and downloaded.address == API_URL


def test_the_request_carries_no_authorization_and_no_cookie_and_asks_for_a_fresh_answer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    busy = keys_answer(b"{}", 429, {"Retry-After": "1", "Set-Cookie": "session=abc; Path=/"})
    server = KeysServer(monkeypatch, busy, keys_answer(signing_keys_bytes()))
    fetch_signing_keys_file(API_URL, {})
    assert len(server.requests) == 2
    for request in server.requests:
        assert request.url.path == "/v1/signing/keys" and request.method == "GET"
        assert "authorization" not in request.headers and "cookie" not in request.headers
        assert request.headers["cache-control"] == "no-cache"
        assert request.headers["accept-encoding"] == "identity"


@pytest.mark.parametrize(
    "first",
    [
        keys_answer(b"{}", 429, {"Retry-After": "1"}),
        keys_answer(b"{}", 503, {"Retry-After": "1"}),
        httpx.ConnectError("refused"),
    ],
    ids=["429", "503", "connection failure"],
)
def test_a_busy_or_unreached_server_is_asked_again(
    first: httpx.Response | Exception, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = KeysServer(monkeypatch, first, keys_answer(signing_keys_bytes()))
    fetch_signing_keys_file(API_URL, {})
    assert len(server.requests) == 2 and len(server.waits) == 1


@pytest.mark.parametrize(
    ("status", "words"),
    [
        (401, "the server refused the request (status 401)."),
        (403, "the server refused the request (status 403)."),
        (404, "the server publishes no signing keys file (status 404). Trying again will not help."),
        (429, "the server is too busy to answer (status 429). Try again later."),
        (503, "the server is too busy to answer (status 503). Try again later."),
    ],
)
def test_each_refusal_has_its_own_words_and_exits_7(status: int, words: str, monkeypatch: pytest.MonkeyPatch) -> None:
    error, server = _fails(monkeypatch, keys_answer(b"{}", status))
    assert error.code is ExitCode.RECORD_NOT_SAVED
    assert error.message == f"While downloading the signing keys file, {words}"
    assert "credential" not in error.message and len(server.requests) == 1


def test_a_server_that_cannot_be_reached_exits_7(monkeypatch: pytest.MonkeyPatch) -> None:
    error, _ = _fails(monkeypatch, httpx.ConnectError("refused"))
    assert error.code is ExitCode.RECORD_NOT_SAVED and "could not be reached" in error.message


@pytest.mark.parametrize(
    "location",
    ["https://api.example.test/v1/other", "https://elsewhere.example.test/keys"],
    ids=["same host", "other host"],
)
def test_a_redirect_is_never_followed(location: str, monkeypatch: pytest.MonkeyPatch) -> None:
    error, server = _fails(monkeypatch, keys_answer(b"", 302, {"Location": location}))
    assert error.code is ExitCode.RECORD_NOT_SAVED and "status 302" in error.message
    assert len(server.requests) == 1


@pytest.mark.parametrize(
    ("answer", "words"),
    [
        (keys_answer(b" " * (MAX_SIGNING_KEYS_FILE_BYTES + 1)), "larger than"),
        (keys_answer(gzip.compress(signing_keys_bytes()), headers={"Content-Encoding": "gzip"}), "compressed"),
        (keys_answer(signing_keys_bytes(), headers={"Content-Type": "text/html"}), "is not JSON"),
        (keys_answer(b"{}"), "is not a signing keys file this CLI accepts"),
        (keys_answer(VECTOR_SIGNING_KEYS_FILE.read_bytes()), "is not a signing keys file this CLI accepts"),
    ],
    ids=["over the limit", "compressed", "another content type", "another document", "development keys"],
)
def test_an_answer_that_is_not_an_accepted_keys_file_exits_4(
    answer: httpx.Response, words: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    error, _ = _fails(monkeypatch, answer)
    assert error.code is ExitCode.EVALUATOR_ERROR and words in error.message
