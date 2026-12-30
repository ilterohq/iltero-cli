"""A server that publishes a signing keys file, for tests of the download. No request leaves the machine."""

from __future__ import annotations

import httpx
import pytest

from iltero.cloud import signing_keys_file
from iltero.cloud.transport import Transport
from tests.unit.cloud.conftest import API_URL, raw_response
from tests.unit.cloud.signing import signing_keys_bytes


def keys_answer(content: bytes, status: int = 200, headers: dict[str, str] | None = None) -> httpx.Response:
    """An answer whose body is ``content``, as the server serves a signing keys file."""
    return raw_response(status, content, {"Content-Type": "application/json", **(headers or {})})


class KeysServer:
    """Answers each request for the file with the next of ``answers``, and the last one again after them."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, *answers: httpx.Response | Exception) -> None:
        self.requests: list[httpx.Request] = []
        self.waits: list[float] = []
        self._answers = list(answers) or [keys_answer(signing_keys_bytes())]
        monkeypatch.setattr(signing_keys_file, "Transport", self._transport)

    def _transport(self, api_url: str, environ: object, *, sleep: object) -> Transport:
        return Transport(api_url or API_URL, {}, sleep=self.waits.append, mock=httpx.MockTransport(self._handle))

    def _handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        answer = self._answers.pop(0) if len(self._answers) > 1 else self._answers[0]
        if isinstance(answer, Exception):
            raise answer
        # A stream is read once, so each request gets an answer of its own.
        return raw_response(answer.status_code, b"".join(answer.stream), dict(answer.headers))  # type: ignore[arg-type]
