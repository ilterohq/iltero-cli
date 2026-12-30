"""The errors the transport raises. Callers import them from here."""

from __future__ import annotations

from iltero.core.exceptions import EvaluatorError, RecordNotSavedError


class ServerDefectError(EvaluatorError):
    """The CLI sent something the server could not read, or the server's answer breaks its own shape."""


class NotStoredError(RecordNotSavedError):
    """The server refused the request, could not be reached, or gave an answer the CLI does not handle."""


class RefusedError(NotStoredError):
    """The server refused the request."""


class RetryLaterError(NotStoredError):
    """The server asked the CLI to send a request again later, and the transport may not send it again itself.

    A request made with an identity token is one of these, because the CLI never sends an identity token twice.
    The caller may send the request again after ``wait`` seconds, with a new identity token.
    """

    def __init__(self, message: str, wait: float) -> None:
        super().__init__(message)
        self.wait = wait
