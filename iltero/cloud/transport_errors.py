"""The errors the transport raises. Callers import them from here."""

from __future__ import annotations

from iltero.core.exceptions import EvaluatorError, RecordNotSavedError


class ServerDefectError(EvaluatorError):
    """The CLI sent something the server could not read, or the server's answer breaks its own shape."""


class NotStoredError(RecordNotSavedError):
    """The server refused the request, could not be reached, or gave an answer the CLI does not handle."""


class UnavailableError(NotStoredError):
    """The server could not be reached, or was unavailable for now. The same request may be worth sending later."""


class OutcomeUnknownError(UnavailableError):
    """The request went out and the CLI cannot tell whether the server acted on it.

    The connection was lost, the answer did not come in time, or the status does not say what became of the request.
    """


class UnreadableAnswerError(ServerDefectError):
    """The server answered a success, or "not ready yet", and the CLI cannot read the answer."""


class NotFoundError(NotStoredError):
    """The server answered that it has nothing at that place (status 404)."""


class RefusedError(NotStoredError):
    """The server refused the request."""


class ConflictError(NotStoredError):
    """The server already holds something else in the place of what the CLI sent (status 409)."""


class DeadlinePassedError(NotStoredError):
    """The caller's own time limit ended a wait between attempts.

    ``ended`` says that it did, and ``last_failure`` is what the last attempt before it said, when there was one.
    """

    def __init__(self, ended: str, last_failure: str = "") -> None:
        super().__init__(f"{ended} {last_failure}".strip())
        self.ended = ended
        self.last_failure = last_failure


class ServerBusyError(UnavailableError):
    """The server asked the CLI to wait (status 503 or 429 with ``Retry-After``) on every attempt the transport may
    make, or asked for a longer wait than the transport waits.

    The caller may send the same request again after ``wait`` seconds.
    """

    def __init__(self, message: str, wait: float) -> None:
        super().__init__(message)
        self.wait = wait


class RetryLaterError(NotStoredError):
    """The server asked the CLI to send a request again later, and the transport may not send it again itself.

    A request made with an identity token is one of these, because the CLI never sends an identity token twice.
    The caller may send the request again after ``wait`` seconds, with a new identity token.
    """

    def __init__(self, message: str, wait: float) -> None:
        super().__init__(message)
        self.wait = wait
