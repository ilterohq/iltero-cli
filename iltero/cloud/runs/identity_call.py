"""Sending a request made with the job's identity token, and again with a new token when the server asks to wait.

The CLI never sends an identity token twice. When the server asks it to send
a request made with one again later, the CLI waits as asked and sends it with
a new token from the CI system, a few times at most. A token from
``ILTERO_ID_TOKEN`` cannot be replaced, so that request is not sent again.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Final, TypeVar

from iltero.cloud.identity.job_identity import JobIdentity, job_identity
from iltero.cloud.transport_errors import RetryLaterError

# How many times a request made with an identity token is sent in all, with a new token each time, when the server
# asks the CLI to try again later.
IDENTITY_ATTEMPTS: Final = 3

AnswerT = TypeVar("AnswerT")


def with_job_identity(
    environ: Mapping[str, str],
    api_url: str,
    send: Callable[[JobIdentity], AnswerT],
    *,
    sleep: Callable[[float], None],
) -> tuple[AnswerT, JobIdentity]:
    """Send ``send`` with the job's identity token. Returns the answer and the identity token it answered."""
    for attempt in range(1, IDENTITY_ATTEMPTS + 1):
        identity = job_identity(environ, api_url, sleep=sleep)
        try:
            return send(identity), identity
        except RetryLaterError as exc:
            if attempt == IDENTITY_ATTEMPTS or not identity.fetched:
                raise
            sleep(exc.wait)
    raise AssertionError("unreachable: the last attempt always returns or raises")
