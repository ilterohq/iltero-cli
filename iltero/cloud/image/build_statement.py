"""Asking the server for the statement of a build run, and waiting while it is not ready.

The server signs a statement about a build run once the run is closed. Until then it answers that the statement is
not ready, and says when to ask again. Each request is made with a new identity token from the CI system, because the
CLI never sends an identity token twice. The wait between requests, the total wait and the number of requests are all
limited, so a server that never finishes cannot hold the job for long.
"""

from __future__ import annotations

import os
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Final, Literal

from iltero_schemas.models.common.fields import UUID_PATTERN
from iltero_schemas.trust import SigningKeysFile

from iltero.assurance.bundle.signing_keys import SigningKeysSource
from iltero.cloud.file_answers import FileAnswer
from iltero.cloud.identity.job_identity import JobIdentity
from iltero.cloud.models.runs import RunStatementNotMade, RunStatementPending
from iltero.cloud.runs.identity_call import with_job_identity
from iltero.cloud.runs.statement import GET_RUN_STATEMENT
from iltero.cloud.signing_keys_file import signing_keys_for_a_statement
from iltero.cloud.status_answers import MAX_RETRY_WAIT_SECONDS
from iltero.cloud.transport import SERVER, Answered, Transport, linked_server_url
from iltero.cloud.transport_errors import NotStoredError, RefusedError, ServerDefectError
from iltero.config.schema import PlatformConfig
from iltero.core.exceptions import InvalidInputError
from iltero.core.settings import IlteroSettings

# The CLI waits at least this long between two requests, whatever the server asks, so a server that asks for 1 second
# is not asked 1800 times.
STATEMENT_POLL_FLOOR_SECONDS: Final = 15.0
# The CLI stops waiting for a statement after this long (30 minutes).
STATEMENT_WAIT_SECONDS: Final = 1800.0
# The most requests the CLI sends for one statement, counting each one sent again with a new token.
MAX_STATEMENT_REQUESTS: Final = 50
_RUN_ID: Final = re.compile(UUID_PATTERN)

# Why there is no statement.
StatementReason = Literal["statement_not_made", "deployment_does_not_sign", "timed_out", "statement_not_ready"]


@dataclass(frozen=True)
class StatementFound:
    """The statement, as the server sent it, byte for byte."""

    statement: bytes


@dataclass(frozen=True)
class StatementMissing:
    """The final reason the CLI has no statement. ``timed_out`` is the deadline or the request limit.
    ``statement_not_ready`` is the answer to the one request a job makes with ``ILTERO_ID_TOKEN``, which cannot be
    replaced: the statement was not signed yet."""

    reason: StatementReason


StatementOutcome = StatementFound | StatementMissing


class _RequestLimitReachedError(Exception):
    """The CLI has sent as many requests as it may."""


def fetch_run_statement(
    transport: Transport,
    environ: Mapping[str, str],
    api_url: str,
    run_id: str,
    *,
    clock: Callable[[], float],
    sleep: Callable[[float], None],
) -> StatementOutcome:
    """Ask for the statement of ``run_id`` until the server gives it, refuses it for good, or the limits run out.

    ``clock`` counts seconds and never goes back. Raise ``ServerDefectError`` when an answer names another run.
    The waits the server asks for on ``429`` or ``503`` are not counted against the 30 minutes, so the whole call can
    run about two minutes longer.
    """
    if not _RUN_ID.fullmatch(run_id):
        raise InvalidInputError("the run id is not a UUID in lowercase, hyphenated form")
    deadline = clock() + STATEMENT_WAIT_SECONDS
    sent = 0

    def send(job: JobIdentity) -> Answered[FileAnswer, RunStatementPending | RunStatementNotMade]:
        nonlocal sent
        if sent >= MAX_STATEMENT_REQUESTS:
            raise _RequestLimitReachedError
        sent += 1
        return transport.answered(GET_RUN_STATEMENT, job.token, path={"run_id": run_id})

    while True:
        # Checked before the job's token is fetched, so no token is fetched that would not be sent.
        if sent >= MAX_STATEMENT_REQUESTS:
            return StatementMissing("timed_out")
        try:
            got, job = with_job_identity(environ, api_url, send, sleep=sleep)
        except _RequestLimitReachedError:
            return StatementMissing("timed_out")
        if got.file is not None:
            return StatementFound(got.file)
        notice = got.other
        if notice is None:
            raise AssertionError("unreachable: an answer is a statement or one of the two notices")
        if notice.run_id != run_id:
            raise ServerDefectError(f"While {GET_RUN_STATEMENT.purpose}, {SERVER}'s answer names a different run.")
        if isinstance(notice, RunStatementNotMade):
            return StatementMissing(notice.reason)
        if not job.fetched:
            return StatementMissing("statement_not_ready")
        remaining = deadline - clock()
        if remaining <= 0:
            return StatementMissing("timed_out")
        asked = max(float(notice.retry_after_seconds), got.retry_after or 0.0)
        sleep(min(max(asked, STATEMENT_POLL_FLOOR_SECONDS), MAX_RETRY_WAIT_SECONDS, remaining))
        if clock() >= deadline:
            return StatementMissing("timed_out")


# Every reason a command has no statement. The first four are the server's answer or the limits. ``refused`` is the
# server refusing the request, and ``not_reached`` is any other failure to get an answer: the server could not be
# reached, kept asking the CLI to wait, or gave an answer the CLI does not handle.
NoStatementReason = Literal[
    "statement_not_made", "deployment_does_not_sign", "timed_out", "statement_not_ready", "refused", "not_reached"
]

# Said for each reason the statement route gives. The user is told what to do next.
STATEMENT_SENTENCES: Final[dict[StatementReason, str]] = {
    "deployment_does_not_sign": "The server does not sign statements for this build, so there is nothing to attach.",
    "statement_not_made": "The server made no statement for this run, so there is nothing to attach.",
    "statement_not_ready": (
        "The server has not signed the statement yet, and ILTERO_ID_TOKEN allows one request. Close the run, then run "
        "this command again."
    ),
    "timed_out": "The server did not sign the statement in time. Close the run, then run this command again.",
}


@dataclass(frozen=True)
class NoStatement:
    """Why the CLI has no statement: the reason, and a sentence that says it in words."""

    reason: NoStatementReason
    sentence: str


def signing_keys_to_check_it(
    source: SigningKeysSource, link: PlatformConfig, environ: Mapping[str, str], now: str
) -> SigningKeysFile | NoStatement:
    """The signing keys file a statement is checked with, or why there is none to check it with: the server refused the
    download, or gave no usable answer."""
    try:
        return signing_keys_for_a_statement(source, link, environ, now)
    except RefusedError as exc:
        return NoStatement("refused", exc.message)
    except NotStoredError as exc:
        return NoStatement("not_reached", exc.message)


def fetch_statement(link: PlatformConfig, run_id: str) -> bytes | NoStatement:
    """Ask the server the project is linked to for the signed statement of the build run ``run_id``, and wait while it
    is not ready. Return the statement's bytes, or why there is none.

    The server's address comes from ``ILTERO_API_URL``, which must name the linked server. A refusal and a failure to
    get a usable answer are returned as reasons, so a command can report each. Every other error is raised.
    """
    url = linked_server_url(IlteroSettings().api_url, link)
    try:
        with Transport(url, os.environ, sleep=time.sleep) as transport:
            outcome = fetch_run_statement(transport, os.environ, url, run_id, clock=time.monotonic, sleep=time.sleep)
    except RefusedError as exc:
        return NoStatement("refused", exc.message)
    except NotStoredError as exc:
        return NoStatement("not_reached", exc.message)
    if isinstance(outcome, StatementFound):
        return outcome.statement
    return NoStatement(outcome.reason, STATEMENT_SENTENCES[outcome.reason])
