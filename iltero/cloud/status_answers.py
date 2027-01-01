"""What a status that is not the route's answer means: how long to wait before sending again, or the error."""

from __future__ import annotations

import random
from http import HTTPStatus
from typing import Any, Final

from iltero.cloud.retry_after import retry_after_seconds
from iltero.cloud.route import CLIENT_DEFECTS, REFUSED, TOO_LARGE, TOO_MANY, Route
from iltero.cloud.transport_errors import (
    ConflictError,
    NotFoundError,
    NotStoredError,
    OutcomeUnknownError,
    RefusedError,
    ServerBusyError,
    ServerDefectError,
    UnavailableError,
)
from iltero.core.exceptions import InvalidInputError

# The longest wait the CLI accepts from a ``Retry-After``, before the jitter is added. A longer one is not waited for.
MAX_RETRY_WAIT_SECONDS: Final = 60.0
# The most the CLI adds, at random, to a wait the server asks for.
RETRY_JITTER_SECONDS: Final = 1.0
_UNAVAILABLE = 503
_CONFLICT = 409
_NOT_FOUND = 404


def wait_or_raise(route: Route[Any, Any, Any, Any], status: int, retry_after: str | None) -> float:
    """How long to wait before sending again, or the error the status means. ``retry_after`` is the answer's
    ``Retry-After`` header."""
    if status not in route.statuses:
        # A success the CLI did not expect, or a server's or a gateway's error, does not say whether it was acted on.
        unsure = HTTPStatus.OK <= status < HTTPStatus.MULTIPLE_CHOICES or status >= HTTPStatus.INTERNAL_SERVER_ERROR
        kind: type[NotStoredError] = OutcomeUnknownError if unsure else NotStoredError
        if status == _UNAVAILABLE:
            kind = UnavailableError
        raise kind(f"While {route.purpose}, {route.peer} answered with status {status}, which the CLI does not handle.")
    said = route.status_errors.get(status)
    if said is not None and status in (REFUSED, HTTPStatus.FORBIDDEN):
        raise RefusedError(f"While {route.purpose}, {route.peer} {said}")
    if said is not None and status == _CONFLICT:
        raise ConflictError(f"While {route.purpose}, {route.peer} {said}")
    if said is not None and status == _NOT_FOUND:
        raise NotFoundError(f"While {route.purpose}, {route.peer} {said}")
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
    asked = retry_after_seconds(retry_after)
    too_long = asked is not None and asked > MAX_RETRY_WAIT_SECONDS
    if asked is not None and too_long and route.repeatable:
        message = said or f"asked the CLI to wait {asked:.0f} seconds."
        raise ServerBusyError(f"While {route.purpose}, {route.peer} {message}", MAX_RETRY_WAIT_SECONDS)
    # A 503 with no wait may come from a gateway after the server acted on the request.
    unavailable: type[NotStoredError] = NotStoredError
    if status == _UNAVAILABLE:
        unavailable = OutcomeUnknownError if asked is None else UnavailableError
    if said is not None and (asked is None or too_long):
        raise unavailable(f"While {route.purpose}, {route.peer} {said}")
    if asked is None and status == TOO_MANY:
        raise NotStoredError(
            f"While {route.purpose}, {route.peer} accepts no more requests for this run (status {status})."
        )
    if asked is None:
        raise unavailable(f"While {route.purpose}, {route.peer} is unavailable (status {status}).")
    if too_long:
        raise unavailable(f"While {route.purpose}, {route.peer} asked the CLI to wait {asked:.0f} seconds.")
    # A little more than asked, at random, so jobs refused together do not all come back at once.
    return asked + random.uniform(0, RETRY_JITTER_SECONDS)  # noqa: S311 - spreading retries, not a secret
