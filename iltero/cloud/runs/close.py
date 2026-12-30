"""Closing a tracked run, from the last job of the pipeline once every other job succeeded.

The closing job identifies itself with its own CI identity token. It names
the stack and the environment of a run of a stack, the application of a build
run, or the application and the environment of an image deploy run. The
server closes the latest run of the job's pipeline run for them, from the
furthest stage it reached. The answer lists every check the run owed and
never got an accepted result for. Closing again gives the same answer.
"""

from __future__ import annotations

from typing import Final

from pydantic import ValidationError

from iltero.cloud.credentials import IdentityToken
from iltero.cloud.models.run_close import CLOSE_ANSWER_CAP, RunCloseNotStated, RunCloseResponse
from iltero.cloud.models.runs import (
    BuildRunCloseRequest,
    ChangeRunCloseRequest,
    DeployRunCloseRequest,
    RunCloseRequest,
)
from iltero.cloud.route import Route
from iltero.cloud.transport import SERVER, Transport
from iltero.core.exceptions import IntegrityError, UsageError, contract_problems

# The statuses a close can get: the answer, a body the server could not read or accept, a refusal (no run of the
# pipeline run included), a closed run it will state nothing of, a limit, and a server that cannot answer now.
_CLOSE_STATUSES: Final = frozenset({200, 400, 401, 409, 429, 503})
_NOT_STATED: Final = 409
_REFUSAL_ADVICE: Final = (
    "If this job also checks or deploys, close the run from a job of its own, which runs after them and runs no check "
    "itself. An image build may close its run from the job that records it."
)

CLOSE_RUN: Final[Route[RunCloseRequest, RunCloseResponse, IdentityToken, RunCloseNotStated]] = Route(
    name="close_run",
    purpose="closing the run",
    peer=SERVER,
    method="POST",
    path="runs/close",
    credential=IdentityToken,
    query=None,
    request=RunCloseRequest,
    answer=RunCloseResponse,
    success=200,
    statuses=_CLOSE_STATUSES,
    answer_cap=CLOSE_ANSWER_CAP,
    idempotent=False,
    body_is_file=False,
    other_answers={_NOT_STATED: RunCloseNotStated},
    request_cap=None,
    refusal_advice=_REFUSAL_ADVICE,
)


def close_request(*, stack_id: str, environment: str | None, application: str | None) -> RunCloseRequest:
    """The request to close a run: of ``stack_id`` in ``environment``, the build run of ``application``, or the image
    deploy run of ``application`` in ``environment``.

    A value the server cannot accept is a usage error, found before any token.
    """
    try:
        if environment is not None and application is None:
            return RunCloseRequest(ChangeRunCloseRequest(stack_id=stack_id, environment_key=environment))
        if application is not None and environment is None:
            return RunCloseRequest(BuildRunCloseRequest(application_key=application))
        if application is not None and environment is not None:
            return RunCloseRequest(DeployRunCloseRequest(application_key=application, environment_key=environment))
    except ValidationError as exc:
        raise UsageError(f"The CLI cannot close the run: {contract_problems(exc)}") from exc
    raise UsageError(
        "Pass --environment to close a run of the stack, --application to close a build run, or both to close an "
        "image deploy run."
    )


def close_run(
    transport: Transport, token: IdentityToken, request: RunCloseRequest
) -> RunCloseResponse | RunCloseNotStated:
    """Close the run of this pipeline run that ``request`` names; return what it owed.

    The server may instead say the run is closed and it will state nothing of what the run never received. The
    request names no run id, so that answer is checked only as its model reads it. Raise unless the server closed the
    run asked for.
    """
    got = transport.answered(CLOSE_RUN, token, body=request)
    if got.other is not None:
        return got.other
    answer = got.answer
    if answer is None:
        raise AssertionError("unreachable: a close is answered or raises")
    if request.names() != (answer.stack_id, answer.environment_key, answer.application_key):
        raise IntegrityError("The server closed a different run from the one the CLI asked for.")
    return answer
