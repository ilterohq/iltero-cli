"""Getting a run token for a stage of the tracked run of this job's pipeline run.

Every stage of a check asks for a token for its own stage, and sends the job's
own CI identity token. A stage of a change run of a stack names the stack and
the environment. A runtime check names the same. A build names its application.
A stage of an image deployment names the application and the environment. The
server finds the run of the job's pipeline run for them, or opens one when there
is none, and answers with
the run's terms and a run token. The first job to ask opens the run. The CLI
checks that the answer is for what it asked. When the organization has reached
a limit of its Iltero plan, the server opens no run and says which limit.
"""

from __future__ import annotations

from typing import Final, cast, get_args

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.fields import RunStage
from pydantic import ValidationError

from iltero.assurance.run.explain import stage_word
from iltero.cloud.credentials import IdentityToken
from iltero.cloud.models.run_limit import RunLimitReachedResponse
from iltero.cloud.models.runs import (
    RUN_ANSWER_CAP,
    BuildRunTokenRequest,
    ChangeRunTokenRequest,
    DeployRunTokenRequest,
    DeployStage,
    RuntimeCheckRunTokenRequest,
    RunTokenAnswer,
    RunTokenRequest,
    RunTokenResponse,
    StageNotExpectedResponse,
)
from iltero.cloud.route import Route
from iltero.cloud.transport import SERVER, Transport
from iltero.cloud.transport_errors import NotStoredError
from iltero.core.exceptions import IntegrityError, UsageError, contract_problems
from iltero.core.logging import get_sensitive_filter

# The status of an answer that the server opened no run, because the organization has reached a limit of its plan.
_LIMIT_REACHED: Final = 402
# The statuses a token request can get: the answer, a body the server could not read or accept, a refusal, a limit of
# the organization's plan, too many requests, and a server that cannot answer now.
_TOKEN_STATUSES: Final = frozenset({200, 400, 401, _LIMIT_REACHED, 429, 503})
# The limits a server may name, in the words a user reads. Another one is shown without its name.
_LIMIT_WORDS: Final = {
    "recorded_changes": "recorded changes",
    "runtime_checks": "runtime checks",
    "stored_bytes": "stored data",
}
RUN_TOKEN: Final[Route[RunTokenRequest, RunTokenAnswer, IdentityToken, RunLimitReachedResponse]] = Route(
    name="run_token",
    purpose="asking for the run's token",
    peer=SERVER,
    method="POST",
    path="runs/tokens",
    credential=IdentityToken,
    query=None,
    request=RunTokenRequest,
    answer=RunTokenAnswer,
    success=200,
    statuses=_TOKEN_STATUSES,
    answer_cap=RUN_ANSWER_CAP,
    idempotent=False,
    body_is_file=False,
    other_answers={_LIMIT_REACHED: RunLimitReachedResponse},
    request_cap=None,
)


def token_request(*, stack_id: str, environment: str, unit: str, stage: RunStage) -> RunTokenRequest:
    """The request for a run token for ``stage`` of ``unit``. A value the server cannot accept is a usage error, found
    before any token."""
    try:
        return RunTokenRequest(
            ChangeRunTokenRequest.model_validate(
                {"stack_id": stack_id, "environment_key": environment, "unit": unit, "stage": stage}
            )
        )
    except ValidationError as exc:
        raise UsageError(f"The CLI cannot request the run token: {contract_problems(exc)}") from exc


def runtime_token_request(*, stack_id: str, environment: str, unit: str) -> RunTokenRequest:
    """The request for a run token for the runtime check of ``unit``. A value the server cannot accept is a usage
    error, found before any token."""
    try:
        return RunTokenRequest(
            RuntimeCheckRunTokenRequest(stack_id=stack_id, environment_key=environment, unit=unit, stage="runtime")
        )
    except ValidationError as exc:
        raise UsageError(f"The CLI cannot request the run token: {contract_problems(exc)}") from exc


def build_token_request(*, application: str) -> RunTokenRequest:
    """The request for a token for the plan stage of an application's build run. A value the server cannot accept is
    a usage error, found before any token."""
    try:
        return RunTokenRequest(BuildRunTokenRequest(application_key=application, stage="plan"))
    except ValidationError as exc:
        raise UsageError(f"The CLI cannot request the run token: {contract_problems(exc)}") from exc


def deploy_token_request(*, application: str, environment: str, stage: Stage) -> RunTokenRequest:
    """The request for a token for ``stage`` of the image deploy run of ``application`` in ``environment``. A value
    the server cannot accept is a usage error, found before any token."""
    if stage.value not in get_args(DeployStage):
        raise UsageError(f"An image deploy run has no {stage.value} stage.")
    try:
        return RunTokenRequest(
            DeployRunTokenRequest(
                application_key=application, environment_key=environment, stage=cast(DeployStage, stage.value)
            )
        )
    except ValidationError as exc:
        raise UsageError(f"The CLI cannot request the run token: {contract_problems(exc)}") from exc


def stage_of_a_run(stage: Stage) -> RunStage:
    """``stage`` as a run names it. Every stage of the contract is one, and the check commands offer no other."""
    return stage.value


def run_token(transport: Transport, token: IdentityToken, request: RunTokenRequest) -> RunTokenResponse:
    """A token for the stage ``request`` names.

    Raise unless the answer is for the run and the stage it asked for, and the run expects that stage. An answer that
    the run does not expect the stage is refused too.
    """
    answer = ask_for_run_token(transport, token, request)
    if isinstance(answer, StageNotExpectedResponse):
        raise IntegrityError(
            f"This check asked for the {stage_word(request.root.stage)} stage. The server says run "
            f"{answer.run_id} does not expect the {stage_word(answer.stage)} stage and issued no run token. The CLI "
            "stops."
        )
    return answer


def _limit_reached(answer: RunLimitReachedResponse, stage: str) -> str:
    """Why the server opened no run, when the limit resets, and what still works. It names no plan and no price,
    because a pipeline's log may be public. A check with --local is named only for the plan stage, the one stage
    whose checks take it."""
    words = _LIMIT_WORDS.get(answer.limit)
    reached = "a limit of its Iltero plan" if words is None else f"its Iltero plan's limit on {words}"
    sentences = [
        f"While {RUN_TOKEN.purpose}, {SERVER} opened no run.",
        f"The organization has reached {reached}.",
        *(() if answer.resets_at is None else (f"The limit resets at {answer.resets_at}.",)),
        "An owner or admin of the organization can see the plan's usage in Iltero.",
        *(("A check with --local still works on a developer's machine.",) if stage == "plan" else ()),
    ]
    return " ".join(sentences)


def ask_for_run_token(
    transport: Transport, token: IdentityToken, request: RunTokenRequest
) -> RunTokenResponse | StageNotExpectedResponse:
    """The server's answer to a token request: a token for the stage ``request`` names, or word that its run does not
    expect that stage.

    Raise unless a token answer is for the run and the stage asked for, and the run expects that stage. An answer that
    the run does not expect the stage is returned for the caller to hold to the unit's record. Raise ``NotStoredError``
    when the server opened no run because of a limit.
    """
    got = transport.answered(RUN_TOKEN, token, body=request)
    if got.other is not None:
        raise NotStoredError(_limit_reached(got.other, request.root.stage))
    if got.answer is None:
        raise AssertionError("unreachable: the route returns its answer, a limit or raises")
    answer = got.answer.root
    if isinstance(answer, StageNotExpectedResponse):
        return answer
    # Registered with the log filter before anything can print it.
    get_sensitive_filter().add_value(answer.run_token)
    settings = answer.run_settings
    answered = (answer.stage, settings.stack_id, settings.environment_key, settings.application_key)
    asked_for_a_runtime_check = isinstance(request.root, RuntimeCheckRunTokenRequest)
    if (request.root.stage, *request.names()) != answered or asked_for_a_runtime_check != (
        settings.type == "runtime_check"
    ):
        raise IntegrityError("The server answered for a different run or stage from the one the CLI asked for.")
    if answer.stage not in settings.expected_stages:
        raise IntegrityError(
            f"The server answered for the {stage_word(answer.stage)} stage, which its run does not expect."
        )
    return answer
