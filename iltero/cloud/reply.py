"""Downloading the reply of the run token's run and stage, and accepting it only for this run.

A check at a stage that reads the server's reply needs parts only the server
holds, such as who approved the change, or the commit it verified for a
build. The CLI asks for them with the stage's run token, for one unit and the
content its record checked: a plan, or an image by repository and digest. The
first request for a unit fixes that content for the whole run, so the server
refuses a reply for other content later. The CLI accepts the reply only when
it names the run, the stage, and the stack and environment, or the
application, the run was opened for. Anything else is an integrity failure,
never a reason to evaluate without it.
"""

from __future__ import annotations

from typing import Any, Final

from iltero_schemas.canonical import digest_of
from iltero_schemas.models.common.fields import nanoseconds_between
from iltero_schemas.models.common.run_settings_values import ChangeAuthorApprovals
from iltero_schemas.models.common.server_held_parts import Authorship
from iltero_schemas.models.iac.apply_job_details import ApplyJobDetails

from iltero.assurance.server_reply import NOT_SUPPLIED, StageReply
from iltero.cloud.credentials import RunToken
from iltero.cloud.models.reply import MAX_REPLY_REQUEST_BYTES, REPLY_ANSWER_CAP, AssuranceReply, ReplyRequest
from iltero.cloud.models.runs import RunTermsResponse
from iltero.cloud.route import Route
from iltero.cloud.transport import SERVER, Transport
from iltero.cloud.transport_errors import RefusedError, ServerDefectError
from iltero.core.exceptions import IntegrityError

# What an approval's authorship says when the approver is an author the run's settings permit.
AUTHOR_PERMITTED_BY_POLICY: Final[Authorship] = "author_permitted_by_policy"
# The setting under which the server leaves out approvals by an author of the change.
AUTHOR_APPROVALS_NOT_COUNTED: Final[ChangeAuthorApprovals] = "not_counted"

GET_REPLY: Final[Route[ReplyRequest, AssuranceReply, RunToken, Any]] = Route(
    name="get_reply",
    purpose="fetching the reply of the run",
    peer=SERVER,
    # The request is a read. It is a POST because it carries structured content, and sending it again returns the
    # same change's reply.
    method="POST",
    path="assurance/replies",
    credential=RunToken,
    query=None,
    request=ReplyRequest,
    answer=AssuranceReply,
    success=200,
    statuses=frozenset({200, 400, 401, 411, 413, 429, 503}),
    answer_cap=REPLY_ANSWER_CAP,
    idempotent=True,
    body_is_file=False,
    other_answers={},
    request_cap=MAX_REPLY_REQUEST_BYTES,
)


def fetch_reply(transport: Transport, token: RunToken, terms: RunTermsResponse, request: ReplyRequest) -> StageReply:
    """Download the reply of the token's run and stage for ``request``. Return it once ``run_reply`` accepts it."""
    try:
        exchange = transport.exchange(GET_REPLY, token, body=request)
    except RefusedError as exc:
        raise RefusedError(
            f"{exc.message} The run may already hold other content for unit {request.unit}, such as another "
            "plan or image. New content requires a new run."
        ) from None
    return run_reply(exchange.answer, exchange.received, terms)


def run_reply(reply: AssuranceReply, received: Any, terms: RunTermsResponse) -> StageReply:
    """``reply`` as a stage reads it. Raise ``IntegrityError`` unless it is of the run, the stage, and the stack and
    environment or the application of ``terms``. Raise ``ServerDefectError`` if it holds an approval by an author of
    the change that the run's settings do not count.

    ``received`` is the reply as parsed from the server's answer. The stage's upload names its digest, so the
    server can match the checks it receives with the reply it served.
    """
    settings = terms.run_settings
    scope = reply.scope
    issued_for = (reply.run_id, reply.stage, scope.stack_id, scope.environment_key, scope.application_key)
    if issued_for != (
        terms.run_id,
        terms.stage,
        settings.stack_id,
        settings.environment_key,
        settings.application_key,
    ):
        raise IntegrityError(
            "The server sent a reply issued for another run, stage, stack, environment or application."
        )
    apply_job = reply.apply_job_details
    # The two times are compared as instants, so the same time written with another precision still matches.
    if isinstance(apply_job, ApplyJobDetails) and nanoseconds_between(apply_job.reply_issued_at, reply.issued_at) != 0:
        raise IntegrityError("The server's reply and its details about the apply job give different issue times.")
    if (
        settings.change_author_approvals == AUTHOR_APPROVALS_NOT_COUNTED
        and isinstance(reply.approvals, list)
        and any(approval.authorship == AUTHOR_PERMITTED_BY_POLICY for approval in reply.approvals)
    ):
        raise ServerDefectError(
            "The run's settings do not count an approval by an author of the change, but the server sent one."
        )
    return StageReply(
        approvals=NOT_SUPPLIED if reply.approvals is None else reply.approvals,
        evaluations=NOT_SUPPLIED if reply.evaluations is None else reply.evaluations,
        verified_source=NOT_SUPPLIED if reply.verified_source is None else reply.verified_source,
        attestation_outcome=NOT_SUPPLIED if reply.attestation_outcome is None else reply.attestation_outcome,
        accepted_build=reply.accepted_build,
        commit_review=NOT_SUPPLIED if reply.commit_review is None else reply.commit_review,
        apply_job_details=NOT_SUPPLIED if reply.apply_job_details is None else reply.apply_job_details,
        served_by="server",
        change_digest=reply.scope.change_digest,
        digest=digest_of(received),
        issued_at=reply.issued_at,
    )
