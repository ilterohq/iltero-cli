"""The route that serves a build run's statement: the statement itself, or word that it is not ready or never made."""

from __future__ import annotations

from typing import Any, Final

from iltero_schemas.statement import MAX_RUN_STATEMENT_BYTES

from iltero.cloud.credentials import IdentityToken
from iltero.cloud.file_answers import FileAnswer
from iltero.cloud.models.runs import RunStatementNotMade, RunStatementPending
from iltero.cloud.route import Route
from iltero.cloud.transport import SERVER

# The statuses a statement request can get: the statement, not ready yet, a refusal, a final "no statement", a limit,
# and a server that cannot answer now.
_STATEMENT_STATUSES: Final = frozenset({200, 202, 401, 409, 429, 503})
_READY: Final = 200
_PENDING: Final = 202
_NOT_MADE: Final = 409

GET_RUN_STATEMENT: Final[Route[Any, FileAnswer, IdentityToken, RunStatementPending | RunStatementNotMade]] = Route(
    name="get_run_statement",
    purpose="asking for the run's statement",
    peer=SERVER,
    method="GET",
    path="runs/{run_id}/statement",
    credential=IdentityToken,
    query=None,
    request=None,
    answer=FileAnswer,
    success=_READY,
    statuses=_STATEMENT_STATUSES,
    answer_cap=MAX_RUN_STATEMENT_BYTES,
    idempotent=True,
    body_is_file=False,
    other_answers={_PENDING: RunStatementPending, _NOT_MADE: RunStatementNotMade},
    request_cap=None,
)
