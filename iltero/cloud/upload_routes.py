"""The routes a stage's upload calls: its results, resource identities, and its record with the files it cites."""

from __future__ import annotations

from typing import Any, Final

from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.iac.resource_identities import ResourceIdentities
from pydantic import BaseModel

from iltero.cloud.credentials import RunToken
from iltero.cloud.models.ingest import (
    MAX_UPLOAD_BYTES,
    AssuranceEventBatch,
    RecordSubmissionOutcome,
    SubmissionOutcome,
)
from iltero.cloud.route import FilesForm, Route
from iltero.cloud.sent_files import LARGEST_REQUEST
from iltero.cloud.transport import SERVER

# The statuses an upload can get: the answer, a body the server could not read, a refusal, no length, too large,
# a limit, and a server that cannot answer now.
_UPLOAD_STATUSES: Final = frozenset({200, 400, 401, 411, 413, 429, 503})
# A batch of results may also be refused for naming another run. The resource identities document and the record
# are answered with a rejected result for that instead.
_ANOTHER_RUN: Final = 403
# The largest answer to an upload: one short result for each of the most results one batch may hold.
OUTCOME_CAP: Final = 2 * 1024 * 1024


def _upload(
    name: str,
    purpose: str,
    path: str,
    request: type[BaseModel],
    statuses: frozenset[int],
    with_files: FilesForm[SubmissionOutcome] | None = None,
) -> Route[Any, SubmissionOutcome, RunToken, Any]:
    return Route(
        name=name,
        purpose=purpose,
        peer=SERVER,
        method="POST",
        path=path,
        credential=RunToken,
        query=None,
        request=request,
        answer=SubmissionOutcome,
        success=200,
        statuses=statuses,
        answer_cap=OUTCOME_CAP,
        idempotent=True,
        body_is_file=False,
        other_answers={},
        request_cap=MAX_UPLOAD_BYTES,
        with_files=with_files,
    )


UPLOAD_EVENTS: Final = _upload(
    "upload_events",
    "sending the stage's results",
    "assurance/events",
    AssuranceEventBatch,
    _UPLOAD_STATUSES | {_ANOTHER_RUN},
)
UPLOAD_RESOURCE_IDENTITIES: Final = _upload(
    "upload_resource_identities",
    "sending the resource identities",
    "assurance/resource/identities",
    ResourceIdentities,
    _UPLOAD_STATUSES,
)
# The record is sent as its JSON, or, when its stage sends files, as one multipart body with the files after it.
UPLOAD_RECORD: Final = _upload(
    "upload_record",
    "sending the record",
    "assurance/records",
    CAR,
    _UPLOAD_STATUSES,
    FilesForm(RecordSubmissionOutcome, LARGEST_REQUEST.max_parts, LARGEST_REQUEST.max_body_bytes),
)
