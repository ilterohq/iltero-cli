"""The routes a runtime check's job calls with its run token: one per file, the record, and the record's answer."""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Any, Final

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.change_type import IAC_RUNTIME_CHECK_ACTIVITY
from iltero_schemas.models.common.sent_documents import RECORD_LIMITS
from iltero_schemas.models.iac.runtime_evaluation_files import BYTES_PER_FILE
from iltero_schemas.models.iac.runtime_resolutions import READ_DOCUMENT_LIMITS
from iltero_schemas.models.iac.sent_document_limits import sent_document_limits

from iltero.cloud.credentials import RunToken
from iltero.cloud.iac.runtime_models import (
    RuntimeFileKind,
    RuntimeFileQuery,
    RuntimeFileReceipt,
    RuntimeRecordAnswer,
    RuntimeRecordPending,
)
from iltero.cloud.route import Route
from iltero.cloud.transport import SERVER

_SENT = sent_document_limits(IAC_RUNTIME_CHECK_ACTIVITY, Stage.RUNTIME).documents
# The largest file of each kind the server accepts, in bytes, as the contract sets it.
FILE_BYTE_LIMITS: Final[Mapping[RuntimeFileKind, int]] = MappingProxyType(
    {
        "runtime_report": _SENT["scanner_report"].max_bytes,
        "runtime_observations": _SENT["scanner_observations"].max_bytes,
        "runtime_unresolved": READ_DOCUMENT_LIMITS["unresolved_resources"].max_bytes,
        "runtime_evaluations": BYTES_PER_FILE,
        "runtime_resolutions": BYTES_PER_FILE,
    }
)
# The largest answer about a file or a record: one short document.
_ANSWER_CAP: Final = 64 * 1024

# What the server's answers mean at these routes.
_REFUSED_RUN: Final = (
    "refused the run token. The run has ended, a newer attempt of the job replaced it, or the token has expired."
)
_NO_RUNTIME_CHECKS: Final = "does not accept runtime checks. Ask whoever runs the server to turn them on."
_OTHER_REPORT: Final = (
    "already holds a different report for this unit in this run. Re-run all jobs, including the scan job."
)
_NO_SUCH_RECORD: Final = "answered that it has no such record for this unit. Report it to whoever runs the server."

UPLOAD_RUNTIME_FILE: Final[Route[Any, RuntimeFileReceipt, RunToken, Any]] = Route(
    name="upload_runtime_file",
    purpose="sending a file of the runtime check",
    peer=SERVER,
    method="POST",
    path="assurance/runtime/files",
    credential=RunToken,
    query=RuntimeFileQuery,
    request=None,
    answer=RuntimeFileReceipt,
    success=200,
    statuses=frozenset({200, 400, 401, 403, 404, 409, 411, 413, 422, 429, 503}),
    answer_cap=_ANSWER_CAP,
    idempotent=True,
    body_is_file=True,
    other_answers={},
    request_cap=max(FILE_BYTE_LIMITS.values()),
    status_errors={401: _REFUSED_RUN, 404: _NO_RUNTIME_CHECKS, 409: _OTHER_REPORT},
)
UPLOAD_RUNTIME_RECORD: Final[Route[CAR, RuntimeRecordAnswer, RunToken, RuntimeRecordPending]] = Route(
    name="upload_runtime_record",
    purpose="sending the record of the runtime check",
    peer=SERVER,
    method="POST",
    path="assurance/runtime/records",
    credential=RunToken,
    query=None,
    request=CAR,
    answer=RuntimeRecordAnswer,
    success=200,
    statuses=frozenset({200, 202, 400, 401, 404, 411, 413, 429, 503}),
    answer_cap=_ANSWER_CAP,
    idempotent=True,
    body_is_file=False,
    other_answers={202: RuntimeRecordPending},
    request_cap=RECORD_LIMITS.max_bytes,
    status_errors={401: _REFUSED_RUN, 404: _NO_RUNTIME_CHECKS},
)
GET_RUNTIME_RECORD_ANSWER: Final[Route[Any, RuntimeRecordAnswer, RunToken, RuntimeRecordPending]] = Route(
    name="get_runtime_record_answer",
    purpose="asking for the answer to the record of the runtime check",
    peer=SERVER,
    method="GET",
    path="assurance/runtime/records/{submission_id}",
    credential=RunToken,
    query=None,
    request=None,
    answer=RuntimeRecordAnswer,
    success=200,
    statuses=frozenset({200, 202, 401, 404, 429, 503}),
    answer_cap=_ANSWER_CAP,
    idempotent=True,
    body_is_file=False,
    other_answers={202: RuntimeRecordPending},
    request_cap=None,
    status_errors={401: _REFUSED_RUN, 404: _NO_SUCH_RECORD},
)
