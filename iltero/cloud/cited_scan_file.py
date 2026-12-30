"""The route that gives a scan file cited by the build the server accepted for a deployment."""

from __future__ import annotations

from typing import Any, Final

from iltero_schemas.models.image.sent_document_limits import KEPT_SCANNER_REPORT_LIMITS

from iltero.cloud.credentials import RunToken
from iltero.cloud.file_answers import JSON_ANSWER, RawFileAnswer
from iltero.cloud.models.cited_files import CitedScanFileNeverAccepted, CitedScanFileNoLongerHeld
from iltero.cloud.route import Route
from iltero.cloud.transport import SERVER

_NEVER_ACCEPTED: Final = 409
_NO_LONGER_HELD: Final = 410

GET_CITED_SCAN_FILE: Final[
    Route[Any, RawFileAnswer, RunToken, CitedScanFileNeverAccepted | CitedScanFileNoLongerHeld]
] = Route(
    name="get_cited_scan_file",
    purpose="downloading a scan file of the accepted build",
    peer=SERVER,
    method="GET",
    path="assurance/image/scan/files/{digest}",
    credential=RunToken,
    query=None,
    request=None,
    answer=RawFileAnswer,
    success=200,
    statuses=frozenset({200, 401, 404, _NEVER_ACCEPTED, _NO_LONGER_HELD, 429, 503}),
    # A scanner's report is the largest kind of file a build cites.
    answer_cap=KEPT_SCANNER_REPORT_LIMITS.max_bytes,
    idempotent=True,
    body_is_file=False,
    other_answers={_NEVER_ACCEPTED: CitedScanFileNeverAccepted, _NO_LONGER_HELD: CitedScanFileNoLongerHeld},
    request_cap=None,
    # A refusal is JSON, whatever the file is.
    headers={"Accept": f"{RawFileAnswer.media_type}, {JSON_ANSWER}"},
)
