"""What a runtime check's job sends the server for one file, and what the server answers for files and records.

The messages are the server's, and the CLI keeps this copy of them. A file's answer says that the file was received.
"""

from __future__ import annotations

from typing import Annotated, Literal

from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.fields import Digest, FileName, Timestamp, UnitName, Uuid
from iltero_schemas.models.common.run_statement_gaps import RecordNotCheckedReason
from pydantic import Field

from iltero.cloud.models.ingest import EventResult, RejectReason, SubmissionOutcome

# What each file of a runtime check is.
RuntimeFileKind = Literal[
    "runtime_report",
    "runtime_observations",
    "runtime_unresolved",
    "runtime_evaluations",
    "runtime_resolutions",
]
# The reasons only a runtime check's record is refused with.
RuntimeRecordRejectReason = Literal[
    "kept_files_do_not_match",
    "scanner_documents_for_an_empty_reading",
    "applied_identities_differ",
    "unresolved_resources_differ",
    "reading_of_an_account_not_expected",
    "scanner_report_refused",
]
RuntimeRejectReason = RejectReason | RuntimeRecordRejectReason


class RuntimeFileQuery(StrictModel):
    """Which file of a runtime check an upload is."""

    kind: RuntimeFileKind
    unit: UnitName
    # The file's name in the record, without its directories.
    name: FileName


class RuntimeFileReceipt(StrictModel):
    """The server's answer to one file: it was received, or received again."""

    api_version: Literal["iltero.com/v1"] = Field(alias="apiVersion")
    kind: Literal["RuntimeFileReceipt"]
    submission_id: Uuid
    received_at: Timestamp
    body_digest: Digest
    size: Annotated[int, Field(ge=0)]
    answer: Literal["received", "duplicate"]


class RuntimeRecordPending(StrictModel):
    """The record was received and has no answer yet. Ask again after ``retry_after_seconds``."""

    api_version: Literal["iltero.com/v1"] = Field(alias="apiVersion")
    kind: Literal["RuntimeRecordPending"]
    submission_id: Uuid
    received_at: Timestamp
    body_digest: Digest
    retry_after_seconds: Annotated[int, Field(ge=1)]


class RuntimeEventResult(EventResult):
    """The one result of a runtime check's record, whose reason may also be one only such a record is refused with."""

    reason: RuntimeRejectReason | None  # type: ignore[assignment]


class RuntimeSubmissionOutcome(SubmissionOutcome):
    """The server's answer to a runtime check's record as kept."""

    # The server sends exactly one result, so another number is an answer the CLI cannot read.
    results: Annotated[list[RuntimeEventResult], Field(min_length=1, max_length=1)]  # type: ignore[assignment]


class RuntimeRecordAnswer(StrictModel):
    """The server's final answer to a runtime check's record."""

    api_version: Literal["iltero.com/v1"] = Field(alias="apiVersion")
    kind: Literal["RuntimeRecordAnswer"]
    submission_id: Uuid
    status: Literal["accepted", "refused", "not_checked"]
    outcome: RuntimeSubmissionOutcome | None
    not_checked_reason: RecordNotCheckedReason | None
