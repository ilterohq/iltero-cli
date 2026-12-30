"""What names each file a run is expected to hold, in the terms of the run statement.

``run_store_files`` of the contract decides which files a run is expected to hold. This module only says, for each
of them, what in the run statement or in a record expects it.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from enum import StrEnum

from iltero_schemas.audit_package import RECORD_FILE_NAME
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.run_statement import RunClosePredicate


class Expected(StrEnum):
    """What expects a file. A file may be expected for several reasons."""

    ACCEPTED_RECORD = "accepted_record"
    CONFLICTING_UPLOAD = "conflicting_upload"
    REFUSED_RECORD = "refused_record"
    REFUSED_UPLOAD = "refused_upload"
    RECORD_NOT_CHECKED = "record_not_checked"
    UPLOAD_OVER_BUDGET = "upload_over_budget"
    DOCUMENT_NEVER_ACCEPTED = "document_never_accepted"
    CITED_FILE = "cited_file"
    # The record given with ``--record``, which no run statement is read for.
    GIVEN_RECORD = "given_record"


# A file expected for one of these was read as a record, so it is no larger than a record may be.
READ_AS_A_RECORD = frozenset(
    {
        Expected.ACCEPTED_RECORD,
        Expected.CONFLICTING_UPLOAD,
        Expected.REFUSED_RECORD,
        Expected.RECORD_NOT_CHECKED,
        Expected.GIVEN_RECORD,
    }
)
# A file expected only for these was sent to the server and not accepted. Nothing says that it was ever stored.
NEVER_SHOWN_STORED = frozenset({Expected.REFUSED_UPLOAD, Expected.UPLOAD_OVER_BUDGET, Expected.DOCUMENT_NEVER_ACCEPTED})


def expected_files(cars: Sequence[CAR], predicate: RunClosePredicate) -> dict[tuple[str, str], frozenset[Expected]]:
    """For each file, as its digest and path, what expects it: the run statement's ``predicate`` and the records
    ``cars`` of the run."""
    found: defaultdict[tuple[str, str], set[Expected]] = defaultdict(set)

    def record(digest: str, why: Expected) -> None:
        found[digest, RECORD_FILE_NAME].add(why)

    for unit in predicate.units:
        for stage in unit.stages:
            for accepted in stage.accepted_records:
                record(accepted.digest, Expected.ACCEPTED_RECORD)
            for digest in stage.conflicting_uploads:
                record(digest, Expected.CONFLICTING_UPLOAD)
    gaps = predicate.gaps
    for refused in gaps.refused_records:
        record(refused.digest, Expected.REFUSED_RECORD)
    for upload in gaps.refused_uploads:
        record(upload.digest, Expected.REFUSED_UPLOAD)
    for unchecked in gaps.records_not_checked:
        record(unchecked.digest, Expected.RECORD_NOT_CHECKED)
    if gaps.upload_budget_exceeded is not None:
        record(gaps.upload_budget_exceeded.received_digest, Expected.UPLOAD_OVER_BUDGET)
    for car in cars:
        for ref in car.evidence_refs:
            found[ref.digest, ref.path].add(Expected.CITED_FILE)
    for document in gaps.documents_never_accepted:
        if document.received_digest is None:
            continue
        for car in cars:
            for ref in car.evidence_refs:
                if car.unit == document.unit and ref.ref_id == document.evidence_ref:
                    found[document.received_digest, ref.path].add(Expected.DOCUMENT_NEVER_ACCEPTED)
    return {key: frozenset(why) for key, why in found.items()}
