"""Which files a stage sends with its record, and what one request may carry, by the record's change type.

The contract has one set of functions for the files of an infrastructure change and one for the files of an image. This
module is the one place that chooses between them, so the rest of the upload is the same for both.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final

from iltero_schemas.change_types import ACTIVITIES
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.change_type import (
    IAC_CHANGE_TYPE,
    IMAGE_BUILD_ACTIVITY,
    IMAGE_RELEASE_TYPE,
    ActivityName,
)
from iltero_schemas.models.common.document_names import DocumentName
from iltero_schemas.models.common.record_files import EvidenceRef
from iltero_schemas.models.common.sent_documents import RECORD_LIMITS, read_sent_document
from iltero_schemas.models.iac import sent_document_limits as iac_limits
from iltero_schemas.models.iac import stage_files as iac_stage_files
from iltero_schemas.models.image import sent_document_limits as image_limits
from iltero_schemas.models.image import stage_files as image_stage_files
from iltero_schemas.redaction.image.sent_documents import check_sent_document

from iltero.cloud.multipart import MultipartLimits

_KIBIBYTE: Final = 1024
_MEBIBYTE: Final = 1024 * _KIBIBYTE
# The most bytes of files the stages of an infrastructure change send together.
_IAC_FILE_BYTES: Final = 12 * _MEBIBYTE
# The most bytes of files the plan stage of an image build sends together.
_IMAGE_FILE_BYTES: Final = image_limits.sent_document_limits(IMAGE_BUILD_ACTIVITY, Stage.PLAN).max_stage_bytes
# The most parts of an image's request: the record, then every file its stage may send.
_IMAGE_PARTS: Final = 1 + image_limits.MOST_FILES_AN_IMAGE_STAGE_SENDS
# What the server allows for the headers and the delimiter of one part of an image's request.
_IMAGE_PART_FRAMING_BYTES: Final = _KIBIBYTE + 128


@dataclass(frozen=True)
class SentFiles:
    """How the stages of one change type send files with their records."""

    # Each file the stage sends, by its kind, in the order it sends them.
    listed: Callable[[CAR, Stage], list[tuple[DocumentName, EvidenceRef]]]
    # The names of those files, split into the ones within the limits and the ones over a limit.
    within_limits: Callable[[CAR, Stage], tuple[tuple[str, ...], tuple[str, ...]]]
    # Reads one file before it is sent. Raises ``SentDocumentError`` for one that must not be sent.
    read: Callable[[CAR, Stage, EvidenceRef, bytes], object]
    # The most one request with files may hold.
    request: MultipartLimits


def _read_iac_file(car: CAR, stage: Stage, entry: EvidenceRef, content: bytes) -> object:
    """Read one file of an infrastructure change's record, in canonical JSON and within the limits of its kind. The
    stage redacted it when it wrote it, and the redaction policy is not run over it again here."""
    kinds = {ref.ref_id: kind for kind, ref in iac_stage_files.sent_documents(car, stage)}
    limits = iac_limits.sent_document_limits(car.change.activity, stage).documents[kinds[entry.ref_id]]
    return read_sent_document(content, size_bytes=entry.size_bytes, named_digest=entry.digest, limits=limits)


_BY_CHANGE_TYPE: Final[Mapping[str, SentFiles]] = MappingProxyType(
    {
        IAC_CHANGE_TYPE: SentFiles(
            listed=iac_stage_files.sent_documents,
            within_limits=iac_stage_files.sent_documents_within_limits,
            read=_read_iac_file,
            # The record and at most 33 files, with 64 KiB for the delimiters and part headers.
            request=MultipartLimits(
                max_parts=34, max_body_bytes=RECORD_LIMITS.max_bytes + _IAC_FILE_BYTES + 64 * _KIBIBYTE
            ),
        ),
        IMAGE_RELEASE_TYPE: SentFiles(
            listed=image_stage_files.sent_documents,
            within_limits=image_stage_files.sent_documents_within_limits,
            read=check_sent_document,
            request=MultipartLimits(
                max_parts=_IMAGE_PARTS,
                max_body_bytes=RECORD_LIMITS.max_bytes + _IMAGE_FILE_BYTES + _IMAGE_PARTS * _IMAGE_PART_FRAMING_BYTES,
            ),
        ),
    }
)
# The most any request with files may hold, whatever the change type.
LARGEST_REQUEST: Final = MultipartLimits(
    max_parts=max(files.request.max_parts for files in _BY_CHANGE_TYPE.values()),
    max_body_bytes=max(files.request.max_body_bytes for files in _BY_CHANGE_TYPE.values()),
)


def sent_files(activity: ActivityName) -> SentFiles:
    """How the stages of a record of ``activity`` send files."""
    return _BY_CHANGE_TYPE[ACTIVITIES[activity].change_type]
