"""Downloading the scan files that the build accepted for a deployment cites.

The build's own run scanned the image and sent the server its files. The
server's reply to a deployment names each of those files by its digest, type
and size. The CLI downloads each file once, with the run token, and accepts
it only when its bytes have exactly that size and digest.

The sizes the reply names are checked before the first download: a file, or
all the files together, may not be larger than a build can send.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Final

from iltero_schemas.canonical.common.encoding import digest
from iltero_schemas.change_types import IMAGE_BUILD
from iltero_schemas.change_types.common.evidence import JSON_MEDIA_TYPE
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.image.cited_scans import CitedField, PlatformImageScans
from iltero_schemas.models.image.deploy import AcceptedBuild
from iltero_schemas.models.image.sent_document_limits import sent_document_limits

from iltero.assurance.image.deploy.cited_scans import NamedScanFile, named_scan_files
from iltero.cloud.cited_scan_file import GET_CITED_SCAN_FILE
from iltero.cloud.credentials import RunToken
from iltero.cloud.models.cited_files import CitedScanFileNeverAccepted, CitedScanFileNoLongerHeld
from iltero.cloud.transport import Transport
from iltero.core.exceptions import EvaluatorError, IntegrityError

# The kind of document each citing field names, as the contract's limits of what a build sends name it.
_DOCUMENT_OF: Final[Mapping[CitedField, str]] = {
    "report": "image_scanner_report",
    "platform_manifest": "platform_manifest",
    "package_counts": "package_counts",
}


def fetch_cited_scan_files(transport: Transport, token: RunToken, build: AcceptedBuild | None) -> dict[str, bytes]:
    """The bytes of each scan file ``build`` cites, by digest; none when it cites no file."""
    platform_images = [] if build is None else build.vulnerability_scans or []
    named = _checked_files(platform_images)
    return {file_digest: _fetched(transport, token, cited) for file_digest, cited in named.items()}


def _checked_files(platform_images: Sequence[PlatformImageScans]) -> dict[str, NamedScanFile]:
    """Each distinct file ``platform_images`` cite, by digest, in the order they name them. Raise when one is not a
    file a build can have sent."""
    limits = sent_document_limits(IMAGE_BUILD.name, Stage.PLAN)
    largest = {str(document): limit.max_bytes for document, limit in limits.documents.items()}
    named: dict[str, NamedScanFile] = {}
    for cited in named_scan_files(platform_images):
        words, file = cited.words, cited.file
        if cited.field != "platform_manifest" and file.media_type != JSON_MEDIA_TYPE:
            raise IntegrityError(
                f"The accepted build cites {words} with the file type {file.media_type}, which the CLI does not accept."
            )
        if file.size_bytes > largest[_DOCUMENT_OF[cited.field]]:
            raise IntegrityError(f"The accepted build cites {words} with a size larger than a build can send.")
        if named.setdefault(file.digest, cited).file != file:
            raise IntegrityError(f"The accepted build cites {words} twice, with different types or sizes.")
    if sum(cited.file.size_bytes for cited in named.values()) > limits.max_stage_bytes:
        raise IntegrityError("The scan files the accepted build cites are together larger than a build can send.")
    return named


def _fetched(transport: Transport, token: RunToken, cited: NamedScanFile) -> bytes:
    """The bytes of the file ``cited`` names, once their size and digest are the ones it names."""
    got = transport.answered(GET_CITED_SCAN_FILE, token, path={"digest": cited.file.digest})
    if isinstance(got.other, CitedScanFileNoLongerHeld):
        raise EvaluatorError(
            f"The server no longer holds {cited.words}, which the accepted build cites. The CLI cannot check what "
            "the scans found. Build the image again, and deploy that build."
        )
    if isinstance(got.other, CitedScanFileNeverAccepted):
        raise IntegrityError(f"The server says it never accepted {cited.words}, which the accepted build cites.")
    if got.file is None:
        raise AssertionError("unreachable: the route answers a file, one of its two refusals, or raises")
    if len(got.file) != cited.file.size_bytes or digest(got.file) != cited.file.digest:
        raise IntegrityError(f"The server sent a different file than {cited.words}, which the accepted build cites.")
    return got.file
