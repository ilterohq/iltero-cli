"""The raw index of an image built for several platforms, as the pipeline gave it.

An image built for several platforms is pushed as an index: a small JSON
document that lists one image per platform. The image's digest is the digest
of those exact bytes, so the CLI checks that the file is the image's index
before it reads the platforms from it. Attestation manifests a build tool
stored in the index are not platform images, and are left out.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from iltero_schemas.models.common.sent_documents import MAX_JSON_DEPTH, within_json_shape
from iltero_schemas.models.image.naming import (
    INDEX_MEDIA_TYPES,
    MAX_INDEX_BYTES,
    MAX_PLATFORM_DIGESTS,
    platform_digests_of,
)
from iltero_schemas.models.image.report_matches_platform import PlatformImage, platform_images_of
from iltero_schemas.models.image.sent_document_limits import IMAGE_INDEX_LIMITS
from iltero_schemas.models.image.vulnerability_findings_input import findings_with_no_scan

from iltero.assurance.given import GivenFile, GivenJson, given_file, read_given_json
from iltero.assurance.image.reference import ImageReference
from iltero.core.exceptions import InvalidInputError


@dataclass(frozen=True, repr=False)
class ImageIndex:
    """The image's raw index, and the digest of each platform's image it lists, in order."""

    given: GivenJson
    platform_digests: list[str]

    @property
    def file(self) -> GivenFile:
        return self.given.file


def read_index(path: Path, image: ImageReference) -> ImageIndex:
    """Read ``path`` as the raw index of ``image``. Refuse a file whose digest is not the image's."""
    data, document = read_given_json(path, max_bytes=MAX_INDEX_BYTES)
    return index_of(path, data, document, image)


def index_of(path: Path, data: bytes, document: Any, image: ImageReference) -> ImageIndex:
    """The raw index of ``image`` that ``data`` holds, read from ``path`` as ``document``. Refuse bytes that are not
    the image's index. An index given as a file, and the index of an image layout, are both checked here. The layout
    reader also reads the index for its own use."""
    media_type = document.get("mediaType") if isinstance(document, dict) else None
    if media_type not in INDEX_MEDIA_TYPES:
        raise InvalidInputError(
            f"{path}: This is not an image index. Its mediaType is not one of {', '.join(sorted(INDEX_MEDIA_TYPES))}."
        )
    given = GivenJson(given_file(path, data, media_type), document)
    if given.file.digest != image.digest:
        raise InvalidInputError(
            f"{path}: The digest of this index is {given.file.digest}, not the image's digest {image.digest}. "
            "Give the index exactly as the registry holds it."
        )
    if not within_json_shape(data, IMAGE_INDEX_LIMITS.max_values):
        raise InvalidInputError(
            f"{path}: The index holds more than {IMAGE_INDEX_LIMITS.max_values} values, or nests deeper than "
            f"{MAX_JSON_DEPTH} levels, which is more than a record may keep."
        )
    try:
        platforms = platform_digests_of(data)
    except ValueError as exc:
        raise InvalidInputError(f"{path}: {exc}") from None
    if not platforms:
        raise InvalidInputError(f"{path}: The index lists no platform image.")
    if len(platforms) > MAX_PLATFORM_DIGESTS:
        raise InvalidInputError(f"{path}: The index lists more than {MAX_PLATFORM_DIGESTS} platform images.")
    return ImageIndex(given, platforms)


def platform_images(image_digest: str, index: ImageIndex | None) -> tuple[PlatformImage, ...]:
    """Each platform image of the image, none scanned. Refuse an index the contract cannot name the platform images of,
    such as one whose platform lacks its architecture, before any run is opened."""
    data = None if index is None else index.file.data
    try:
        images = tuple(platform_images_of(image_digest, data))
        # The contract names a part of the evaluation input after each platform image. It refuses an image named
        # twice.
        findings_with_no_scan(images)
        return images
    except ValueError as exc:
        where = "the image" if index is None else str(index.file.path)
        raise InvalidInputError(f"{where}: The CLI cannot name the platform images: {exc}") from None
