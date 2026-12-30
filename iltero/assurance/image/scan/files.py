"""Every file the pipeline gave about one external image scan, read once and checked together.

A scan names an image another party built. The only files about the image are its raw index, if it has one, and the
files of its vulnerability scans. A scan has no build tool metadata file, so nothing ties a tag to a digest. The image
is named by its digest alone, and an image with no index is an image pushed as one manifest.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from iltero_schemas.models.common.scanners import ScannerRequirement
from iltero_schemas.models.image.report_matches_platform import PlatformImage
from iltero_schemas.redaction.common.policy import RedactionPolicy

from iltero.assurance.adapters._io import parse_json
from iltero.assurance.artifacts.writer import refuse_hidden_in_kept_file
from iltero.assurance.car import record_package
from iltero.assurance.file_names import check_file_names
from iltero.assurance.given import GivenFile
from iltero.assurance.image.index import ImageIndex, index_of, platform_images, read_index
from iltero.assurance.image.layout import BLOBS_FOLDER, ImageLayout, read_layout
from iltero.assurance.image.reference import ImageReference, image_reference
from iltero.assurance.image.vulnerability_scans.given_files import GivenScanFiles, ScanFilePaths, read_scan_files
from iltero.core.exceptions import UsageError

# The name the record keeps the raw index under, in the stage's directory.
INDEX_FILE = "image-index.json"


@dataclass(frozen=True)
class ScanOptions:
    """The options of ``image scan`` that name the image and its files, as given."""

    # ``--image``, read by ``scanned_image``.
    image: ImageReference
    image_index: Path | None
    image_layout: Path | None
    scans: ScanFilePaths
    age_limit_days: int | None


@dataclass(frozen=True, repr=False)
class ScanFiles:
    """The image a scan names, and every file the pipeline gave about it, read and checked."""

    image: ImageReference
    index: ImageIndex | None
    # Each platform image the index lists, or the image itself when it was pushed as one manifest.
    platform_images: tuple[PlatformImage, ...]
    # The image layout the pipeline gave, if any: it holds the platform images' manifests.
    layout: ImageLayout | None
    scan_files: GivenScanFiles
    age_limit_days: int | None

    @property
    def platform_digests(self) -> list[str]:
        """The digest of each platform's image, in order; empty for an image pushed as one manifest."""
        return [] if self.index is None else list(self.index.platform_digests)

    @property
    def index_file(self) -> GivenFile | None:
        """The raw index as the pipeline gave it; ``None`` for an image pushed as one manifest."""
        return None if self.index is None else self.index.file

    def given_bytes(self) -> int:
        """The size of the files the record keeps as the pipeline gave them, not counting the scan files."""
        return 0 if self.index is None else len(self.index.file.data)


def scanned_image(text: str) -> ImageReference:
    """``--image`` as the image a scan names. Refuse a tag: the record names none, because nothing ties a tag to a
    digest."""
    image = image_reference(text)
    if image.tag is not None:
        raise UsageError(
            f"--image {text!r}: The record of a scan names no tag, because nothing ties a tag to a digest. "
            "Name the image by its digest, as repository@sha256:<digest>."
        )
    return image


def require_a_scanner(scans: ScanFilePaths, requirements: Sequence[ScannerRequirement]) -> None:
    """Refuse a scan that records nothing: no scanner report was given and the project requires no image scanner. The
    record must hold at least one scan, or a scanner the project requires and no report read."""
    if not (scans.reports or requirements):
        raise UsageError(
            "A scan records what the scanners found. Give --scanner and --scanner-report, or require an image scanner "
            "in assertions.image_scanner_requirements."
        )


def _check_options(options: ScanOptions) -> None:
    """Refuse, before any file is read, options that do not fit together."""
    if options.image_layout is not None and options.image_index is not None:
        raise UsageError("--image-layout holds the image's index. Give --image-layout or --image-index, not both.")
    scans = options.scans
    check_file_names({"--image-index": options.image_index})
    given = [options.image_index, *(path for _, path in scans.reports), *scans.package_lists]
    given.extend(scans.trivy_database_metadata.values())
    if (
        sum(path.stat().st_size for path in given if path is not None and path.is_file())
        > record_package.MAX_GIVEN_BYTES
    ):
        raise UsageError(
            f"The files given hold more than {record_package.MAX_GIVEN_BYTES} bytes together, "
            "which is more than a record can keep."
        )


def _check_distinct(index: GivenFile, scans: GivenScanFiles) -> None:
    """Refuse a scan file that has the content of the index. Each file is given once."""
    every = [report.file for report in scans.reports] + list(scans.package_lists)
    for given in every + list(scans.trivy_database_metadata.values()):
        if given.digest == index.digest:
            raise UsageError(f"{given.path} and {index.path} have the same content. Give each file once.")


def _scan_index(options: ScanOptions, image: ImageReference, layout: ImageLayout | None) -> ImageIndex | None:
    """The image's index: the file given, the one in the image layout, or none for an image pushed as one manifest."""
    if layout is not None and layout.index_bytes is not None:
        name = layout.folder.joinpath(*BLOBS_FOLDER, image.digest.removeprefix("sha256:"))
        return index_of(
            name, layout.index_bytes, parse_json(layout.index_bytes, str(name), markers_allowed=False), image
        )
    return None if options.image_index is None else read_index(options.image_index, image)


def read_scan_image_files(options: ScanOptions, policy: RedactionPolicy) -> ScanFiles:
    """Read and check every file the pipeline gave about the image ``options.image``."""
    image = options.image
    _check_options(options)
    layout = None if options.image_layout is None else read_layout(options.image_layout, image.digest, policy)
    index = _scan_index(options, image, layout)
    files = ScanFiles(
        image=image,
        index=index,
        platform_images=platform_images(image.digest, index),
        layout=layout,
        scan_files=read_scan_files(options.scans),
        age_limit_days=options.age_limit_days,
    )
    if index is not None:
        refuse_hidden_in_kept_file(index.given.document, policy, index.file.path)
        _check_distinct(index.file, files.scan_files)
    return files
