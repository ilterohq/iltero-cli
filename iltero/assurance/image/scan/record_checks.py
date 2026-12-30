"""What ``record verify`` checks of an external image scan's record against the files the record keeps.

The record names the platform images of the scanned image. Anyone who edits the record could change them and repair
every digest in it, so the CLI reads them again from the raw index the record keeps and compares.
"""

from __future__ import annotations

from iltero_schemas.change_types.image.scan import ExternalImageScan
from iltero_schemas.models.common.car import CAR

from iltero.assurance.car.loaded_record import Problem, Record
from iltero.assurance.image.platform_index import platform_images_read, platform_problems, platforms_phrase


def external_image_scan_problems(record: Record) -> list[Problem]:
    """What the record says of the scanned image's platform digests that the kept index does not. Empty for any other
    record."""
    scan = record.car.change
    if not isinstance(scan, ExternalImageScan) or scan.index_evidence_ref is None:
        return []
    return platform_problems(record, scan.index_evidence_ref, scan.platform_digests)


def scanned_image_line(car: CAR) -> str | None:
    """What the record says about the image the run scanned; ``None`` for a record of another activity."""
    scan = car.change
    if not isinstance(scan, ExternalImageScan):
        return None
    platforms = platforms_phrase(scan.platform_digests)
    return f"{scan.image.repository}@{scan.image.digest}; {platforms}; no tag, as nothing ties a tag to this digest"


def scan_line(car: CAR) -> str | None:
    """What the record says about the scan itself; ``None`` for a record of another activity."""
    scan = car.change
    if not isinstance(scan, ExternalImageScan):
        return None
    return (
        "the run scanned an image another party built: the record names no build commit, no attestation and no test "
        f"report; {platform_images_read(scan.vulnerability_scans, scan.platform_digests)}"
    )
