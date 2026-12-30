"""What the image build and the external image scan both say about an image's platforms and its scans.

Both records keep the image's raw index, and both name the platform images it lists. Both report how many of those
platform images a vulnerability scan read, and which scanners ran.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Final

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.image.naming import platform_digests_of
from iltero_schemas.models.image.vulnerability_scans import VulnerabilityScans

from iltero.assurance.car.loaded_record import Problem, Record
from iltero.assurance.car.record_package import read_member
from iltero.assurance.car.report.display import scanner_words
from iltero.assurance.car.report.words import stage_name
from iltero.assurance.image.scan_notes import clean
from iltero.assurance.run.explain import plural
from iltero.core.exceptions import IlteroError

OTHER_PLATFORMS: Final = Problem("change.platform_digests", "are not the platforms the kept index lists")


def kept_file(record: Record, ref_id: str) -> bytes | None:
    """The bytes of a file the record keeps, by its name in the register; ``None`` when they cannot be read here.

    A file the record cites and that cannot be read is reported where every cited file is checked.
    """
    ref = next((ref for ref in record.car.evidence_refs if ref.ref_id == ref_id), None)
    if ref is None:
        return None
    try:
        return read_member(record.root, ref.path)
    except IlteroError:
        return None


def platform_problems(record: Record, index_ref: str | None, platform_digests: Sequence[str]) -> list[Problem]:
    """What the record says of the image's platform digests that the kept index does not."""
    index = None if index_ref is None else kept_file(record, index_ref)
    if index is None:
        return []
    try:
        listed = platform_digests_of(index)
    except ValueError:
        return [OTHER_PLATFORMS]
    return [] if listed == platform_digests else [OTHER_PLATFORMS]


def platforms_phrase(platform_digests: Sequence[str]) -> str:
    """How many platforms the record names, or that the image was pushed as one manifest."""
    if platform_digests:
        return f"{plural(len(platform_digests), 'platform', 'platforms')} read from the kept index"
    return "pushed as one manifest, with no index"


def platform_images_read(scans: VulnerabilityScans | None, platform_digests: Sequence[str]) -> str:
    """How many of the image's platform images a vulnerability scan read."""
    read = {each.platform_digest for each in scans.scans if each.scan_read} if scans is not None else set()
    # Every platform image counts, whether a scan names it or not; an image pushed as one manifest is one.
    images = len(platform_digests) or 1
    return f"{len(read)} of {plural(images, 'platform image', 'platform images')} read by a vulnerability scan"


def kept_scan_lines(scans: VulnerabilityScans | None) -> tuple[str, ...]:
    """One line for each scan whose report the plan stage kept: the scanner, its version and the platform image."""
    return tuple(
        f"{stage_name(Stage.PLAN)} stage: {scanner_words(each.tool)} {clean(each.run_details.tool_version)} scan "
        f"of platform image {clean(each.platform_digest)}"
        for each in (scans.scans if scans is not None else [])
        if each.run_details is not None
    )
