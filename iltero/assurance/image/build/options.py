"""The options only an image build is checked with: the image, and the files the pipeline gave about it."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from iltero.assurance.image.vulnerability_scans.given_files import ScanFilePaths


@dataclass(frozen=True)
class ImageOptions:
    """The image options of ``image check`` as given. An option that was not given is ``None`` or empty."""

    # ``--image``, as given: ``repository[:tag]@sha256:<digest>``.
    image: str
    build_metadata: Path | None
    image_index: Path | None
    attestation: Path | None
    # The test reports, in the order given.
    test_reports: tuple[Path, ...]
    # ``--image-layout``: the folder of the image as a registry holds it, which also gives the index.
    image_layout: Path | None
    # The vulnerability scan files the pipeline gave.
    scans: ScanFilePaths
    # ``--vulnerability-database-age-limit-days``: how old a scan's database may be, in days.
    age_limit_days: int | None
