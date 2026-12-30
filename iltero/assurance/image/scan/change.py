"""The record of an external image scan: the files the pipeline gave, and the ``change`` the record states.

The record names the image the run scanned by its digest, the digest of each platform image, and the raw index the
pipeline pushed. It keeps the index as given, and builds the account of the vulnerability scans from the scan files.
"""

from __future__ import annotations

from typing import Final

from iltero_schemas.change_types import EXTERNAL_IMAGE_SCAN
from iltero_schemas.change_types.image.scan import ExternalImageScan
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.image.vulnerability_scans import VulnerabilityScans

from iltero.assurance.car.build import EvidenceEntry
from iltero.assurance.image.kept_given_file import keep_given_file
from iltero.assurance.image.scan.files import INDEX_FILE, ScanFiles
from iltero.assurance.run.stage import StageFiles
from iltero.core.fs import ensure_output_dir

# The stage a scan is checked at.
STAGE: Final = Stage.PLAN
# The activity this stage belongs to: the scan of an image another party built.
ACTIVITY: Final = EXTERNAL_IMAGE_SCAN


# The name the record gives the raw index it keeps.
INDEX_REF: Final = f"{STAGE.value}/{INDEX_FILE}"


def keep_index(stage_files: StageFiles, files: ScanFiles) -> list[EvidenceEntry]:
    """Keep the raw index as the pipeline gave it. Return its register line, or none for an image pushed as one
    manifest."""
    given = files.index_file
    if given is None:
        return []
    stage_dir = ensure_output_dir(stage_files.layout.stage_dir(STAGE))
    return [keep_given_file(stage_files, given, stage_dir / INDEX_FILE, INDEX_REF)]


def external_image_scan_change(files: ScanFiles, scans: VulnerabilityScans | None) -> ExternalImageScan:
    """The record's ``change``: the image the run scanned, its platforms, and the account of its scans. A run that read
    no scan still lists each platform image as not scanned, so ``scans`` is never ``None`` here."""
    if scans is None:
        raise ValueError("an external image scan records its vulnerability scans")
    return ExternalImageScan.model_validate(
        {
            "activity": ACTIVITY.name,
            "image": {"repository": files.image.repository, "digest": files.image.digest},
            "platform_digests": files.platform_digests,
            "index_evidence_ref": None if files.index is None else INDEX_REF,
            "vulnerability_scans": scans.model_dump(mode="json", by_alias=True),
        }
    )
