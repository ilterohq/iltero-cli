"""The vulnerability scans of an image build in a run the server opened. The CLI runs them itself.

The image is read from the layout the pipeline gives. Everything that can be checked without a scanner is checked
first: the layout, this computer's clock and the age of the databases.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from iltero_schemas.models.common.reference_time import ReferenceTime, taken_after_the_scans
from iltero_schemas.models.common.scanners import ILTERO_CLI, ScannerRequirement
from iltero_schemas.models.image.scanner_tools import IMAGE_SCANNER_TOOLS
from iltero_schemas.models.image.served_databases import ServedVulnerabilityDatabase
from iltero_schemas.redaction.common.policy import RedactionPolicy

from iltero.assurance.image.build.build_files import BuildFiles
from iltero.assurance.image.layout import ImageLayout, require_layers
from iltero.assurance.image.vulnerability_databases.database_runs import DatabaseInputs
from iltero.assurance.image.vulnerability_databases.served import refuse_a_database_over_the_age_limit
from iltero.assurance.image.vulnerability_scans.cli_scans import (
    CliScan,
    read_cli_scan,
    record_cli_scans,
    refuse_another_scanner_in_its_place,
)
from iltero.assurance.image.vulnerability_scans.pinned_scans import (
    PinnedScan,
    refuse_a_clock_behind_the_server,
    scan_every_platform,
)
from iltero.assurance.image.vulnerability_scans.placement import kept_manifests, refuse_an_index_without_platforms
from iltero.assurance.image.vulnerability_scans.scan_stage import StageScans, check_kept_size
from iltero.assurance.run.served_scans import ServedImageScans
from iltero.assurance.scanners.pinned import InstalledScanner
from iltero.assurance.scanners.pinned.run_values import private_folder
from iltero.core.console import print_warning
from iltero.core.exceptions import UsageError

# The folder of the stage's scratch folder that the scans work in.
SCANS_WORK_FOLDER: Final = "image-scans"
# What gets a scanner's database from outside the stage: the databases the server named, the scanner, and the folder
# to download into.
FetchDatabase = Callable[[Sequence[ServedVulnerabilityDatabase], str, Path], DatabaseInputs]


@dataclass(frozen=True)
class ScannerSupply:
    """Where the stage gets its scanners and their databases. The command gives it, because a stage opens no
    connection. ``installed`` finds a pinned scanner in the cache and checks it."""

    installed: Callable[[str], InstalledScanner]
    fetch_database: FetchDatabase


def tracked_scans(
    files: BuildFiles,
    served: ServedImageScans,
    supply: ScannerSupply,
    *,
    scratch: Path,
    policy: RedactionPolicy,
    reference_time: ReferenceTime,
    scanner_requirements: Sequence[ScannerRequirement],
) -> StageScans:
    """Scan every platform image of the build with every scanner the run requires, and return what the stage records.
    A warning names each scan that gave no report."""
    layout = _scannable_layout(files)
    refuse_a_clock_behind_the_server(reference_time.value)
    named = {tool for group in scanner_requirements for tool in group.any_of}
    tools = [tool for tool in IMAGE_SCANNER_TOOLS if tool in named]
    databases = [database for database in served.databases if database.tool in named]
    refuse_a_database_over_the_age_limit(
        databases, limit_days=served.age_limit_days, reference_time=reference_time.value
    )

    def read(scan: PinnedScan) -> CliScan:
        kept = read_cli_scan(scan, policy)
        # The stage stops now, not after the scans that are left.
        refuse_another_scanner_in_its_place(kept, scanner_requirements)
        return kept

    scans = scan_every_platform(
        layout,
        tools,
        databases,
        installed=supply.installed,
        database_inputs=lambda tool, folder: supply.fetch_database(databases, tool, folder),
        deadline=served.deadline,
        work=private_folder(scratch, SCANS_WORK_FOLDER),
        keep=read,
    )
    recorded = record_cli_scans(
        scans,
        files.platform_images,
        kept_manifests(
            files.platform_images, {image.digest: image.manifest_bytes for image in layout.platform_images}, policy
        ),
        index_bytes=0 if files.index_file is None else len(files.index_file.data),
        reference_time=reference_time.value,
        reference_time_after_the_scans=taken_after_the_scans(reference_time, (ILTERO_CLI,)),
        age_limit_days=served.age_limit_days,
        scanner_requirements=scanner_requirements,
    )
    for sentence in recorded.missing:
        print_warning(sentence)
    check_kept_size(sum(len(file.data) for file in files.all_files()), recorded.kept_files)
    return StageScans(recorded.scans.vulnerability_scans, recorded.scans.vulnerability_findings, recorded.kept_files)


def _scannable_layout(files: BuildFiles) -> ImageLayout:
    """The image layout the pipeline gave, with every layer in it and a platform named for each image of its index."""
    if files.layout is None:
        raise UsageError(
            "This run requires vulnerability scans, and the CLI scans the image from its layout. Give --image-layout, "
            "the folder of the image as an OCI image layout, in place of --image-index."
        )
    require_layers(files.layout)
    if files.index is not None:
        refuse_an_index_without_platforms(files.platform_images)
    return files.layout
