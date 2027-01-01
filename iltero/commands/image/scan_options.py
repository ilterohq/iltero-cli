"""The options of ``iltero image scan``, kept apart so the command module stays short.

The words of each option are those of a scan of an image another party built. The options that read the same for every
image command are the ones in ``options``."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import typer
from iltero_schemas.models.image.scanner_tools import IMAGE_SCANNER_TOOLS
from iltero_schemas.models.image.served_databases import SCANNER_WORDS
from iltero_schemas.models.image.vulnerability_scans import MAX_VULNERABILITY_DATABASE_AGE_LIMIT_DAYS

from iltero.assurance.image.vulnerability_scanners.registry import DATABASE_METADATA_TOOL, PACKAGE_LIST_TOOL
from iltero.commands._params import Format, validated
from iltero.core.validation import validate_unit_name

# The scanner that writes a package list, and the one whose database metadata is given, as the help names them.
_LISTING_SCANNER = SCANNER_WORDS[PACKAGE_LIST_TOOL]
_METADATA_SCANNER = SCANNER_WORDS[DATABASE_METADATA_TOOL]

IMAGE = typer.Option(
    "--image",
    help="The scanned image, which another party built: repository@sha256:<digest>. Give the digest, not a tag.",
    show_default=False,
)
UNIT = typer.Option(
    "--unit",
    help="A name for this scan in the output folder. Use it when several scans share --out.",
    callback=validated(validate_unit_name, "--unit"),
)
IMAGE_INDEX = typer.Option(
    "--image-index",
    help="The image's index as the registry holds it, for an image of several platforms. Leave it out for an image "
    "of one manifest.",
    readable=False,
)
IMAGE_LAYOUT = typer.Option(
    "--image-layout",
    help="The image as an OCI image layout folder, which holds the image's index and the manifest of each platform "
    "image. Use it instead of --image-index.",
    readable=False,
)
SCANNER = typer.Option(
    "--scanner",
    help=f"The scanner that wrote a --scanner-report, {' or '.join(IMAGE_SCANNER_TOOLS)}. Give them in the same order "
    "as the reports. Repeatable.",
)
SCANNER_REPORT = typer.Option(
    "--scanner-report",
    help="A vulnerability scan report file, one for each platform image. Give one --scanner for each report, in "
    "the same order. Repeatable.",
    readable=False,
)
SCANNER_PACKAGE_LIST = typer.Option(
    "--scanner-package-list",
    help=f"The CycloneDX package list {_LISTING_SCANNER} wrote beside a {_LISTING_SCANNER} report. Repeatable.",
    readable=False,
)
VULNERABILITY_DATABASE_METADATA = typer.Option(
    "--vulnerability-database-metadata",
    help=f"The metadata.json of the {_METADATA_SCANNER} vulnerability database the scan used.",
    readable=False,
)
JAVA_DATABASE_METADATA = typer.Option(
    "--java-database-metadata",
    help=f"The metadata.json of the {_METADATA_SCANNER} Java database the scan used.",
    readable=False,
)
AGE_LIMIT_DAYS = typer.Option(
    "--vulnerability-database-age-limit-days",
    help="How many days old a scan's vulnerability database may be, from 1 to "
    f"{MAX_VULNERABILITY_DATABASE_AGE_LIMIT_DAYS}. Without it, no scan's age is judged.",
    min=1,
    max=MAX_VULNERABILITY_DATABASE_AGE_LIMIT_DAYS,
    show_default=False,
)
ADVISORY = typer.Option(
    "--advisory",
    help="Do not fail the step on a failed or undecided check. Configuration cannot set it.",
)
LOCAL = typer.Option(
    "--local",
    help="Allow a local record on this machine or in a CI job. Required in a project linked to a server. The record "
    "is not sent to the server.",
)


@dataclass(frozen=True)
class ImageScanGiven:
    """Every option of ``image scan`` as given. An option that was not given is ``None``, empty or false."""

    out: Path
    unit: str
    image: str
    image_index: Path | None
    image_layout: Path | None
    scanner: list[str]
    scanner_report: list[Path]
    scanner_package_list: list[Path]
    vulnerability_database_metadata: Path | None
    java_database_metadata: Path | None
    vulnerability_database_age_limit_days: int | None
    config: Path | None
    assertions: list[Path]
    custom_policies: list[Path]
    advisory: bool
    keep_scratch: bool
    local: bool
    output_format: Format
