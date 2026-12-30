"""``iltero image scan``: scan an image another party built, such as a vendor's, and write its local record under
``--out``.

The pipeline runs Trivy and Grype on each platform image and gives their files. The record names the image by its
digest and says what the scanners found in it. It names no tag, no build commit and no attestation.

A project not linked to a server runs the scan on its own. In a linked project the server opens no run for a scan, so
the scan needs ``--local``, in any CI job or outside CI. It writes a local record that is never uploaded.

The exit code is the stage's verdict.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Final

import typer
from iltero_schemas.models.common.assertion import Stage

from iltero.assurance.image.scan.change_type import ExternalImageScanChange
from iltero.assurance.image.scan.files import ScanOptions, read_scan_image_files, require_a_scanner, scanned_image
from iltero.assurance.run.origin import local_origin
from iltero.assurance.run.request import project_policy
from iltero.commands._params import CONFIG, FORMAT, Format
from iltero.commands.image import options, scan_options
from iltero.commands.image.options import RuleOptions
from iltero.commands.image.prepared import Prepared, prepare, run_stage
from iltero.commands.image.scan_options import ImageScanGiven
from iltero.commands.image.scan_paths import scan_file_paths
from iltero.config.link import link_of
from iltero.config.sources import image_scanner_requirements_of
from iltero.core.console import print_note
from iltero.core.exceptions import UsageError
from iltero.core.exit_codes import ExitCode
from iltero.core.validation import DEFAULT_UNIT

# What a scan tells its reader when it ran with --local in a project linked to a server.
LOCAL_SCAN_NOTICE: Final = "This is a local scan. Its record is a local record. It is not sent to the server."


def _require_local_in_a_linked_project(prepared: Prepared, given: ImageScanGiven) -> None:
    """Refuse a scan in a project linked to a server unless ``--local`` is given. With ``--local``, in any CI job or
    outside CI, say that the record is local."""
    if link_of(prepared.project) is None:
        return
    if not given.local:
        raise UsageError(
            "This project is linked to a server, which does not open runs for scans. To scan the image on this "
            "machine or in a CI job, add --local. A local scan writes a local record. No server holds it, and it "
            "cannot be uploaded."
        )
    print_note(LOCAL_SCAN_NOTICE)


def scan_image(prepared: Prepared, given: ImageScanGiven) -> ExitCode:
    """Scan the image and return the exit code: the stage's verdict."""
    image = scanned_image(given.image)
    _require_local_in_a_linked_project(prepared, given)
    project = prepared.project
    scans = scan_file_paths(
        scanner=given.scanner,
        scanner_report=given.scanner_report,
        scanner_package_list=given.scanner_package_list,
        vulnerability_database_metadata=given.vulnerability_database_metadata,
        java_database_metadata=given.java_database_metadata,
        age_limit_days=given.vulnerability_database_age_limit_days,
        image_layout=given.image_layout,
        project=project,
    )
    require_a_scanner(scans, image_scanner_requirements_of(project))
    files = read_scan_image_files(
        ScanOptions(
            image=image,
            image_index=given.image_index,
            image_layout=given.image_layout,
            scans=scans,
            age_limit_days=given.vulnerability_database_age_limit_days,
        ),
        project_policy(project),
    )
    outcome = run_stage(
        prepared,
        Stage.PLAN,
        unit=given.unit,
        rules=RuleOptions(
            environment=None,
            assertions=given.assertions,
            custom_policies=given.custom_policies,
            advisory=given.advisory,
            keep_scratch=given.keep_scratch,
        ),
        origin=local_origin(advisory=given.advisory),
        adapter=ExternalImageScanChange(),
        stage_options=files,
    )
    return prepared.output.finish(outcome.exit_code)


def scan(
    ctx: typer.Context,
    image: Annotated[str, scan_options.IMAGE],
    out: Annotated[Path, options.OUT],
    unit: Annotated[str, scan_options.UNIT] = DEFAULT_UNIT,
    image_index: Annotated[Path | None, scan_options.IMAGE_INDEX] = None,
    image_layout: Annotated[Path | None, scan_options.IMAGE_LAYOUT] = None,
    scanner: Annotated[list[str] | None, scan_options.SCANNER] = None,
    scanner_report: Annotated[list[Path] | None, scan_options.SCANNER_REPORT] = None,
    scanner_package_list: Annotated[list[Path] | None, scan_options.SCANNER_PACKAGE_LIST] = None,
    vulnerability_database_metadata: Annotated[Path | None, scan_options.VULNERABILITY_DATABASE_METADATA] = None,
    java_database_metadata: Annotated[Path | None, scan_options.JAVA_DATABASE_METADATA] = None,
    vulnerability_database_age_limit_days: Annotated[int | None, scan_options.AGE_LIMIT_DAYS] = None,
    config: Annotated[Path | None, CONFIG] = None,
    assertions: Annotated[list[Path] | None, options.ASSERTIONS] = None,
    custom_policies: Annotated[list[Path] | None, options.CUSTOM_POLICY] = None,
    advisory: Annotated[bool, scan_options.ADVISORY] = False,
    keep_scratch: Annotated[bool, options.KEEP_SCRATCH] = False,
    local: Annotated[bool, scan_options.LOCAL] = False,
    output_format: Annotated[Format, FORMAT] = Format.TEXT,
) -> None:
    """Record what Trivy and Grype found in an image another party built, under --out.

    Run the scanners on the image first and give the command their reports. It writes a local record.
    """
    given = ImageScanGiven(
        out=out,
        unit=unit,
        image=image,
        image_index=image_index,
        image_layout=image_layout,
        scanner=scanner or [],
        scanner_report=scanner_report or [],
        scanner_package_list=scanner_package_list or [],
        vulnerability_database_metadata=vulnerability_database_metadata,
        java_database_metadata=java_database_metadata,
        vulnerability_database_age_limit_days=vulnerability_database_age_limit_days,
        config=config,
        assertions=assertions or [],
        custom_policies=custom_policies or [],
        advisory=advisory,
        keep_scratch=keep_scratch,
        local=local,
        output_format=output_format,
    )
    prepared = prepare(ctx, out=out, unit=unit, config=config, output_format=output_format)
    raise typer.Exit(int(scan_image(prepared, given)))
