"""The scan files an image command was given, paired and checked before any file is read."""

from __future__ import annotations

from pathlib import Path

from iltero_schemas.models.image.vulnerability_scans import JAVA_DATABASE, VULNERABILITY_DATABASE, DatabaseRole

from iltero.assurance.file_names import check_file_names
from iltero.assurance.image.vulnerability_scans.given_files import ScanFilePaths, paired_scan_reports
from iltero.config.load import LoadedConfig
from iltero.config.sources import image_scanner_requirements_of
from iltero.core.exceptions import UsageError


def scan_file_paths(
    *,
    scanner: list[str],
    scanner_report: list[Path],
    scanner_package_list: list[Path],
    vulnerability_database_metadata: Path | None,
    java_database_metadata: Path | None,
    age_limit_days: int | None,
    image_layout: Path | None,
    project: LoadedConfig | None,
) -> ScanFilePaths:
    """The scan files the pipeline gave. Refuse options that do not fit together, and file names a record cannot hold,
    before any file is read."""
    reports = paired_scan_reports(scanner, scanner_report)
    check_file_names(
        {
            "--image-layout": image_layout,
            **{f"--scanner-report {index + 1}": path for index, (_, path) in enumerate(reports)},
            **{f"--scanner-package-list {index + 1}": path for index, path in enumerate(scanner_package_list)},
            "--vulnerability-database-metadata": vulnerability_database_metadata,
            "--java-database-metadata": java_database_metadata,
        }
    )
    if age_limit_days is not None and not (reports or image_scanner_requirements_of(project)):
        raise UsageError(
            "--vulnerability-database-age-limit-days requires a vulnerability scan, and the command reads none. Give "
            "--scanner and --scanner-report, or require an image scanner in assertions.image_scanner_requirements."
        )
    database_metadata: dict[DatabaseRole, Path] = {}
    if vulnerability_database_metadata is not None:
        database_metadata[VULNERABILITY_DATABASE] = vulnerability_database_metadata
    if java_database_metadata is not None:
        database_metadata[JAVA_DATABASE] = java_database_metadata
    return ScanFilePaths(
        reports=reports, package_lists=tuple(scanner_package_list), trivy_database_metadata=database_metadata
    )
