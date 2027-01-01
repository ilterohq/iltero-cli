"""The help of each image option that is about a scanner's files, word for word."""

from __future__ import annotations

import pytest

from iltero.commands.image import options, scan_options

LOCAL = "In a local run only, at the plan stage: "
HELP = {
    "SCANNER": (
        f"{LOCAL}the scanner that wrote a --scanner-report, grype or trivy. Give them in the same order as the "
        "reports. Repeatable.",
        "The scanner that wrote a --scanner-report, grype or trivy. Give them in the same order as the reports. "
        "Repeatable.",
    ),
    "SCANNER_PACKAGE_LIST": (
        f"{LOCAL}the CycloneDX package list Grype wrote beside a Grype report. Repeatable.",
        "The CycloneDX package list Grype wrote beside a Grype report. Repeatable.",
    ),
    "VULNERABILITY_DATABASE_METADATA": (
        f"{LOCAL}the metadata.json of the Trivy vulnerability database the scan used.",
        "The metadata.json of the Trivy vulnerability database the scan used.",
    ),
    "JAVA_DATABASE_METADATA": (
        f"{LOCAL}the metadata.json of the Trivy Java database the scan used.",
        "The metadata.json of the Trivy Java database the scan used.",
    ),
}


@pytest.mark.parametrize("name", HELP)
def test_the_help_of_a_scan_file_option_reads_as_expected(name: str) -> None:
    assert (getattr(options, name).help, getattr(scan_options, name).help) == HELP[name]
