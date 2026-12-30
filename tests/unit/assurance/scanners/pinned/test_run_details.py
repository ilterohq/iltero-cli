"""What a kept report names of the scanner that wrote it."""

from __future__ import annotations

from pathlib import Path
from types import MappingProxyType

from iltero.assurance.scanners.pinned import InstalledScanner
from iltero.assurance.scanners.pinned.run_details import NO_RUN_DETAILS, RUN_DETAIL_FIELDS, run_details


def test_a_report_from_a_scanner_the_cli_ran_names_the_configuration_and_network_its_change_type_gives(
    tmp_path: Path,
) -> None:
    scanner = InstalledScanner(
        tool="trivy",
        version="0.76.2",
        digest="b" * 64,
        platform="darwin-aarch64",
        python_version=None,
        program=tmp_path / "trivy",
        program_sha256="b" * 64,
        run_values=MappingProxyType({}),
        run_file_names=MappingProxyType({}),
        exit_codes_when_ran=frozenset({0}),
    )
    assert run_details(scanner, "sha256:" + "c" * 64, "not_blocked") == {
        "scanner_digest": "sha256:" + "b" * 64,
        "scanner_platform": "darwin-aarch64",
        "python_version": None,
        "configuration_digest": "sha256:" + "c" * 64,
        "outbound_network": "not_blocked",
    }


def test_a_report_the_pipeline_gave_names_nothing_of_what_ran() -> None:
    assert dict(NO_RUN_DETAILS) == dict.fromkeys(RUN_DETAIL_FIELDS)
