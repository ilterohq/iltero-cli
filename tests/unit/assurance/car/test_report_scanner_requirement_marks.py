"""How a report line says the run requires a scanner."""

from __future__ import annotations

from iltero_schemas.models.common.scanners import ScannerRequirement

from iltero.assurance.car.report.scanners import _required_mark


def _group(*tools: str) -> ScannerRequirement:
    return ScannerRequirement(any_of=sorted(tools))  # type: ignore[arg-type]


def test_a_scanner_in_a_group_of_one_and_also_in_a_larger_group_is_marked_required() -> None:
    requirements = [_group("grype", "trivy"), _group("trivy")]
    assert _required_mark("trivy", requirements) == " (required)"


def test_a_scanner_only_in_larger_groups_is_marked_required_one_of_a_group() -> None:
    requirements = [_group("grype", "trivy"), _group("trivy", "checkov")]
    assert _required_mark("trivy", requirements) == " (required, one of a group)"


def test_a_scanner_in_no_group_is_not_marked() -> None:
    assert _required_mark("checkov", [_group("grype", "trivy")]) == ""
