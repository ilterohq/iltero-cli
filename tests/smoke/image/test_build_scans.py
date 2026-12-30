"""``iltero image check --stage plan`` with the real pinned evaluator, on the vulnerability scans a pipeline gave.

The scans are the contract's captured reports of the Wolfi base image. The stage reads the time the databases were
built against a fixed clock, so the scans stay within their age limit.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from iltero.assurance.car.loaded_record import load_record
from iltero.core.exit_codes import ExitCode
from tests.conftest import own
from tests.image_scans import WOLFI, Scanned, require_image_scanners, wolfi_index
from tests.smoke.conftest import OVERRIDE, requires_opa
from tests.smoke.image.test_build import ALL_PLATFORMS_SCANNED_AT_BUILD

pytestmark = requires_opa


@pytest.fixture
def scanned(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Scanned:
    if OVERRIDE:  # the root fixtures clear it; the command reads it as a setting
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)
    return Scanned(tmp_path, monkeypatch, capsys, linked=False, index=wolfi_index(), evaluator=True)


def _status(scanned: Scanned) -> tuple[str, str | None]:
    car = load_record(scanned.unit()).car
    (event,) = [event for event in car.events if event.assertion.id == own(ALL_PLATFORMS_SCANNED_AT_BUILD)]
    return event.evaluation.status, event.evaluation.status_reason


def test_every_platform_image_scanned_holds_when_each_is_scanned(scanned: Scanned) -> None:
    require_image_scanners(scanned.project, "[{any_of: [grype]}]")
    code, output = scanned.check(*WOLFI)
    assert code != ExitCode.COVERAGE_GAP, output
    assert _status(scanned) == ("pass", None)


def test_a_required_image_scanner_with_no_report_fails_the_scan_check_and_is_no_coverage_gap(scanned: Scanned) -> None:
    require_image_scanners(scanned.project, "[{any_of: [grype]}]")
    code, output = scanned.check()
    assert code != ExitCode.COVERAGE_GAP, output
    assert _status(scanned) == ("fail", None)
    # The one gap counts the commit check, which only a server decides.
    assert [gap.kind for gap in load_record(scanned.unit()).car.coverage.gaps] == ["value_only_a_server_supplies"]
