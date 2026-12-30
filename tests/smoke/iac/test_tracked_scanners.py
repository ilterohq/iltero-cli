"""The plan stage of a run the server opened runs the pinned scanner its run settings require, with the real pinned
evaluator, and reads the scanner's report with the scanner check mapping the server served.

A stand-in plays the pinned Checkov, as in the unit tests of the same flow.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from iltero_schemas.canonical import digest
from iltero_schemas.models.common.assertion import Stage

from iltero.core.exit_codes import ExitCode
from tests.smoke.conftest import OVERRIDE, requires_opa
from tests.unit.cloud.signing import MAPPING_DESCRIPTOR, pinned_mapping
from tests.unit.commands.iac.test_iac_check_tracked import Tracked, _head, _terms
from tests.unit.commands.iac.test_iac_check_tracked_scanners import CHECKOV_ONLY, _stand_in, _with_cache

pytestmark = requires_opa


@pytest.fixture
def tracked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Tracked:
    monkeypatch.setenv("ILTERO_CACHE_DIR", str(tmp_path / "cache"))
    if OVERRIDE:  # the root fixtures clear it; the command reads it as a setting
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)
    return Tracked(tmp_path, monkeypatch, capsys, evaluator=True)


def test_the_scanner_is_found_in_the_cache_the_setting_names(tracked: Tracked) -> None:
    cache = _with_cache(tracked, _stand_in(tracked.tmp_path))
    tracked.serve_terms(_terms(_head(tracked.project), scanner_requirements=CHECKOV_ONLY))
    tracked.tracked()
    # Once before the stage writes anything, and again just before the scanner starts.
    assert cache.asked == [str(tracked.tmp_path.resolve() / "cache")] * 2


def test_the_plan_stage_reads_the_reports_with_the_mapping_the_server_served(tracked: Tracked) -> None:
    """The record names only the served mapping, by its digest, its descriptor's digest and its key."""
    _with_cache(tracked, _stand_in(tracked.tmp_path))
    tracked.serve_terms(_terms(_head(tracked.project), scanner_requirements=CHECKOV_ONLY))
    code, output = tracked.tracked()
    # The record is written and sent with the files the stage read the reports with. A check with no decision gives 3.
    assert code == ExitCode.INDETERMINATE, output
    assert "Sent the unit's record with 3 files." in " ".join(output.split()), output
    scanners = tracked.record().stages[Stage.PLAN].scanners
    assert scanners is not None
    (used,) = scanners.scanner_check_mappings
    pinned = pinned_mapping(MAPPING_DESCRIPTOR)
    assert (used.origin, used.id, used.file_path) == ("served", pinned["id"], None)
    assert (used.digest, used.descriptor_digest, used.key_id) == (
        pinned["digest"],
        pinned["descriptor_digest"],
        pinned["key_id"],
    )
    # The kept copy is the mapping the server served, byte for byte in its canonical form.
    copy = tracked.tmp_path / "out" / used.copy_path
    assert digest(copy.read_bytes()) == pinned["digest"]
