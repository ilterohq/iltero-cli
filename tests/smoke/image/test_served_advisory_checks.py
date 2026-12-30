"""``iltero image check --stage plan`` in an advisory run, with the real pinned evaluator and a list of checks served.

The build gave no scan report, so the check that every platform image was scanned fails. The check that the build
ran on the commit the CI job ran on is undecided, because the build tool names no commit, so the stage exits 3 and
not 1. When the server adds the failed check to the list of checks that stop the stage in advisory mode, advisory
mode does not waive it. When it does not, advisory mode does.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from iltero_schemas.canonical.common.assertion_set import required_assertion_digest
from iltero_schemas.change_types import IMAGE_BUILD
from iltero_schemas.models.common.assertion import Stage

from iltero.assurance.evaluation.opa_binary import resolve_opa
from iltero.assurance.image import artifact_stage
from iltero.core.exit_codes import ExitCode
from tests.smoke.conftest import OVERRIDE, requires_opa
from tests.unit.commands.image.test_image_check_tracked import IMAGE_DESCRIPTOR, Build

pytestmark = requires_opa
FAILING_CHECK = "ILT.IMAGE.ARTIFACT.VULNERABILITIES.ALL_PLATFORMS_SCANNED_AT_BUILD"
ADVISORY = {"digest": "sha256:" + "5" * 64, "enforcement_mode": "advisory", "is_production": None}


def _build(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    served: list[str],
) -> Build:
    """A build run that owes only the failing check, in advisory mode, and whose server serves ``served``."""
    if OVERRIDE:  # the root fixtures clear it; the command reads it as a setting
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)
    build = Build(tmp_path, monkeypatch, capsys)
    monkeypatch.setattr(artifact_stage, "resolve_opa", resolve_opa)
    named = {FAILING_CHECK, *IMAGE_BUILD.always_evaluated[Stage.PLAN]}
    owed = [(a.id, a.version, a.digest) for a in IMAGE_DESCRIPTOR.assertions if a.id in named]
    assert len(owed) == len(named), "the served bundle holds every check the run owes"
    settings = build.terms["run_settings"]
    settings["required_assertions"] = [dict(zip(("id", "version", "digest"), item, strict=True)) for item in owed]
    settings["required_assertion_digest"] = required_assertion_digest(owed)
    settings["policy"] = ADVISORY
    settings["checks_enforced_in_advisory_mode"] = served
    return build


def test_a_failed_check_the_server_added_to_the_list_is_not_waived_in_advisory_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    build = _build(tmp_path, monkeypatch, capsys, [FAILING_CHECK])
    code, output = build.check()
    assert code == ExitCode.INDETERMINATE, output
    assert build.record().stages[Stage.PLAN].checks_enforced_in_advisory_mode == [FAILING_CHECK]
    summary = json.loads((tmp_path / "out" / "units" / "root" / "plan" / "summary.json").read_bytes())
    assert (summary["enforcement_mode"], summary["checks_enforced_in_advisory_mode"]) == ("advisory", [FAILING_CHECK])
    assert summary["exit_code"] == ExitCode.INDETERMINATE


def test_a_failed_check_the_server_did_not_add_to_the_list_is_waived_in_advisory_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    build = _build(tmp_path, monkeypatch, capsys, [])
    code, output = build.check()
    assert code == ExitCode.OK, output
    assert build.record().stages[Stage.PLAN].checks_enforced_in_advisory_mode == []
