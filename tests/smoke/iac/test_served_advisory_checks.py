"""``iltero iac check --stage plan`` in an advisory run, with the real pinned evaluator and a list of checks served.

The server serves the run the one check the plan fails, and may add it to the checks that stop the stage in advisory
mode. When it does, advisory mode does not waive the failure. When it does not, advisory mode does.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from iltero_schemas.canonical.common.assertion_set import required_assertion_digest
from iltero_schemas.change_types import IAC_CHANGE
from iltero_schemas.models.common.assertion import Stage

from iltero.core.exit_codes import ExitCode
from tests.smoke.conftest import OVERRIDE, requires_opa
from tests.unit.cloud.signing import DESCRIPTOR
from tests.unit.commands.iac.test_iac_check_tracked import Tracked, _head, _terms

pytestmark = requires_opa
# The one check the captured plan fails. It is a plan check, so no activity fixes it as enforced in advisory mode.
FAILING_CHECK = "ILT.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED"
ADVISORY = {"digest": "sha256:" + "5" * 64, "enforcement_mode": "advisory", "is_production": True}


def _job(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    served: list[str],
) -> Tracked:
    """A job whose run owes only the failing check, in advisory mode, and whose server serves ``served``."""
    if OVERRIDE:  # the root fixtures clear it; the command reads it as a setting
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)
    job = Tracked(tmp_path, monkeypatch, capsys, evaluator=True)
    owed = [(a.id, a.version, a.digest) for a in DESCRIPTOR.assertions if a.id == FAILING_CHECK]
    assert owed, "the served bundle holds the failing check"
    pins = {
        "required_assertions": [dict(zip(("id", "version", "digest"), item, strict=True)) for item in owed],
        "required_assertion_digest": required_assertion_digest(owed),
        "policy": ADVISORY,
        "checks_enforced_in_advisory_mode": served,
    }
    job.serve_terms(_terms(_head(job.project), **pins))
    return job


def test_a_failed_check_the_server_added_to_the_list_keeps_exit_1_in_advisory_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    served = sorted([FAILING_CHECK, *IAC_CHANGE.enforced_in_advisory_mode])
    job = _job(tmp_path, monkeypatch, capsys, served)
    code, output = job.tracked()
    assert code == ExitCode.ASSERTION_FAILED, output
    assert job.record().stages[Stage.PLAN].checks_enforced_in_advisory_mode == served
    summary = json.loads((tmp_path / "out" / "units" / "root" / "plan" / "summary.json").read_bytes())
    assert (summary["enforcement_mode"], summary["checks_enforced_in_advisory_mode"]) == ("advisory", served)
    assert summary["exit_code"] == ExitCode.ASSERTION_FAILED


def test_a_failed_check_the_server_did_not_add_to_the_list_is_waived_in_advisory_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fixed = sorted(IAC_CHANGE.enforced_in_advisory_mode)
    job = _job(tmp_path, monkeypatch, capsys, fixed)
    code, output = job.tracked()
    assert code == ExitCode.OK, output
    assert job.record().stages[Stage.PLAN].checks_enforced_in_advisory_mode == fixed
