"""Against the real pinned binary: runs when a platform wheel is installed or ``ILTERO_OPA_PATH`` is set."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from iltero_schemas.opa import OPA_RELEASE_PIN

from iltero.assurance import health
from iltero.assurance.evaluation.opa_binary import reported_version, resolve_opa, vendored_path
from iltero.core.exit_codes import ExitCode

_OVERRIDE = os.environ.get("ILTERO_OPA_PATH")
pytestmark = pytest.mark.skipif(
    not vendored_path().exists() and not _OVERRIDE, reason="no pinned opa binary available on this machine"
)


def test_the_real_binary_matches_the_pin_and_reports_its_version(scratch: Path) -> None:
    binary = resolve_opa(Path(_OVERRIDE) if _OVERRIDE else None)
    assert binary is not None
    assert binary.sha256 == OPA_RELEASE_PIN.binaries[health.host_platform()].sha256
    assert reported_version(binary, scratch=scratch) == OPA_RELEASE_PIN.version


def test_doctor_is_ready_with_the_real_binary() -> None:
    report = health.collect(scratch_dir=None, opa_path=Path(_OVERRIDE) if _OVERRIDE else None)
    assert report.evaluator.verified and report.evaluator.version_matches, report.evaluator.problem
    assert health.exit_code(report) is ExitCode.OK
