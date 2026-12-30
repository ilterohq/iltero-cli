"""``iltero iac check --stage post_deploy --state-unreadable`` end to end, with the real pinned evaluator.

The pipeline says the IaC tool could not read the state after the apply. The
stage still records the apply, by the apply log alone. Its verdict is always a
coverage gap (exit code 6), and the record still verifies and replays.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from iltero import cli
from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.session import replay_record
from iltero.assurance.car.verified import verify_record
from iltero.assurance.iac.car.binding import BINDING_OTHER, BINDING_SAME_KEPT_VALUES, STATE_NOT_READ_LINE
from iltero.assurance.iac.run import plan_stage
from iltero.core.exit_codes import ExitCode
from tests.conftest import TERRAFORM_FIXTURES, git_project
from tests.signing_keys_helper import signing_keys_source
from tests.smoke.conftest import OVERRIDE, requires_opa

pytestmark = requires_opa
APPLY = TERRAFORM_FIXTURES / "apply"
# The fixture applies ran on 2026-09-22. A plan stage has to be observed before its apply started.
BEFORE_THE_APPLY = "2026-09-22T00:00:00.000Z"
# A post-deploy assertion of the project's own that reads the state after the apply.
READS_THE_STATE = """\
apiVersion: iltero.com/v1
kind: TechnicalAssertion
metadata:
  id: ACME.IAC.DEPLOYMENT.STATE.WRITTEN_BY_TERRAFORM
  version: "1.0.0"
  title: The state after the apply was written by Terraform
spec:
  change_type: iac_change
  stage: post_deploy
  target:
    kind: deployment
  assert:
    path: deployment.apply.state.tool
    equal: terraform
"""
Run = Callable[..., int]


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Run:
    project = git_project(tmp_path / "project", "ILT.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED")
    monkeypatch.chdir(project)
    monkeypatch.setattr(plan_stage, "now_rfc3339_milliseconds", lambda: BEFORE_THE_APPLY)
    if OVERRIDE:  # the root fixtures clear it; the command reads it as a setting
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)

    def _run(*argv: str) -> int:
        monkeypatch.setattr(sys, "argv", ["iltero", "--scratch-dir", str(tmp_path / "state"), *argv])
        code = cli._run()
        capsys.readouterr()
        return code

    return _run


def _stages(run: Run, out: Path, name: str, *extra: str, evaluated: str | None = None) -> int:
    planned = APPLY / f"{evaluated or name}.plan.json"
    run("iac", "check", "--stage", "plan", "--plan", str(planned), "--out", str(out))
    files = ("--plan", str(APPLY / f"{name}.plan.json"), "--apply-log", str(APPLY / f"{name}.apply.ndjson"))
    return run("iac", "check", "--stage", "post_deploy", *files, "--state-unreadable", *extra, "--out", str(out))


def _post_deploy_events(out: Path) -> dict[str, dict[str, Any]]:
    car = json.loads((out / "units" / "root" / "car.json").read_bytes())
    return {e["assertion"]["id"]: e["evaluation"] for e in car["events"] if e["evaluation"]["stage"] == "post_deploy"}


@pytest.mark.parametrize("name", ["create", "change", "errored", "deposed-cleared", "deposed-left", "deposed-lone"])
def test_an_apply_whose_state_was_not_read_is_a_coverage_gap_that_verifies_and_replays(
    run: Run, tmp_path: Path, name: str
) -> None:
    """The binding check still passes. The gap, not a failed check, is what the stage exits with."""
    out = tmp_path / "out"
    assert _stages(run, out, name) == ExitCode.COVERAGE_GAP
    (binding,) = _post_deploy_events(out).values()
    assert binding["status"] == "pass"
    unit = out / "units" / "root"
    verified = verify_record(
        load_record(unit), signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )
    assert verified.problems == ()
    claims = {claim.key: claim.value for claim in verified.claims}
    assert claims["plan_binding"] == BINDING_SAME_KEPT_VALUES
    assert claims["deployment"].endswith(STATE_NOT_READ_LINE)
    report = replay_record(
        unit,
        scratch_dir=tmp_path / "state",
        allow_scratch_in_working_tree=False,
        allow_different_evaluator=False,
        signing_keys_source=signing_keys_source(),
    )
    assert report.problems == () and report.differences == ()


def test_an_assertion_that_reads_the_state_is_unknown_because_the_state_was_not_read(run: Run, tmp_path: Path) -> None:
    checks = tmp_path / "post-deploy-checks"
    checks.mkdir()
    (checks / "ACME.IAC.DEPLOYMENT.STATE.WRITTEN_BY_TERRAFORM.yaml").write_text(READS_THE_STATE, encoding="utf-8")
    out = tmp_path / "out"
    assert _stages(run, out, "create", "--assertions", str(checks)) == ExitCode.COVERAGE_GAP
    reads = _post_deploy_events(out)["ACME.IAC.DEPLOYMENT.STATE.WRITTEN_BY_TERRAFORM"]
    assert (reads["status"], reads["status_reason"]) == ("unknown", "state_not_read")
    assert (
        verify_record(
            load_record(out / "units" / "root"),
            signing_keys_source(),
            None,
            cited_files_hold=True,
            compare_with=NO_RECORDS_TO_COMPARE,
        ).problems
        == ()
    )


def test_another_plan_applied_still_fails_the_binding_check_and_verify_says_so(run: Run, tmp_path: Path) -> None:
    """The stage exits 6, which outranks the failed check's 1. So the record and verify must still show the failure."""
    out = tmp_path / "out"
    assert _stages(run, out, "change", evaluated="create") == ExitCode.COVERAGE_GAP
    (binding,) = _post_deploy_events(out).values()
    assert (binding["status"], binding["status_reason"]) == ("fail", None)
    claims = {
        claim.key: claim.value
        for claim in verify_record(
            load_record(out / "units" / "root"),
            signing_keys_source(),
            None,
            cited_files_hold=True,
            compare_with=NO_RECORDS_TO_COMPARE,
        ).claims
    }
    assert claims["plan_binding"] == BINDING_OTHER
