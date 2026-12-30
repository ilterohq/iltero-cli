"""The CLI's writer reproduces, byte for byte, the contract's sample records of a deployment in a run of its own.

Each record holds the plan stage and the post-deploy stage of one real apply. One record adds the post-verify stage,
and one records an apply whose state the pipeline could not read. A local run has no pre-deploy stage,
because only the server can say whether a change was approved.

The commit, the project tree and the clock are fixed at what each record names, so the writer writes the same record
every time.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from iltero import cli
from iltero.assurance.iac.run import plan_stage, post_deploy_stage, post_verify_stage
from iltero.assurance.run import attribution
from iltero.core.exit_codes import ExitCode
from tests.conftest import TERRAFORM_FIXTURES, git_project
from tests.smoke.conftest import OVERRIDE, requires_opa
from tests.unit.commands.iac.test_iac_check_post_verify import POST_DEPLOY, QUIET, REFRESH, post_verify
from tests.written_vectors import assert_reproduced, named_contract, on_its_platform, sample_record

pytestmark = [requires_opa, pytest.mark.usefixtures("written_as_the_samples")]
APPLY = TERRAFORM_FIXTURES / "apply"
# The starter whose own copy the project holds, checked at the plan stage.
_ASSERTION = "ILT.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED"
_STAGE_MODULES = {
    "plan": plan_stage,
    "post_deploy": post_deploy_stage,
    "post_verify": post_verify_stage,
}
_PLAN = ("--stage", "plan", "--plan", str(APPLY / "create.plan.json"))
_APPLIED = ("--stage", "post_deploy", "--plan", str(APPLY / "create.plan.json"))
_APPLY_LOG = ("--apply-log", str(APPLY / "create.apply.ndjson"))


def _reproduce(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    name: str,
    stages: tuple[tuple[tuple[str, ...], ExitCode], ...],
) -> None:
    """Run ``stages`` in a project of the record ``name``, at the times it names, and compare the record written."""
    vector: dict[str, Any] = sample_record(name)
    on_its_platform(vector)
    named_contract(monkeypatch, vector)
    commit = vector["subject"]["source"]["commit"]["sha"]
    tree = vector["subject"]["project_tree"]["id"]
    monkeypatch.setattr(attribution, "head_commit", lambda repo, *, scratch: commit)
    # The record names the vector's commit, which this repository does not hold, so its tree is the vector's too.
    monkeypatch.setattr(attribution, "folder_tree", lambda repo, commit, directory, *, scratch: tree)
    for stage, module in _STAGE_MODULES.items():
        if stage in vector["stages"]:
            at = vector["stages"][stage]["observed_at"]
            monkeypatch.setattr(module, "now_rfc3339_milliseconds", lambda at=at: at)
    monkeypatch.chdir(git_project(tmp_path / "project", _ASSERTION, blocks_late_values=True))
    if OVERRIDE:
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)
    out = tmp_path / "out"
    for argv, code in stages:
        command = ["iltero", "--scratch-dir", str(tmp_path / "state"), "iac", "check", *argv, "--out", str(out)]
        monkeypatch.setattr(sys, "argv", command)
        assert cli._run() == code, capsys.readouterr()
    assert_reproduced(out / "units" / "root", name, vector)


def test_the_writer_reproduces_the_record_of_a_deployment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    stages = (
        (_PLAN, ExitCode.OK),
        ((*_APPLIED, *_APPLY_LOG, "--state", str(APPLY / "create.state.json")), ExitCode.OK),
    )
    _reproduce(tmp_path, monkeypatch, capsys, "iac/local_run_deployed.json", stages)


def test_the_writer_reproduces_the_record_of_a_deployment_that_applied_another_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A local run with no saved plan file, whose job applied another plan than the one evaluated. The
    evaluator runs the plan-match check, which fails, and both redacted plans are kept."""
    change = APPLY / "change"
    stages = (
        (_PLAN, ExitCode.OK),
        (
            (
                "--stage",
                "post_deploy",
                "--plan",
                str(change.with_suffix(".plan.json")),
                "--apply-log",
                str(change.with_suffix(".apply.ndjson")),
                "--state",
                str(change.with_suffix(".state.json")),
            ),
            ExitCode.ASSERTION_FAILED,
        ),
    )
    _reproduce(tmp_path, monkeypatch, capsys, "iac/local_run_deployed_another_plan_applied.json", stages)


def test_the_writer_reproduces_the_record_of_a_deployment_whose_state_was_not_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The stage records the apply by its log alone, so the record has a coverage gap."""
    stages = (
        (_PLAN, ExitCode.OK),
        ((*_APPLIED, *_APPLY_LOG, "--state-unreadable"), ExitCode.COVERAGE_GAP),
    )
    _reproduce(tmp_path, monkeypatch, capsys, "iac/local_run_state_not_read.json", stages)


def test_the_writer_reproduces_the_record_of_a_deployment_checked_after_it_settled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    stages = (
        (("--stage", "plan", "--plan", str(REFRESH / "verified.plan.json")), ExitCode.OK),
        (POST_DEPLOY, ExitCode.OK),
        ((*post_verify(*QUIET), "--state", str(REFRESH / "verified.state.json")), ExitCode.OK),
    )
    _reproduce(tmp_path, monkeypatch, capsys, "iac/local_run_post_verify.json", stages)


# The one message of the errored capture that the damaged log loses half of: the end of a create that succeeded.
_DAMAGED_MESSAGE = "terraform_data.independent: Creation complete"


def _damaged_apply_log(tmp_path: Path) -> Path:
    """The real captured apply log ``errored.apply.ndjson``, with the line that ends one create cut in half, as a log
    cut off mid-line would leave it. The capture itself is never edited: the test derives this input from it."""
    lines = (APPLY / "errored.apply.ndjson").read_bytes().splitlines(keepends=True)
    (index,) = [at for at, line in enumerate(lines) if json.loads(line)["@message"].startswith(_DAMAGED_MESSAGE)]
    lines[index] = lines[index][: len(lines[index]) // 2] + b"\n"
    damaged = tmp_path / "damaged.apply.ndjson"
    damaged.write_bytes(b"".join(lines))
    return damaged


def test_the_writer_reproduces_the_record_of_a_deployment_whose_apply_log_was_damaged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The apply log lost half of one message and says one create errored, so the end of one create is unknown and
    the state, which the pipeline could not read, is not read."""
    plan = str(APPLY / "errored.plan.json")
    stages = (
        (("--stage", "plan", "--plan", plan), ExitCode.OK),
        (
            (
                "--stage",
                "post_deploy",
                "--plan",
                plan,
                "--apply-log",
                str(_damaged_apply_log(tmp_path)),
                "--state-unreadable",
            ),
            ExitCode.COVERAGE_GAP,
        ),
    )
    _reproduce(tmp_path, monkeypatch, capsys, "iac/local_run_state_not_read_from_a_damaged_apply_log.json", stages)
