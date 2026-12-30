"""The CLI's writer reproduces, byte for byte, the contract's record of a resource that differs only by empty tags.

The files are real captures of one policy without tags in an AWS account: its plan, its apply, the state after it and
two refresh readings. Nobody changed the policy between them. The provider still lists it as updated, because it now
reads an empty set of tags where there was none. The record lists it apart from the resources that drifted.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from iltero import cli
from iltero.assurance.iac.run import plan_stage, post_deploy_stage, post_verify_stage
from iltero.assurance.run import attribution
from tests.conftest import TERRAFORM_FIXTURES, git_project
from tests.smoke.conftest import OVERRIDE, requires_opa
from tests.written_vectors import assert_reproduced, named_contract, on_its_platform, sample_record

pytestmark = [requires_opa, pytest.mark.usefixtures("written_as_the_samples")]
_NAME = "iac/local_run_post_verify_empty_tags_only.json"
_READINGS = TERRAFORM_FIXTURES / "refresh-tags"
# The captured apply ran from 19:56:18 to 19:56:24.70 (UTC). The last reading is dated 19:59:38.
_BEFORE_THE_APPLY = "2026-12-28T19:56:17.000Z"
_RIGHT_AFTER_THE_APPLY = "2026-12-28T19:56:24.700Z"
_AFTER_THE_READINGS = "2026-12-28T20:05:00.000Z"
# A check of the project's own, which the captured policy meets.
_DEFAULT_PATH = """\
apiVersion: iltero.com/v1
kind: TechnicalAssertion
metadata:
  id: ACME.IAC.RESOURCE.AWS.IAM.DEFAULT_PATH
  version: "1.0.0"
  title: An IAM policy is kept at the default path
spec:
  change_type: iac_change
  stage: plan
  target:
    kind: resource
    resources:
      - tool: terraform
        provider: aws
        resource_types: [aws_iam_policy]
  assert:
    path: resource.after.path
    equal: "/"
"""


def test_the_writer_reproduces_the_record_of_a_resource_that_differs_only_by_empty_tags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    vector = sample_record(_NAME)
    on_its_platform(vector)
    named_contract(monkeypatch, vector)
    commit = vector["subject"]["source"]["commit"]["sha"]
    tree = vector["subject"]["project_tree"]["id"]
    monkeypatch.setattr(attribution, "head_commit", lambda repo, *, scratch: commit)
    # The record names the sample's commit, which this repository does not hold, so its tree is the sample's too.
    monkeypatch.setattr(attribution, "folder_tree", lambda repo, commit, directory, *, scratch: tree)
    project = git_project(tmp_path / "project")
    (project / "assertions" / "default_path.yaml").write_text(_DEFAULT_PATH, encoding="utf-8")
    monkeypatch.chdir(project)
    monkeypatch.setattr(plan_stage, "now_rfc3339_milliseconds", lambda: _BEFORE_THE_APPLY)
    monkeypatch.setattr(post_deploy_stage, "now_rfc3339_milliseconds", lambda: _RIGHT_AFTER_THE_APPLY)
    monkeypatch.setattr(post_verify_stage, "now_rfc3339_milliseconds", lambda: _AFTER_THE_READINGS)
    if OVERRIDE:
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)
    out = tmp_path / "out"
    plan = ("--plan", str(_READINGS / "plan.json"))
    applied = ("--apply-log", str(_READINGS / "apply.ndjson"), "--state", str(_READINGS / "state.json"))
    readings = ("untagged.refresh-1.json", "untagged.refresh-2.json")
    refreshed = [part for name in readings for part in ("--refresh-plan", str(_READINGS / name))]
    for argv in (
        ("--stage", "plan", *plan),
        ("--stage", "post_deploy", *plan, *applied),
        ("--stage", "post_verify", *refreshed),
    ):
        monkeypatch.setattr(
            sys, "argv", ["iltero", "--scratch-dir", str(tmp_path / "state"), "iac", "check", *argv, "--out", str(out)]
        )
        assert cli._run() == 0
    assert_reproduced(out / "units" / "root", _NAME, vector)
