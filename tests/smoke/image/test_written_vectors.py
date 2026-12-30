"""The CLI's writer reproduces, byte for byte, the contract's sample records of an image build and an image deployment.

The build record is of the plan stage of a real build. The deployment record is of the three stages of a deployment
in a local run, read from the real captures of a cluster whose rollout finished. The commit, the project
tree and the clock are fixed at what each record names, so the writer writes the same record every time.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from iltero import cli
from iltero.assurance.image import artifact_stage
from iltero.assurance.image.deploy.run import post_deploy, post_verify, pre_deploy
from iltero.assurance.run import attribution
from iltero.core.exit_codes import ExitCode
from tests.conftest import IMAGE_FIXTURES, git_project, shipped_file
from tests.smoke.conftest import OVERRIDE, requires_opa
from tests.unit.commands.image.test_image_check import BUILD
from tests.unit.commands.image.test_image_deploy import IMAGE, reading
from tests.written_vectors import assert_reproduced, named_contract, on_its_platform, sample_record

pytestmark = [requires_opa, pytest.mark.usefixtures("written_as_the_samples")]
NAME = "image/local_run_deploy_rolled_out.json"


def test_the_writer_reproduces_the_record_of_an_image_deployment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    vector = sample_record(NAME)
    on_its_platform(vector)
    named_contract(monkeypatch, vector)
    commit = vector["subject"]["source"]["commit"]["sha"]
    tree = vector["subject"]["project_tree"]["id"]
    monkeypatch.setattr(attribution, "head_commit", lambda repo, *, scratch: commit)
    # The record names the vector's commit, which this repository does not hold, so its tree is the vector's too.
    monkeypatch.setattr(attribution, "folder_tree", lambda repo, commit, directory, *, scratch: tree)
    stages = vector["stages"]
    for module, stage in ((pre_deploy, "pre_deploy"), (post_deploy, "post_deploy"), (post_verify, "post_verify")):
        monkeypatch.setattr(module, "now_rfc3339_milliseconds", lambda at=stages[stage]["observed_at"]: at)
    project = git_project(tmp_path / "project", "ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED")
    monkeypatch.chdir(project)
    if OVERRIDE:
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)
    out = tmp_path / "out"
    # The approval check is not decided in a local run.
    for argv, code in (
        (("--stage", "pre_deploy", "--image", IMAGE), ExitCode.INDETERMINATE),
        (("--stage", "post_deploy", "--image", IMAGE), ExitCode.OK),
        (("--stage", "post_verify", *reading("deployment-rolled-out")), ExitCode.OK),
    ):
        command = ["iltero", "--scratch-dir", str(tmp_path / "state"), "image", "check", *argv, "--out", str(out)]
        monkeypatch.setattr(sys, "argv", command)
        assert cli._run() == code, capsys.readouterr()
    assert_reproduced(out / "units" / "root", NAME, vector)


BUILD_NAME = "image/local_run_build.json"
# The starters the plan stage of the sample image build checks, from the contract's own files.
BUILD_STARTERS = (
    "ILT.IMAGE.ARTIFACT.TESTS.AT_LEAST_ONE_RAN",
    "ILT.IMAGE.ARTIFACT.SOURCE.BUILT_FROM_RUN_COMMIT",
    "ILT.IMAGE.ARTIFACT.VULNERABILITIES.ALL_PLATFORMS_SCANNED_AT_BUILD",
    "ILT.IMAGE.ARTIFACT.VULNERABILITIES.NO_CRITICAL_OR_HIGH_AT_BUILD",
)


def test_the_writer_reproduces_the_record_of_an_image_build(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A real build of an image for two platforms. The commit check is not decided in a local run.
    The build was given no scan, so the check that reads the findings is not decided either."""
    vector = sample_record(BUILD_NAME)
    on_its_platform(vector)
    named_contract(monkeypatch, vector)
    commit = vector["subject"]["source"]["commit"]["sha"]
    tree = vector["subject"]["project_tree"]["id"]
    monkeypatch.setattr(attribution, "head_commit", lambda repo, *, scratch: commit)
    # The record names the vector's commit, which this repository does not hold, so its tree is the vector's too.
    monkeypatch.setattr(attribution, "folder_tree", lambda repo, commit, directory, *, scratch: tree)
    observed_at = vector["stages"]["plan"]["observed_at"]
    monkeypatch.setattr(artifact_stage, "now_rfc3339_milliseconds", lambda: observed_at)
    monkeypatch.chdir(git_project(tmp_path / "project"))
    if OVERRIDE:
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)
    assertions = [arg for each in BUILD_STARTERS for arg in ("--assertions", str(shipped_file(f"{each}.yaml")))]
    out = tmp_path / "out"
    command = ["iltero", "--scratch-dir", str(tmp_path / "state"), "image", "check", "--stage", "plan", *BUILD]
    monkeypatch.setattr(sys, "argv", [*command, "--unit", "api", *assertions, "--out", str(out)])
    assert cli._run() == ExitCode.INDETERMINATE, capsys.readouterr()
    assert_reproduced(out / "units" / "api", BUILD_NAME, vector)


BUILD_COMMIT_NAME = "image/local_run_build_with_a_build_commit.json"
# A real build of a public Git repository's folder for one platform, with its provenance attached.
_GIT_BUILD = IMAGE_FIXTURES / "buildx-metadata-git-context-attested.json"
_GIT_BUILD_INDEX = IMAGE_FIXTURES / "image-index-git-context-attested.json"
_GIT_BUILD_STARTERS = (
    "ILT.IMAGE.ARTIFACT.TESTS.AT_LEAST_ONE_RAN",
    "ILT.IMAGE.ARTIFACT.SOURCE.BUILT_FROM_RUN_COMMIT",
)


def test_the_writer_reproduces_the_record_of_an_image_build_that_names_its_build_commit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The tag and the commit the image was built from are read from one Buildx metadata file, beside a test report.
    The commit check is not decided in a local run, and the stage is met."""
    vector = sample_record(BUILD_COMMIT_NAME)
    on_its_platform(vector)
    named_contract(monkeypatch, vector)
    commit = vector["subject"]["source"]["commit"]["sha"]
    tree = vector["subject"]["project_tree"]["id"]
    monkeypatch.setattr(attribution, "head_commit", lambda repo, *, scratch: commit)
    # The record names the vector's commit, which this repository does not hold, so its tree is the vector's too.
    monkeypatch.setattr(attribution, "folder_tree", lambda repo, commit, directory, *, scratch: tree)
    observed_at = vector["stages"]["plan"]["observed_at"]
    monkeypatch.setattr(artifact_stage, "now_rfc3339_milliseconds", lambda: observed_at)
    monkeypatch.chdir(git_project(tmp_path / "project"))
    if OVERRIDE:
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)
    pushed = json.loads(_GIT_BUILD.read_bytes())["containerimage.digest"]
    build = (
        "--image",
        f"127.0.0.1:5000/acme/hello:attested@{pushed}",
        "--build-metadata",
        str(_GIT_BUILD),
        "--image-index",
        str(_GIT_BUILD_INDEX),
        "--test-report",
        str(IMAGE_FIXTURES / "junit-passing.xml"),
    )
    assertions = [arg for each in _GIT_BUILD_STARTERS for arg in ("--assertions", str(shipped_file(f"{each}.yaml")))]
    out = tmp_path / "out"
    command = ["iltero", "--scratch-dir", str(tmp_path / "state"), "image", "check", "--stage", "plan", *build]
    monkeypatch.setattr(sys, "argv", [*command, "--unit", "api", *assertions, "--out", str(out)])
    assert cli._run() == ExitCode.OK, capsys.readouterr()
    assert_reproduced(out / "units" / "api", BUILD_COMMIT_NAME, vector)
