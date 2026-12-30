"""The CLI's writer reproduces the contract's sample record of a local image build with real vulnerability scans.

The image is a real public image for two platforms. The pipeline scanned each platform image with Grype and Trivy, and
the files those scanners wrote are real captures. The clock is the record's own check time, within about a day of the
databases' build times, inside the 7-day age limit, so both vulnerability checks are decided.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from iltero import cli
from iltero.assurance.image import artifact_stage
from iltero.assurance.run import attribution
from iltero.core.exit_codes import ExitCode
from tests.conftest import IMAGE_FIXTURES, git_project, shipped_file
from tests.smoke.conftest import OVERRIDE, requires_opa
from tests.written_vectors import assert_reproduced, named_contract, on_its_platform, sample_record

pytestmark = [requires_opa, pytest.mark.usefixtures("written_as_the_samples")]
NAME = "image/local_run_build_scanned.json"
SCANS = IMAGE_FIXTURES / "wolfi-base-scans"
# The repository stands in for the real one. The digest is the real image index's digest.
IMAGE = "127.0.0.1:5000/acme/wolfi-base@sha256:37b0731176b66bf79b928f00b7f0c650d18c633a862ac6b131eef58d2072e709"
AGE_LIMIT_DAYS = "7"
STARTERS = (
    "ILT.IMAGE.ARTIFACT.TESTS.AT_LEAST_ONE_RAN",
    "ILT.IMAGE.ARTIFACT.SOURCE.BUILT_FROM_RUN_COMMIT",
    "ILT.IMAGE.ARTIFACT.VULNERABILITIES.ALL_PLATFORMS_SCANNED_AT_BUILD",
    "ILT.IMAGE.ARTIFACT.VULNERABILITIES.NO_CRITICAL_OR_HIGH_AT_BUILD",
)


def _scan_options() -> list[str]:
    options = ["--image", IMAGE, "--image-layout", str(SCANS / "layout")]
    options += ["--test-report", str(IMAGE_FIXTURES / "junit-passing.xml")]
    for platform in ("amd64", "arm64"):
        folder = SCANS / platform
        options += ["--scanner", "grype", "--scanner-report", str(folder / "grype.json")]
        options += ["--scanner-package-list", str(folder / "packages.json")]
        options += ["--scanner", "trivy", "--scanner-report", str(folder / "trivy.json")]
    options += ["--vulnerability-database-metadata", str(SCANS / "trivy-db" / "db" / "metadata.json")]
    options += ["--java-database-metadata", str(SCANS / "trivy-db" / "java-db" / "metadata.json")]
    return [*options, "--vulnerability-database-age-limit-days", AGE_LIMIT_DAYS]


def test_a_local_build_with_real_vulnerability_scans_reproduces_its_sample_record(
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
    # The record's check time is after the scan files and within about a day of the databases' build times, so the
    # 7-day age limit holds.
    observed_at = vector["stages"]["plan"]["observed_at"]
    monkeypatch.setattr(artifact_stage, "now_rfc3339_milliseconds", lambda: observed_at)
    monkeypatch.chdir(git_project(tmp_path / "project"))
    if OVERRIDE:
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)
    assertions = [arg for each in STARTERS for arg in ("--assertions", str(shipped_file(f"{each}.yaml")))]
    out = tmp_path / "out"
    command = ["iltero", "--scratch-dir", str(tmp_path / "state"), "image", "check", "--stage", "plan"]
    monkeypatch.setattr(sys, "argv", [*command, *_scan_options(), "--unit", "api", *assertions, "--out", str(out)])
    assert cli._run() == ExitCode.OK, capsys.readouterr()
    assert_reproduced(out / "units" / "api", NAME, vector)
