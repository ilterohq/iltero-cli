"""The CLI's writer produces what the contract's sample of a local scan of an external image says about its image and
its scans, and the record passes ``record verify`` with the real evaluator.

The image is a real public image for two platforms. The pipeline scanned each platform image with Grype and Trivy, and
the files those scanners wrote are real captures. The clock is the record's own check time. The sample's assertions are
the shipped starters, which a project cannot keep under their own names, so this test compares the parts of the record
that do not depend on the assertions. It does not compare the run's id, which the contract does not derive.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from iltero import cli
from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.verified import verify_record
from iltero.assurance.image import artifact_stage
from iltero.core.exit_codes import ExitCode
from tests.conftest import IMAGE_FIXTURES, git_project
from tests.image_scans import GIVEN
from tests.signing_keys_helper import signing_keys_source
from tests.smoke.conftest import OVERRIDE, requires_opa
from tests.written_vectors import sample_record

pytestmark = requires_opa
NAME = "image/local_run_external_scan.json"
SCANS = IMAGE_FIXTURES / "wolfi-base-scans"
# The repository stands in for the real one. The digest is the real image index's digest.
IMAGE = "127.0.0.1:5000/acme/wolfi-base@sha256:37b0731176b66bf79b928f00b7f0c650d18c633a862ac6b131eef58d2072e709"
AGE_LIMIT_DAYS = "7"
STARTERS = (
    "ILT.IMAGE.ARTIFACT.VULNERABILITIES.ALL_PLATFORMS_SCANNED_AT_BUILD",
    "ILT.IMAGE.ARTIFACT.VULNERABILITIES.NO_CRITICAL_OR_HIGH_AT_BUILD",
)


def _scan_options() -> list[str]:
    options = ["--image", IMAGE, "--image-layout", str(SCANS / "layout")]
    for platform in ("amd64", "arm64"):
        folder = SCANS / platform
        options += ["--scanner", "grype", "--scanner-report", str(folder / "grype.json")]
        options += ["--scanner-package-list", str(folder / "packages.json")]
        options += ["--scanner", "trivy", "--scanner-report", str(folder / "trivy.json")]
    options += ["--vulnerability-database-metadata", str(SCANS / "trivy-db" / "db" / "metadata.json")]
    options += ["--java-database-metadata", str(SCANS / "trivy-db" / "java-db" / "metadata.json")]
    return [*options, "--vulnerability-database-age-limit-days", AGE_LIMIT_DAYS]


def _independent_refs(record: dict[str, Any]) -> set[str]:
    """The register ids that do not depend on the assertions: the index, the scan files, the policy and the observed
    parts. The assertions decide the others (their files, contexts, events and the list of them)."""
    ids = {ref["ref_id"] for ref in record["evidence_refs"]}
    return {
        ref
        for ref in ids
        if ref.startswith(("plan/scans/", "plan/image-index", "plan/redaction-policy")) or ref == plan_input(record)
    }


def plan_input(record: dict[str, Any]) -> str:
    """The register id of the observed parts, which is the digest the stage's redaction report names."""
    digest: str = record["stages"]["plan"]["redaction"]["input"]["digest"]
    return digest.replace(":", "-", 1)


def test_a_local_scan_of_an_external_image_writes_the_samples_change_and_verifies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    vector = sample_record(NAME)
    observed_at = vector["stages"]["plan"]["observed_at"]
    monkeypatch.setattr(artifact_stage, "now_rfc3339_milliseconds", lambda: observed_at)
    monkeypatch.chdir(git_project(tmp_path / "project", *STARTERS))
    if OVERRIDE:
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)
    out = tmp_path / "out"
    command = ["iltero", "--scratch-dir", str(tmp_path / "state"), "image", "scan"]
    monkeypatch.setattr(sys, "argv", [*command, *_scan_options(), "--unit", "api", "--out", str(out)])
    assert cli._run() == ExitCode.OK, capsys.readouterr()
    written: dict[str, Any] = json.loads((out / "units" / "api" / "car.json").read_bytes())
    assert written["change"] == vector["change"]
    assert written["run"]["opened_by"] == vector["run"]["opened_by"] == "local"
    assert (
        written["stages"]["plan"]["coverage"]["subjects_in_scope"]
        == vector["stages"]["plan"]["coverage"]["subjects_in_scope"]
    )
    plan, sample = written["stages"]["plan"], vector["stages"]["plan"]
    assert plan["redaction"]["input"]["digest"] == sample["redaction"]["input"]["digest"]
    assert plan["scanners"] is None and plan["reference_time"]["source"] == "runner_clock"
    assert _independent_refs(written) == _independent_refs(vector) != set()
    assert (
        verify_record(
            load_record(out / "units" / "api"),
            signing_keys_source(),
            None,
            cited_files_hold=True,
            compare_with=NO_RECORDS_TO_COMPARE,
        ).problems
        == ()
    )


def test_advisory_maps_an_undecided_scan_to_zero_at_the_plan_stage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(git_project(tmp_path / "project", *STARTERS))
    if OVERRIDE:
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)
    # No age limit is given, so the vulnerability check cannot decide.
    options = _scan_options()[:-2]
    command = ["iltero", "--scratch-dir", str(tmp_path / "state"), "image", "scan", *options, "--unit", "api"]
    monkeypatch.setattr(sys, "argv", [*command, "--out", str(tmp_path / "out")])
    assert cli._run() == ExitCode.INDETERMINATE, capsys.readouterr()
    monkeypatch.setattr(sys, "argv", [*command, "--out", str(tmp_path / "out2"), "--advisory"])
    assert cli._run() == ExitCode.OK, capsys.readouterr()


def _scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, options: list[str], *extra: str
) -> tuple[int, dict[str, Any]]:
    """Scan with the real evaluator under the starters' copies, and return the exit code and the written record."""
    observed_at = sample_record(NAME)["stages"]["plan"]["observed_at"]
    monkeypatch.setattr(artifact_stage, "now_rfc3339_milliseconds", lambda: observed_at)
    if OVERRIDE:
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)
    out = tmp_path / name
    command = ["iltero", "--scratch-dir", str(tmp_path / "state"), "image", "scan", *options, "--out", str(out)]
    monkeypatch.setattr(sys, "argv", [*command, *extra])
    code = cli._run()
    return code, json.loads((out / "units" / "root" / "car.json").read_bytes())


def test_a_report_of_another_image_fails_every_platform_image_scanned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(git_project(tmp_path / "project", *STARTERS))
    alpine = str(GIVEN / "alpine310_grype.json")
    options = [
        "--image",
        IMAGE,
        "--image-layout",
        str(SCANS / "layout"),
        "--scanner",
        "grype",
        "--scanner-report",
        alpine,
    ]
    code, record = _scan(tmp_path, monkeypatch, "out", options)
    # One check fails and the other cannot be decided. The undecided one ranks higher, so the exit code is 3.
    assert code == ExitCode.INDETERMINATE
    assert record["verdict"]["value"] == "not_met"
    scans = record["change"]["vulnerability_scans"]["scans"]
    assert scans and all(each["scan_read"] is False for each in scans)
    assert {tuple(each["reasons"]) for each in scans} == {("scan_names_another_image",)}


def test_an_index_digest_with_no_index_and_a_one_platform_report_reads_no_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The image is named by the digest of an index of two platforms, but no index and no layout is given, so it reads
    as one manifest. A report of one platform image is then a report of another image."""
    monkeypatch.chdir(git_project(tmp_path / "project", *STARTERS))
    report = str(SCANS / "amd64" / "grype.json")
    options = ["--image", IMAGE, "--scanner", "grype", "--scanner-report", report]
    code, record = _scan(tmp_path, monkeypatch, "out", options)
    assert code == ExitCode.INDETERMINATE
    assert record["verdict"]["value"] == "not_met"
    assert record["change"]["platform_digests"] == [] and record["change"]["index_evidence_ref"] is None
    assert not any(each["scan_read"] for each in record["change"]["vulnerability_scans"]["scans"])
    advisory_code, advisory_record = _scan(tmp_path, monkeypatch, "out-advisory", options, "--advisory")
    # --advisory maps the failed and undecided checks to 0 at the plan stage. The record still holds the failure.
    assert advisory_code == ExitCode.OK
    assert advisory_record["verdict"]["value"] == "not_met"


def test_the_tests_ran_starter_is_left_out_of_a_scan_and_the_record_lists_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A scan has no test report, so a scan does not evaluate the build's ``AT_LEAST_ONE_RAN`` check. The stage record
    lists the check as outside the activity, nothing else is left to decide, and the scan exits 6."""
    monkeypatch.chdir(git_project(tmp_path / "project", "ILT.IMAGE.ARTIFACT.TESTS.AT_LEAST_ONE_RAN"))
    code, record = _scan(tmp_path, monkeypatch, "out", _scan_options())
    assert code == ExitCode.COVERAGE_GAP
    listed = record["stages"]["plan"]["excluded_assertions"]
    assert [(each["id"], each["reason"]) for each in listed] == [
        ("ACME.IMAGE.ARTIFACT.TESTS.AT_LEAST_ONE_RAN", "outside_the_activity")
    ]
    assert not any(event["assertion"]["id"] == listed[0]["id"] for event in record["events"])
