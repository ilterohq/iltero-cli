"""``iltero image scan``: scan an image another party built and write its local record.

The pipeline runs Trivy and Grype itself and gives their files. The files come from the contract's captured scanner
reports. No evaluator runs here, so each check is recorded as not evaluated. The smoke tests run it.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from iltero_schemas.canonical import digest, local_run_id
from iltero_schemas.change_types.image.scan import ExternalImageScan
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.image.naming import platform_digests_of
from typer.testing import CliRunner

from iltero import cli
from iltero.assurance.car import record_package
from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.verified import verify_record
from iltero.assurance.image import artifact_stage
from iltero.assurance.image.build import stage as image_build_stage
from iltero.assurance.image.scan import stage as image_scan_stage
from iltero.cli import app
from iltero.core.exit_codes import ExitCode
from tests.conftest import IMAGE_FIXTURES, git_project, github_event, shipped_file
from tests.image_layouts import two_platforms
from tests.image_scans import (
    ALPINE,
    GIVEN,
    GRYPE_AND_TRIVY,
    OBSERVED_AT,
    OSRELEASE,
    REPOSITORY,
    scan,
    two_platform_index,
)
from tests.signing_keys_helper import signing_keys_source

SCAN_STARTERS = (
    "ILT.IMAGE.ARTIFACT.VULNERABILITIES.ALL_PLATFORMS_SCANNED_AT_BUILD",
    "ILT.IMAGE.ARTIFACT.VULNERABILITIES.NO_CRITICAL_OR_HIGH_AT_BUILD",
)
# The real Wolfi base image for two platforms, scanned by Grype and Trivy. The repository stands in for the real one.
WOLFI_SCANS = IMAGE_FIXTURES / "wolfi-base-scans"
WOLFI = f"127.0.0.1:5000/acme/wolfi-base@sha256:{'37b0731176b66bf79b928f00b7f0c650d18c633a862ac6b131eef58d2072e709'}"
# A time after the scans and within about a day of their databases' build times.
WOLFI_OBSERVED_AT = "2026-12-03T03:00:00.000Z"
PLATFORMS = ("amd64", "arm64")
# An image another party built, by the digest of its one manifest.
SINGLE = f"{REPOSITORY}@{digest(OSRELEASE)}"


class Scanning:
    """A scan of an external image in a project, with no evaluator."""

    def __init__(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        *,
        linked: bool = False,
    ) -> None:
        self.tmp_path, self.monkeypatch, self.capsys = tmp_path, monkeypatch, capsys
        self.project = git_project(tmp_path / "project", *SCAN_STARTERS, linked=linked)
        monkeypatch.chdir(self.project)
        monkeypatch.setattr(artifact_stage, "resolve_opa", lambda override: None)
        monkeypatch.setattr(artifact_stage, "now_rfc3339_milliseconds", lambda: OBSERVED_AT)
        self.index = tmp_path / "image-index.json"
        self.index.write_bytes(two_platform_index(OSRELEASE, ALPINE))
        self.indexed = f"{REPOSITORY}@{digest(self.index.read_bytes())}"
        self.out = tmp_path / "out"

    def run(self, *command: str) -> tuple[int, str]:
        argv = ["--scratch-dir", str(self.tmp_path / "state"), *command]
        self.monkeypatch.setattr(sys, "argv", ["iltero", *argv])
        code = cli._run()
        captured = self.capsys.readouterr()
        return code, captured.out + captured.err

    def scan(self, *extra: str) -> tuple[int, str]:
        """``image scan`` of the image with its index, and ``extra`` options."""
        return self.run("image", "scan", "--out", str(self.out), "--image", self.indexed, *extra, *self.index_option)

    def scan_single(self, *extra: str) -> tuple[int, str]:
        """``image scan`` of an image pushed as one manifest, which has no index."""
        return self.run("image", "scan", "--out", str(self.out), "--image", SINGLE, *extra)

    def scan_wolfi(self, *platforms: str, extra: tuple[str, ...] = ()) -> tuple[int, str]:
        """``image scan`` of the Wolfi image, with the reports of Grype and Trivy for each of ``platforms``."""
        self.monkeypatch.setattr(artifact_stage, "now_rfc3339_milliseconds", lambda: WOLFI_OBSERVED_AT)
        options = ["--image", WOLFI, "--image-layout", str(WOLFI_SCANS / "layout")]
        for platform in platforms:
            folder = WOLFI_SCANS / platform
            options += ["--scanner", "grype", "--scanner-report", str(folder / "grype.json")]
            options += ["--scanner-package-list", str(folder / "packages.json")]
            options += ["--scanner", "trivy", "--scanner-report", str(folder / "trivy.json")]
        if platforms:
            options += ["--vulnerability-database-metadata", str(WOLFI_SCANS / "trivy-db" / "db" / "metadata.json")]
            options += ["--java-database-metadata", str(WOLFI_SCANS / "trivy-db" / "java-db" / "metadata.json")]
        return self.run("image", "scan", "--out", str(self.out), *options, *extra)

    @property
    def index_option(self) -> tuple[str, str]:
        return ("--image-index", str(self.index))

    def unit(self) -> Path:
        return self.out / "units" / "root"

    def record(self) -> CAR:
        return CAR.model_validate_json((self.unit() / "car.json").read_bytes())

    def change(self) -> ExternalImageScan:
        change = self.record().change
        assert isinstance(change, ExternalImageScan)
        return change


@pytest.fixture
def scanning(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Scanning:
    return Scanning(tmp_path, monkeypatch, capsys)


@pytest.fixture
def linked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Scanning:
    return Scanning(tmp_path, monkeypatch, capsys, linked=True)


def test_an_image_with_a_tag_is_refused_because_the_record_names_no_tag(scanning: Scanning) -> None:
    code, output = scanning.run(
        "image", "scan", "--out", str(scanning.out), "--image", f"{SINGLE.split('@')[0]}:1.0@{digest(OSRELEASE)}"
    )
    assert code == ExitCode.USAGE_ERROR, output
    assert "names no tag" in " ".join(output.split()) and "nothing ties a tag to a digest" in " ".join(output.split())
    assert not scanning.out.exists()


def test_an_unlinked_project_scans_without_a_server(scanning: Scanning) -> None:
    code, output = scanning.scan_wolfi(*PLATFORMS)
    assert code == ExitCode.COVERAGE_GAP, output
    assert scanning.record().run.opened_by == "local"
    scans = scanning.change().vulnerability_scans
    assert {each.tool for each in scans.scans} == {"grype", "trivy"}
    assert all(each.scan_read for each in scans.scans)
    assert all(each.run_details is not None and each.run_details.ran_by == "pipeline" for each in scans.scans)


def test_a_linked_project_without_local_is_refused(linked: Scanning) -> None:
    code, output = linked.scan(*GRYPE_AND_TRIVY)
    assert code == ExitCode.USAGE_ERROR, output
    assert "does not open runs for scans" in " ".join(output.split()) and "--local" in output
    assert not linked.out.exists()


def test_a_linked_project_with_local_scans_and_says_the_record_is_local(linked: Scanning) -> None:
    code, output = linked.scan_wolfi(*PLATFORMS, extra=("--local",))
    assert code == ExitCode.COVERAGE_GAP, output
    assert "This is a local scan" in " ".join(output.split())
    assert linked.record().run.opened_by == "local"


def test_a_linked_project_with_local_scans_in_a_push_job(linked: Scanning, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_EVENT_NAME", "push")
    github_event(linked.tmp_path, monkeypatch, {})
    code, output = linked.scan_wolfi(*PLATFORMS, extra=("--local",))
    assert code == ExitCode.COVERAGE_GAP, output
    assert linked.record().run.opened_by == "local"


def test_the_notice_of_a_local_scan_says_the_record_is_not_sent_and_names_no_later_check(linked: Scanning) -> None:
    code, output = linked.scan_wolfi(*PLATFORMS, extra=("--local",))
    assert code == ExitCode.COVERAGE_GAP, output
    words = " ".join(output.split())
    assert "It is not sent to the server" in words
    assert "merge" not in words and "later" not in words and "may differ" not in words


def test_a_scan_has_no_upload_and_no_store_option(scanning: Scanning) -> None:
    for option in ("--upload", "--store"):
        code, output = scanning.scan(*GRYPE_AND_TRIVY, option)
        assert code == ExitCode.USAGE_ERROR, output
        assert not scanning.out.exists()


def test_a_scan_with_no_scanner_report_and_no_required_scanner_is_a_usage_error(scanning: Scanning) -> None:
    code, output = scanning.scan()
    assert code == ExitCode.USAGE_ERROR and "Give --scanner and --scanner-report" in " ".join(output.split())
    assert not scanning.out.exists()


def test_a_platform_image_no_scanner_covered_stays_listed_as_not_scanned(scanning: Scanning) -> None:
    code, output = scanning.scan_wolfi("amd64")
    assert code == ExitCode.COVERAGE_GAP, output
    change = scanning.change()
    assert len(change.platform_digests) == 2
    read = {each.platform_digest for each in change.vulnerability_scans.scans if each.scan_read}
    assert len(read) == 1 and read < set(change.platform_digests)
    car = scanning.record()
    reference = car.stages[Stage.PLAN].redaction.input.digest
    kept = next(ref for ref in car.evidence_refs if ref.digest == reference)
    findings = json.loads((scanning.out / kept.path).read_bytes())["vulnerability_findings"]
    assert sorted(entry["scan_read"] for entry in findings) == [False, True]
    assert {entry["platform_digest"] for entry in findings} == set(change.platform_digests)


def test_platform_digests_come_only_from_the_kept_raw_index(scanning: Scanning) -> None:
    code, output = scanning.scan_wolfi(*PLATFORMS)
    assert code == ExitCode.COVERAGE_GAP, output
    change = scanning.change()
    kept = (scanning.unit() / "plan" / "image-index.json").read_bytes()
    assert change.index_evidence_ref == "plan/image-index.json" and digest(kept) == change.image.digest
    assert change.platform_digests == platform_digests_of(kept)


def test_a_report_naming_another_digest_is_never_read_as_a_scan_of_the_image(scanning: Scanning) -> None:
    # The image is the Wolfi image. The report is of the Alpine image, which is not one of its platform images.
    code, output = scanning.scan_wolfi(extra=scan("grype", "alpine310_grype.json"))
    assert code == ExitCode.COVERAGE_GAP, output
    scans = scanning.change().vulnerability_scans
    assert {tuple(each.reasons) for each in scans.scans} == {("scan_names_another_image",)}
    assert not any(each.scan_read for each in scans.scans)


def test_an_image_pushed_as_one_manifest_needs_no_index(scanning: Scanning) -> None:
    code, output = scanning.scan_single(*scan("grype", "osrelease_only_grype.json"))
    assert code == ExitCode.COVERAGE_GAP, output
    change = scanning.change()
    assert change.platform_digests == [] and change.index_evidence_ref is None
    assert not (scanning.unit() / "plan" / "image-index.json").exists()
    assert (
        verify_record(
            load_record(scanning.unit()),
            signing_keys_source(),
            None,
            cited_files_hold=True,
            compare_with=NO_RECORDS_TO_COMPARE,
        ).problems
        == ()
    )


def test_image_layout_with_image_index_is_a_usage_error(scanning: Scanning) -> None:
    layout, image, _ = two_platforms(scanning.tmp_path)
    code, output = scanning.run(
        "image",
        "scan",
        "--out",
        str(scanning.out),
        "--image",
        f"{REPOSITORY}@{image}",
        "--image-layout",
        str(layout.folder),
        *scanning.index_option,
        *GRYPE_AND_TRIVY,
    )
    assert code == ExitCode.USAGE_ERROR and "Give --image-layout or --image-index, not both" in output


def test_image_layout_gives_the_index_the_record_keeps(scanning: Scanning) -> None:
    layout, image, platforms = two_platforms(scanning.tmp_path)
    code, output = scanning.run(
        "image",
        "scan",
        "--out",
        str(scanning.out),
        "--image",
        f"{REPOSITORY}@{image}",
        "--image-layout",
        str(layout.folder),
        *scan("trivy", "osrelease_only_trivy.json"),
    )
    assert code == ExitCode.COVERAGE_GAP, output
    assert scanning.change().platform_digests == platforms
    assert digest((scanning.unit() / "plan" / "image-index.json").read_bytes()) == image
    assert (
        verify_record(
            load_record(scanning.unit()),
            signing_keys_source(),
            None,
            cited_files_hold=True,
            compare_with=NO_RECORDS_TO_COMPARE,
        ).problems
        == ()
    )


def test_the_written_record_passes_record_verify_and_its_report_renders(scanning: Scanning) -> None:
    code, output = scanning.scan(*GRYPE_AND_TRIVY)
    assert code == ExitCode.COVERAGE_GAP, output
    code, output = scanning.run("record", "verify", str(scanning.unit()))
    assert code == ExitCode.OK, output
    code, output = scanning.run("record", "report", str(scanning.unit()))
    assert code == ExitCode.OK, output
    assert "another party built" in " ".join(output.split())


def test_the_same_scan_again_gives_the_same_run_id(scanning: Scanning) -> None:
    scanning.scan(*GRYPE_AND_TRIVY)
    first = scanning.record().run.id
    scanning.scan(*GRYPE_AND_TRIVY)
    assert scanning.record().run.id == first


def test_assertions_loads_the_starter_vulnerability_assertions(scanning: Scanning) -> None:
    for each in (scanning.project / "assertions").iterdir():
        each.unlink()
    options = [arg for each in SCAN_STARTERS for arg in ("--assertions", str(shipped_file(f"{each}.yaml")))]
    code, output = scanning.scan_wolfi(*PLATFORMS, extra=tuple(options))
    assert code == ExitCode.COVERAGE_GAP, output
    car = scanning.record()
    index = next(ref for ref in car.evidence_refs if ref.ref_id == "plan/compiled.json")
    listed = {entry["id"] for entry in json.loads((scanning.out / index.path).read_bytes())["assertions"]}
    assert listed == set(SCAN_STARTERS)


def test_a_scan_file_with_the_content_of_the_index_is_a_usage_error(scanning: Scanning) -> None:
    same = scanning.tmp_path / "same-as-index.json"
    same.write_bytes(scanning.index.read_bytes())
    code, output = scanning.scan("--scanner", "grype", "--scanner-report", str(same))
    assert code == ExitCode.USAGE_ERROR and "have the same content" in " ".join(output.split())
    assert not scanning.out.exists()


def test_an_index_whose_name_a_record_cannot_hold_is_a_usage_error(scanning: Scanning) -> None:
    named = scanning.tmp_path / "index:1.json"
    named.write_bytes(scanning.index.read_bytes())
    scanning.index = named
    code, output = scanning.scan(*GRYPE_AND_TRIVY)
    assert code == ExitCode.USAGE_ERROR and "A record cannot name this file" in " ".join(output.split())
    assert not scanning.out.exists()


def test_the_index_and_scan_files_over_the_record_limit_together_are_a_usage_error(
    scanning: Scanning, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = (GIVEN / "osrelease_only_grype.json").stat().st_size
    index = scanning.index.stat().st_size
    monkeypatch.setattr(record_package, "MAX_GIVEN_BYTES", report + index - 1)
    code, output = scanning.scan(*scan("grype", "osrelease_only_grype.json"))
    assert code == ExitCode.USAGE_ERROR and "more than a record can keep" in output
    assert not scanning.out.exists()


def test_an_index_with_a_key_the_policy_hides_is_refused_and_not_kept(scanning: Scanning) -> None:
    config = scanning.project / ".iltero" / "config.yml"
    config.write_text(
        config.read_text(encoding="utf-8").replace("additional_paths: []", "additional_paths: [schemaVersion]"),
        encoding="utf-8",
    )
    code, output = scanning.scan(*GRYPE_AND_TRIVY)
    assert code == ExitCode.INVALID_INPUT and "redaction policy would hide" in " ".join(output.split())
    assert not (scanning.unit() / "plan" / "image-index.json").exists()


def test_a_scan_and_a_build_of_the_same_image_get_different_run_ids(monkeypatch: pytest.MonkeyPatch) -> None:
    for module in (image_scan_stage, image_build_stage):
        monkeypatch.setattr(module, "required_assertion_digest", lambda compiled: "sha256:" + "a" * 64)
    image, commit = f"sha256:{'1' * 64}", "c" * 40
    scan_key = image_scan_stage._run_key(image, commit, None)  # type: ignore[arg-type]
    build_key = image_build_stage._run_key(image, commit, None)  # type: ignore[arg-type]
    assert scan_key != build_key
    assert local_run_id(scan_key) != local_run_id(build_key)


def test_scan_help_names_no_option_of_a_build_or_a_deployment(scanning: Scanning) -> None:
    result = CliRunner().invoke(app, ["image", "scan", "--help"])
    words = " ".join(result.output.replace("│", " ").split())
    for phrase in ("at the plan stage", "pre_deploy", "pre-deploy", "image is built from", "image build"):
        assert phrase not in words
    assert "record scan results for images others built" in " ".join(
        CliRunner().invoke(app, ["image", "--help"]).output.replace("│", " ").split()
    )


def test_check_help_still_describes_the_build_and_the_deployment() -> None:
    words = " ".join(CliRunner().invoke(app, ["image", "check", "--help"]).output.replace("│", " ").split())
    assert "In a local run only, at the plan stage" in words and "pre_deploy" in words
