"""``iltero image check`` in a build run whose policy requires image scanners: the CLI scans the image itself.

The scanners are stand-ins. Each prints a captured report, changed to name the platform image it was given.
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from types import MappingProxyType, SimpleNamespace
from typing import Any

import httpx
import pytest
from iltero_schemas.canonical.common.encoding import digest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.image.served_databases import ServedVulnerabilityDatabase
from iltero_schemas.models.image.stage_files import sent_documents
from iltero_schemas.scanners import SCANNER_PIN_DIGEST
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.bundle.signing_keys import SigningKeysSource
from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.verified import verify_record
from iltero.assurance.image.build.tracked_scans import ScannerSupply
from iltero.assurance.image.vulnerability_databases.database_runs import DatabaseInputs
from iltero.assurance.scanners.pinned import InstalledScanner
from iltero.commands.image import build as build_command
from iltero.core.exit_codes import ExitCode
from tests.image_layouts import INDEX_TYPE, Layout, two_platforms
from tests.unit.assurance.image.vulnerability_databases.samples import (
    ARCHIVE,
    GRYPE_SCRIPT,
    TRIVY_SCRIPT,
    grype_database,
    stand_in,
    trivy_database,
)
from tests.unit.cloud.conftest import json_response, refused_result
from tests.unit.commands.image.test_image_check_tracked import REPOSITORY, Build
from tests.unit.commands.image.test_image_check_tracked import build as build  # the fixture

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="image scans run on Linux and macOS only")

CAPTURED = Path(str(VECTORS / "scanner_reports" / "image" / "given" / "alpine310_trivy.json"))
PACKAGES = CAPTURED.with_name("wolfi_base_cyclonedx.json")
# The run's token was issued on 2026-09-16.
DATABASES = tuple(
    trivy_database(role, built="2026-09-15T06:00:00Z") for role in ("java_database", "vulnerability_database")
)
# Prints the captured report about the one platform image of the layout in the working folder.
SCAN = f"""
import json, pathlib, sys
if "--input" in sys.argv:
    blobs = pathlib.Path("layout/blobs/sha256")
    named = json.loads(pathlib.Path("layout/index.json").read_text())["manifests"][0]["digest"]
    manifest = json.loads((blobs / named.removeprefix("sha256:")).read_text())
    report = json.loads(pathlib.Path({str(CAPTURED)!r}).read_text())
    config = manifest["config"]["digest"]
    report["ArtifactID"] = report["Metadata"]["ImageID"] = config
    report["Metadata"]["ImageConfig"] |= json.loads((blobs / config.removeprefix("sha256:")).read_text())
    layer = manifest["layers"][0]["digest"]
    report["Metadata"]["Layers"][0]["Digest"] = layer
    report["Metadata"]["DiffIDs"] = report["Metadata"]["ImageConfig"]["rootfs"]["diff_ids"]
    report["Metadata"]["Layers"][0]["DiffID"] = report["Metadata"]["DiffIDs"][0]
    print(json.dumps(report))
    sys.exit(0)
"""

CAPTURED_GRYPE = CAPTURED.with_name("alpine310_grype.json")
# Prints the captured Grype report about the platform image, and writes the package list beside it.
GRYPE_SCAN = f"""
import base64, json, pathlib, sys
if "layout" in " ".join(sys.argv):
    blobs = pathlib.Path("layout/blobs/sha256")
    named = json.loads(pathlib.Path("layout/index.json").read_text())["manifests"][0]["digest"]
    manifest = (blobs / named.removeprefix("sha256:")).read_bytes()
    config = json.loads(manifest)["config"]["digest"]
    report = json.loads(pathlib.Path({str(CAPTURED_GRYPE)!r}).read_text())
    target = report["source"]["target"]
    target["manifestDigest"], target["imageID"] = named, config
    target["manifest"] = base64.b64encode(manifest).decode()
    configuration = (blobs / config.removeprefix("sha256:")).read_bytes()
    target["config"] = base64.b64encode(configuration).decode()
    layers = json.loads(configuration)["rootfs"]["diff_ids"]
    target["layers"] = [target["layers"][0] | {{"digest": layer}} for layer in layers]
    target["architecture"] = json.loads(configuration)["architecture"]
    # The database is the one the server chose, as Grype would name it.
    report["descriptor"]["db"]["status"] |= {{"schemaVersion": "v6.1.11", "built": "2026-09-15T06:00:00Z"}}
    packages = json.loads(pathlib.Path({str(PACKAGES)!r}).read_text())
    packages["metadata"]["component"]["version"] = named
    pathlib.Path("packages.json").write_text(json.dumps(packages))
    print(json.dumps(report))
    sys.exit(0)
"""


# The command's own supply, which the fixture replaces.
REAL_SUPPLY: Any = build_command._scanner_supply


class Scanning:
    """A build run that requires Trivy, with an image of two platforms and a stand-in Trivy."""

    def __init__(self, build: Build) -> None:
        self.build = build
        self.scripts = {"trivy": SCAN + TRIVY_SCRIPT, "grype": GRYPE_SCAN + GRYPE_SCRIPT}
        # What the stage asked for, in order.
        self.asked: list[str] = []
        self.layout, self.image, self.platforms = two_platforms(build.tmp_path)
        build.image = self.image
        self.programs = build.tmp_path / "programs"
        self.programs.mkdir()
        build.terms["run_settings"] |= {
            "scanner_requirements": [{"any_of": ["trivy"]}],
            "vulnerability_databases": [each.model_dump(mode="json") for each in DATABASES],
            "vulnerability_database_age_limit": {
                "days": 5,
                "source": "build_policy",
                "policy_version": "3f0f6b0e-7d55-4a55-9a44-0c8f4a4b2f11",
            },
            "scanner_pin_digest": SCANNER_PIN_DIGEST,
        }
        build.monkeypatch.setattr(
            build_command, "_scanner_supply", lambda prepared: ScannerSupply(self.installed, self.fetched)
        )

    def installed(self, tool: str) -> InstalledScanner:
        self.asked.append(f"{tool} installed")
        return stand_in(self.programs, tool, self.scripts[tool])

    def fetched(self, served: Sequence[ServedVulnerabilityDatabase], tool: str, folder: Path) -> DatabaseInputs:
        self.asked.append(f"{tool} databases")
        if tool == "grype":
            archive = folder / "vulnerability-db.tar.zst"
            archive.write_bytes(ARCHIVE)
            return DatabaseInputs(archive, MappingProxyType({}))
        return DatabaseInputs(None, MappingProxyType({}))

    def check(self, *extra: str, layout: bool = True) -> tuple[int, str]:
        given = ("--image-layout", str(self.layout.folder)) if layout else ()
        code, output = self.build.check(*given, *extra, build=("--image", f"{REPOSITORY}@{self.image}"))
        return code, " ".join(output.split())

    def accept_either_scanner(self) -> None:
        databases = (grype_database(built="2026-09-15T06:00:00Z"), *DATABASES)
        self.settings(
            scanner_requirements=[{"any_of": ["grype", "trivy"]}],
            vulnerability_databases=[each.model_dump(mode="json") for each in databases],
        )

    def settings(self, **changes: Any) -> None:
        self.build.terms["run_settings"] |= changes


@pytest.fixture
def scanning(build: Build) -> Scanning:
    return Scanning(build)


def _scans(record: CAR) -> Any:
    return record.change.vulnerability_scans  # type: ignore[union-attr]


@posix_only
def test_the_cli_scans_every_platform_image_and_records_its_own_scans(scanning: Scanning) -> None:
    code, output = scanning.check()
    assert code == ExitCode.COVERAGE_GAP, output
    record = scanning.build.record()
    block = _scans(record)
    assert [(scan.tool, scan.platform_digest, scan.scan_read, scan.reasons) for scan in block.scans] == [
        # The captured image is of Alpine 3.10, which its maintainers no longer support.
        ("trivy", digest, True, ["operating_system_end_of_life"])
        for digest in scanning.platforms
    ]
    assert {scan.run_details.ran_by for scan in block.scans} == {"iltero_cli"}
    assert block.scanner_pin_digest == SCANNER_PIN_DIGEST
    assert scanning.asked == ["trivy installed", "trivy databases"]
    unit = scanning.build.tmp_path / "out" / "units" / "root"
    for scan in block.scans:
        assert (unit / f"{scan.report_evidence_ref}").is_file()
    verified = verify_record(
        load_record(unit),
        SigningKeysSource(None, option_offered=False),
        None,
        cited_files_hold=True,
        compare_with=NO_RECORDS_TO_COMPARE,
    )
    assert verified.problems == ()


@posix_only
def test_a_scanner_that_fails_leaves_its_images_not_scanned_and_is_named_in_a_warning(scanning: Scanning) -> None:
    failing = SCAN.replace("    print(json.dumps(report))\n    sys.exit(0)", "    sys.exit(3)")
    scanning.scripts["trivy"] = failing + TRIVY_SCRIPT
    code, output = scanning.check()
    assert code == ExitCode.COVERAGE_GAP, output
    assert "Trivy's scan of" in output and "ended with exit code 3" in output
    assert {tuple(scan.reasons) for scan in _scans(scanning.build.record()).scans} == {("platform_image_not_scanned",)}


@posix_only
def test_both_scanners_run_when_the_run_accepts_either(scanning: Scanning) -> None:
    scanning.accept_either_scanner()
    code, output = scanning.check()
    assert code == ExitCode.COVERAGE_GAP, output
    block = _scans(scanning.build.record())
    assert [(scan.tool, scan.scan_read) for scan in block.scans] == [("grype", True), ("trivy", True)] * 2
    assert scanning.asked == ["grype installed", "trivy installed", "grype databases", "trivy databases"]


@posix_only
def test_a_scanner_that_crashes_stops_the_stage_at_once_when_the_run_accepts_either(scanning: Scanning) -> None:
    scanning.accept_either_scanner()
    scanning.scripts["grype"] = GRYPE_SCAN.replace("print(json.dumps(report))", "sys.exit(3)") + GRYPE_SCRIPT
    code, output = scanning.check()
    assert code == ExitCode.EVALUATOR_ERROR, output
    assert "ended with exit code 3. The run accepts another scanner's report instead" in output
    # The stage does not go on to the other scanner.
    assert "trivy databases" not in scanning.asked
    assert not (scanning.build.tmp_path / "out" / "units" / "root" / "car.json").exists()


@posix_only
def test_a_report_too_large_to_record_stops_the_stage_when_the_run_accepts_either_scanner(scanning: Scanning) -> None:
    scanning.accept_either_scanner()
    many = (
        'result = next(each for each in report["Results"] if each.get("Vulnerabilities"))\n'
        '    result["Vulnerabilities"] = [result["Vulnerabilities"][0]] * 15001\n    '
    )
    scanning.scripts["trivy"] = SCAN.replace("print(json.dumps(report))", many + "print(json.dumps(report))") + (
        TRIVY_SCRIPT
    )
    code, output = scanning.check()
    assert code == ExitCode.EVALUATOR_ERROR, output
    assert (
        "larger than a record can hold" in output and "not counted. The run accepts another scanner's report" in output
    )
    assert not (scanning.build.tmp_path / "out" / "units" / "root" / "car.json").exists()


def test_an_index_that_names_no_platform_is_refused_before_any_download(scanning: Scanning) -> None:
    layout = Layout(scanning.build.tmp_path / "no-platform")
    image, _ = layout.json_blob({"schemaVersion": 2, "mediaType": INDEX_TYPE, "manifests": [layout.image("amd64")]})
    layout.name_image(image, INDEX_TYPE)
    scanning.layout, scanning.image, scanning.build.image = layout, image, image
    code, output = scanning.check()
    assert code == ExitCode.INVALID_INPUT and "names a platform image with no platform" in output
    assert scanning.asked == []


def test_a_required_scan_without_an_image_layout_is_a_usage_error_before_any_download(scanning: Scanning) -> None:
    index = scanning.build.tmp_path / "index.json"
    index.write_bytes(
        scanning.layout.folder.joinpath("blobs", "sha256", scanning.image.removeprefix("sha256:")).read_bytes()
    )
    code, output = scanning.check("--image-index", str(index), layout=False)
    assert code == ExitCode.USAGE_ERROR and "Give --image-layout" in output
    assert scanning.asked == []


def test_a_layout_without_a_layer_is_refused_before_any_download(scanning: Scanning) -> None:
    blobs = scanning.layout.folder / "blobs" / "sha256"
    (layer,) = [path for path in blobs.iterdir() if path.read_bytes() == b"arm64 layer"]
    layer.unlink()
    code, _ = scanning.check()
    assert code == ExitCode.INVALID_INPUT
    assert scanning.asked == []


def test_a_database_the_server_did_not_serve_stops_the_stage_even_when_another_scanner_is_accepted(
    scanning: Scanning,
) -> None:
    scanning.settings(
        scanner_requirements=[{"any_of": ["grype", "trivy"]}],
        vulnerability_databases=[grype_database(built="2026-09-15T06:00:00Z").model_dump(mode="json")],
        vulnerability_databases_not_served=[
            {
                "tool": "trivy",
                "database": "vulnerability_database",
                "reason": "no_release_kept",
                "other_database": None,
            }
        ],
    )
    code, output = scanning.check()
    assert code == ExitCode.EVALUATOR_ERROR, output
    assert "The CLI runs every scanner the run names, so the image cannot be checked." in output
    assert scanning.asked == []


def test_a_run_opened_for_other_scanner_releases_stops_the_stage(scanning: Scanning) -> None:
    scanning.settings(scanner_pin_digest="sha256:" + "0" * 64)
    code, output = scanning.check()
    assert code == ExitCode.EVALUATOR_ERROR and "opened for other scanner releases" in output
    assert scanning.asked == []


def test_a_database_over_the_age_limit_stops_the_stage_before_any_download(scanning: Scanning) -> None:
    old = [trivy_database(role, built="2026-09-01T06:00:00Z") for role in ("java_database", "vulnerability_database")]
    scanning.settings(vulnerability_databases=[each.model_dump(mode="json") for each in old])
    code, _ = scanning.check()
    assert code == ExitCode.EVALUATOR_ERROR
    assert scanning.asked == []


@posix_only
def test_a_token_too_short_for_a_scan_stops_the_stage(scanning: Scanning) -> None:
    scanning.build.terms["expires_at"] = "2026-09-16T18:39:00Z"
    code, output = scanning.check()
    assert code == ExitCode.EVALUATOR_ERROR and "did not end in time" in output
    assert "trivy databases" not in scanning.asked


def test_the_command_takes_scanners_from_the_chosen_cache_and_databases_from_the_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked: list[object] = []

    class Pinned:
        def installed(self, host: object, cache: Path) -> str:
            asked.append(cache)
            return "the scanner"

    monkeypatch.setattr(build_command, "PINNED_SCANNERS", {"trivy": Pinned()})
    monkeypatch.setattr(build_command, "database_download", lambda environ: asked.append(environ) or "the download")
    prepared = SimpleNamespace(settings=SimpleNamespace(cache_dir=tmp_path / "cache"))
    supply = REAL_SUPPLY(prepared)
    assert supply.installed("trivy") == "the scanner" and supply.fetch_database == "the download"
    assert asked == [os.environ, tmp_path / "cache"]


@posix_only
def test_upload_sends_the_index_and_every_scan_file_with_the_record_in_the_record_s_order(scanning: Scanning) -> None:
    code, output = scanning.check()
    assert code == ExitCode.COVERAGE_GAP, output
    record = scanning.build.record()
    listed = sent_documents(record, Stage.PLAN)
    # The index, then for each of the two platform images its manifest and its report. Trivy lists no packages.
    assert [kind for kind, _ in listed] == ["image_index", *["platform_manifest"] * 2, *["image_scanner_report"] * 2]
    (first, _), *files = scanning.build.sent_parts()
    assert first == "record"
    assert [(name, digest(content)) for name, content in files] == [(ref.ref_id, ref.digest) for _, ref in listed]
    assert "Sent the unit's record with 5 files. The server found that the image index matches the record." in output


@posix_only
def test_a_scan_file_the_server_cannot_read_stops_the_upload(scanning: Scanning) -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        answer = json.loads(scanning.build.record_answer(request).read())
        answer["files"][-1]["outcome"] = "not_a_document_of_its_kind"
        answer["results"] = [refused_result("kept_file_missing_or_unreadable")]
        return json_response(200, answer)

    scanning.build.server.routes[("POST", "/v1/assurance/records")] = refuse
    code, output = scanning.check()
    assert code == ExitCode.INTEGRITY_FAILED, output
    assert "cannot read the image scanner report units/root/" in output
    assert "(kept_file_missing_or_unreadable)" in output
