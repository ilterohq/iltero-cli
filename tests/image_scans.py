"""A local check of an image whose vulnerability scans the pipeline gave, for the tests of ``image check``.

The scan files are the contract's captured scanner reports.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.image.scanner_reports.grype import GrypeReport
from iltero_schemas.redaction.common.policy import BUILT_IN_REDACTION_POLICY
from iltero_schemas.vectors.paths import VECTORS

from iltero import cli
from iltero.assurance.image import artifact_stage
from iltero.assurance.image.vulnerability_scans.keep import Kept, keep_report
from tests.conftest import git_project
from tests.unit.commands.image.test_image_check import STARTERS

GIVEN = Path(str(VECTORS / "scanner_reports" / "image" / "given"))
OSRELEASE = (GIVEN / "osrelease_only_manifest.json").read_bytes()
ALPINE = (GIVEN / "alpine310_manifest.json").read_bytes()
REPOSITORY = "127.0.0.1:5000/acme/api"
# The time the stage takes its reference time from: the databases of the captured scans are a few days old then.
OBSERVED_AT = "2026-11-26T01:00:00.000Z"


def two_platform_index(*manifests: bytes) -> bytes:
    """The raw index of an image of ``linux/amd64`` platform images, one for each manifest, as a registry holds it."""
    entries = [
        {
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": digest(manifest),
            "size": len(manifest),
            "platform": {"os": "linux", "architecture": "amd64", "variant": f"v{number + 2}"},
        }
        for number, manifest in enumerate(manifests)
    ]
    return canonical_bytes(
        {"mediaType": "application/vnd.oci.image.index.v1+json", "schemaVersion": 2, "manifests": entries}
    )


class Scanned:
    """A local check of an image of two platform images, whose scans the pipeline gave. Without ``evaluator`` no
    evaluator runs, so every check is recorded as not evaluated."""

    def __init__(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        *,
        linked: bool,
        index: bytes | None = None,
        evaluator: bool = False,
    ) -> None:
        self.tmp_path, self.monkeypatch, self.capsys = tmp_path, monkeypatch, capsys
        self.project = git_project(tmp_path / "project", *STARTERS, linked=linked)
        monkeypatch.chdir(self.project)
        if not evaluator:
            monkeypatch.setattr(artifact_stage, "resolve_opa", lambda override: None)
        monkeypatch.setattr(artifact_stage, "now_rfc3339_milliseconds", lambda: OBSERVED_AT)
        self.index = tmp_path / "image-index.json"
        self.index.write_bytes(two_platform_index(OSRELEASE, ALPINE) if index is None else index)
        self.image = f"{REPOSITORY}@{digest(self.index.read_bytes())}"
        self.out = tmp_path / "out"

    def build(self, *extra: str, stage: str = "plan") -> tuple[int, str]:
        argv = ["--scratch-dir", str(self.tmp_path / "state"), "image", "check", "--stage", stage]
        self.monkeypatch.setattr(sys, "argv", ["iltero", *argv, "--out", str(self.out), *extra])
        code = cli._run()
        captured = self.capsys.readouterr()
        return code, captured.out + captured.err

    def check(self, *extra: str) -> tuple[int, str]:
        """``image check`` of the image with its index, and ``extra`` options."""
        return self.build("--image", self.image, "--image-index", str(self.index), *extra)

    def record(self) -> CAR:
        return CAR.model_validate_json((self.out / "units" / "root" / "car.json").read_bytes())

    def unit(self) -> Path:
        return self.out / "units" / "root"


def scan(tool: str, name: str) -> tuple[str, str, str, str]:
    return ("--scanner", tool, "--scanner-report", str(GIVEN / name))


GRYPE_AND_TRIVY = (
    *scan("grype", "osrelease_only_grype.json"),
    *scan("trivy", "osrelease_only_trivy.json"),
    "--scanner-package-list",
    str(GIVEN / "osrelease_only_cyclonedx.json"),
    "--vulnerability-database-metadata",
    str(GIVEN / "trivy_database_metadata.json"),
    "--vulnerability-database-age-limit-days",
    "30",
)


def wolfi_index() -> bytes:
    """The index of an image of one platform image, which Grype's captured report of the Wolfi base image names."""
    report = keep_report("grype", (GIVEN / "wolfi_base_grype.json").read_bytes(), BUILT_IN_REDACTION_POLICY)
    assert isinstance(report, Kept) and isinstance(report.read, GrypeReport)
    manifest = report.read.manifest_digest
    return canonical_bytes(
        {
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "schemaVersion": 2,
            "manifests": [
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": manifest,
                    "size": 100,
                    "platform": {"os": "linux", "architecture": "amd64"},
                }
            ],
        }
    )


WOLFI = (
    *scan("grype", "wolfi_base_grype.json"),
    "--scanner-package-list",
    str(GIVEN / "wolfi_base_cyclonedx.json"),
    "--vulnerability-database-age-limit-days",
    "30",
)


def require_image_scanners(project: Path, groups: str) -> None:
    """Make the project require the image scanner ``groups``, written as the configuration writes them."""
    config = project / ".iltero" / "config.yml"
    config.write_text(
        config.read_text(encoding="utf-8").replace(
            "image_scanner_requirements: []", f"image_scanner_requirements: {groups}"
        ),
        encoding="utf-8",
    )


def input_findings(scanned: Scanned) -> list[dict[str, Any]]:
    """The ``vulnerability_findings`` part of the evaluation input the stage kept."""
    car = scanned.record()
    reference = car.stages[Stage.PLAN].redaction.input.digest
    ref = next(ref for ref in car.evidence_refs if ref.digest == reference)
    parts: dict[str, Any] = json.loads((scanned.out / ref.path).read_bytes())
    findings: list[dict[str, Any]] = parts["vulnerability_findings"]
    return findings


def every_byte_under(folder: Path) -> bytes:
    return b"".join(path.read_bytes() for path in sorted(folder.rglob("*")) if path.is_file())
