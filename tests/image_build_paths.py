"""The paths of a captured image build, as the tests of its files give them to the CLI."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import Any

from iltero.assurance.image.build.build_files import BuildFilePaths
from iltero.assurance.image.build.build_tools import BUILD_TOOLS, DEFAULT_BUILD_TOOL
from iltero.assurance.image.build.reports import DEFAULT_TEST_REPORT_FORMAT, TEST_REPORT_FORMATS
from iltero.assurance.image.reference import ImageReference, image_reference
from iltero.assurance.image.vulnerability_scans.given_files import ScanFilePaths
from tests.conftest import IMAGE_FIXTURES

BUILDX = BUILD_TOOLS[DEFAULT_BUILD_TOOL]
# The image the captured build pushed for two platforms.
INDEX_IMAGE = json.loads((IMAGE_FIXTURES / "buildx-metadata-index.json").read_bytes())["containerimage.digest"]


def image_of(name: str = "127.0.0.1:5000/acme/api:1.4.2", digest_value: str = INDEX_IMAGE) -> ImageReference:
    return image_reference(f"{name}@{digest_value}")


def written_json(tmp_path: Path, name: str, document: Any) -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


NO_SCANS = ScanFilePaths(reports=(), package_lists=(), trivy_database_metadata={})


def build_file_paths(**changes: Any) -> BuildFilePaths:
    paths = BuildFilePaths(
        image=image_of(),
        build_metadata=IMAGE_FIXTURES / "buildx-metadata-index.json",
        build_tool=BUILDX,
        image_index=IMAGE_FIXTURES / "image-index.json",
        attestation=IMAGE_FIXTURES / "attestation-image.sigstore.json",
        test_reports=(IMAGE_FIXTURES / "junit-passing.xml",),
        test_report_format=TEST_REPORT_FORMATS[DEFAULT_TEST_REPORT_FORMAT],
        image_layout=None,
        scans=NO_SCANS,
        age_limit_days=None,
    )
    return dataclasses.replace(paths, **changes)
