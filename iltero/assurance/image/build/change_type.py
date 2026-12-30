"""An image release: a container image, built once and then deployed. Its build is checked at the plan stage.

The files the pipeline gave about the image are read and checked before anything else, so a mistake in them is
found before a run on the server is opened, or an image is fixed for the unit there.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.scanners import ScannerRequirement
from iltero_schemas.redaction.common.policy import RedactionPolicy

from iltero.assurance.change_types.protocol import StageRunner
from iltero.assurance.image.artifact_stage import image_stage_inputs
from iltero.assurance.image.build.build_files import BuildFilePaths, BuildFiles, read_build_files
from iltero.assurance.image.build.build_tools import BUILD_TOOLS, DEFAULT_BUILD_TOOL
from iltero.assurance.image.build.options import ImageOptions
from iltero.assurance.image.build.reports import DEFAULT_TEST_REPORT_FORMAT, TEST_REPORT_FORMATS
from iltero.assurance.image.build.stage import ImageBuildInputs, assure_image_build
from iltero.assurance.image.build.tracked_scans import ScannerSupply
from iltero.assurance.image.reference import image_reference
from iltero.assurance.run.request import AssureRequest
from iltero.assurance.run.stage import AssureOutcome
from iltero.config.sources import image_scanner_requirements_of


def read_image_files(options: ImageOptions, policy: RedactionPolicy) -> BuildFiles:
    """The image and every file the pipeline gave about it, read and checked against each other and ``policy``."""
    return read_build_files(
        BuildFilePaths(
            image=image_reference(options.image),
            build_metadata=options.build_metadata,
            build_tool=BUILD_TOOLS[DEFAULT_BUILD_TOOL],
            image_index=options.image_index,
            attestation=options.attestation,
            test_reports=options.test_reports,
            test_report_format=TEST_REPORT_FORMATS[DEFAULT_TEST_REPORT_FORMAT],
            image_layout=options.image_layout,
            scans=options.scans,
            age_limit_days=options.age_limit_days,
        ),
        policy,
    )


@dataclass(frozen=True)
class BuildStageOptions:
    """What the command gives the build's stage: the files ``read_image_files`` read, and where to get the scanners it
    runs in a run the server opened."""

    files: BuildFiles
    scanners: ScannerSupply


def build_inputs(request: AssureRequest, options: BuildStageOptions) -> ImageBuildInputs:
    """Build the stage's inputs from ``options`` and the request."""
    served = request.origin.terms.served
    # A run the server opened takes its groups from the server, never from the project.
    requirements = (
        image_scanner_requirements_of(request.config)
        if served is None
        else tuple(
            ScannerRequirement.model_validate({"any_of": group})
            for group in sorted(map(sorted, served.scanner_requirements))
        )
    )
    return ImageBuildInputs(
        common=image_stage_inputs(request, requirements), files=options.files, scanners=options.scanners
    )


def _plan(request: AssureRequest, options: BuildStageOptions) -> AssureOutcome:
    return assure_image_build(build_inputs(request, options))


class ImageRelease:
    """The adapter for an image release. Its build has one stage, the plan stage."""

    stages: Final[Mapping[Stage, StageRunner[BuildStageOptions]]] = MappingProxyType({Stage.PLAN: _plan})
