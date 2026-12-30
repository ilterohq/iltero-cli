"""The scan of an external image: an image another party built, whose vulnerability scans the pipeline gives. Its plan
stage is its only stage.

The files the pipeline gave are read and checked before anything else, so a mistake in them is found before a run is
opened.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from iltero_schemas.models.common.assertion import Stage

from iltero.assurance.change_types.protocol import StageRunner
from iltero.assurance.image.artifact_stage import image_stage_inputs
from iltero.assurance.image.scan.files import ScanFiles
from iltero.assurance.image.scan.stage import ImageScanInputs, assure_external_image_scan
from iltero.assurance.run.request import AssureRequest
from iltero.assurance.run.stage import AssureOutcome
from iltero.config.sources import image_scanner_requirements_of


def scan_inputs(request: AssureRequest, files: ScanFiles) -> ImageScanInputs:
    """Build the stage's inputs from the files ``read_scan_image_files`` read, and the request."""
    requirements = image_scanner_requirements_of(request.config)
    return ImageScanInputs(common=image_stage_inputs(request, requirements), files=files)


def _plan(request: AssureRequest, files: ScanFiles) -> AssureOutcome:
    return assure_external_image_scan(scan_inputs(request, files))


class ExternalImageScanChange:
    """The adapter for the scan of an external image. It has one stage, the plan stage."""

    stages: Final[Mapping[Stage, StageRunner[ScanFiles]]] = MappingProxyType({Stage.PLAN: _plan})
