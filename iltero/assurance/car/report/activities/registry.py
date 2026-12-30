"""The report's part for each activity, by the activity's name. Adding an activity adds one module and one entry."""

from __future__ import annotations

from types import MappingProxyType

from iltero_schemas.change_types import EXTERNAL_IMAGE_SCAN, IAC_CHANGE, IAC_RUNTIME_CHECK, IMAGE_BUILD, IMAGE_DEPLOY
from iltero_schemas.models.common.car import CAR

from iltero.assurance.car.report.activities.protocol import ActivityReport
from iltero.assurance.iac.car.report import IacReport
from iltero.assurance.iac.runtime.report import IacRuntimeCheckReport
from iltero.assurance.image.build.report import ImageBuildReport
from iltero.assurance.image.deploy.report import ImageDeployReport
from iltero.assurance.image.scan.report import ExternalImageScanReport

_REPORTS: dict[str, ActivityReport] = {
    IAC_CHANGE.name: IacReport(),
    IAC_RUNTIME_CHECK.name: IacRuntimeCheckReport(),
    IMAGE_BUILD.name: ImageBuildReport(),
    IMAGE_DEPLOY.name: ImageDeployReport(),
    EXTERNAL_IMAGE_SCAN.name: ExternalImageScanReport(),
}
ACTIVITY_REPORTS = MappingProxyType(_REPORTS)


def activity_report(car: CAR) -> ActivityReport:
    """The report's part for the record's activity. Every activity the contract names has one; a named test holds
    the two lists together."""
    return ACTIVITY_REPORTS[car.change.activity]
