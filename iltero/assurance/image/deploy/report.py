"""What a report says about an image deployment: the image approved, the image deployed, and what the workload ran.

The lines are the ones ``record verify`` prints for a deployment, so the two never disagree.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Final

from iltero_schemas.assertions import DEPLOYED_IMAGE_MATCHES_ID
from iltero_schemas.change_types import ImageDeploy
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.run_settings import RunSettings
from iltero_schemas.models.image.cited_scans import cited_scans
from iltero_schemas.models.image.deploy import accepted_image_scans, accepted_of
from iltero_schemas.models.image.external_images import AcceptedExternalImage
from iltero_schemas.models.image.vulnerability_markers import FROM_THE_BUILD_AT_A_DEPLOY

from iltero.assurance.car.loaded_record import Record
from iltero.assurance.car.report.display import NoteLine, gap_from_the_build_note, scanner_words
from iltero.assurance.car.report.location import CodeLine, UnitLocation
from iltero.assurance.car.report.model import Block, Paragraph, Section, Table
from iltero.assurance.car.report.text import NOT_RECORDED, plain
from iltero.assurance.car.report.words import stage_name
from iltero.assurance.car.resolutions import Resolutions
from iltero.assurance.image.deploy.record_checks import image_deployment_line, image_reading_line
from iltero.assurance.image.deploy.vulnerability_notes import finding_lines_of, vulnerability_notes_of
from iltero.assurance.image.scan_notes import clean, worded


def _deploy(car: CAR) -> ImageDeploy:
    """The record's deployment; the registry only gives this part a record of an image deployment."""
    if not isinstance(car.change, ImageDeploy):
        raise TypeError(f"the record is of the {car.change.activity} activity")
    return car.change


# What the report says of the built-in check that compares the deployed image with the checked one, by its status.
_MATCHED: Final = {
    "pass": "Yes, according to the image the pipeline reports it deployed. Nothing observed the deployment.",
    "fail": "No. The pipeline reports it deployed a different image from the one checked.",
}
_UNDECIDED: Final = "Not decided. The check that compares the two images gave no answer."


# What the digest of a file as given is, by who opened the run.
KEYED_GIVEN: Final = (
    "In a run Iltero Platform opened, the record names each file as given by a digest keyed for the run. Only someone "
    "who holds the run's key can check it against a file. The record does not hold the key."
)
NO_GIVEN: Final = "In a local run, the record names no digest of a file as the pipeline gave it."


def _given(value: str | None) -> str:
    return NOT_RECORDED if value is None else plain(value)


class ImageDeployReport:
    """The report's part for an image deployment."""

    nothing_read_back: Final = "Nothing read the workload back after the deployment."
    cannot_read_back: Final = (
        "The CLI cannot read the workload the image runs in, so nothing checked it after the deployment."
    )

    def change_rows(self, record: Record) -> tuple[tuple[str, str], ...]:
        deploy = _deploy(record.car)
        image = ("Image", f"{deploy.image.repository}@{deploy.image.digest}")
        accepted = accepted_of(deploy)
        if isinstance(accepted, AcceptedExternalImage):
            scan_run = (
                "None. No scan run was accepted for this image." if accepted.scan is None else accepted.scan.run_id
            )
            return (image, ("Accepted external image", accepted.id), ("Scan run", scan_run))
        build = "None. No build was accepted for this image." if deploy.build is None else str(deploy.build.run_id)
        return (image, ("Build run", build))

    def change_blocks(self, record: Record) -> list[Block]:
        check = _deploy(record.car).drift_check
        if check is None:
            return []
        refs = {ref.ref_id: ref for ref in record.car.evidence_refs}
        rows = tuple(
            (
                plain(ref.path),
                _given(ref.source.digest),
                plain(ref.digest),
            )
            for file in check.files_read()
            if (ref := refs.get(file.ref_id)) is not None and ref.source is not None
        )
        opened_by_server = record.car.run.opened_by == "server"
        given = "Digest as given, keyed for this run" if opened_by_server else "Digest as given"
        return [
            Paragraph(
                "The record keeps the files the reading of the workload was taken from. Each keeps only the fields "
                "the reading uses: every other field is hidden, such as a container's environment values. "
                + (KEYED_GIVEN if opened_by_server else NO_GIVEN)
            ),
            Table(("File", given, "Digest as kept"), rows, (True, True, True)),
        ]

    def extra_sections(
        self, record: Record, resolutions: Resolutions | None, *, list_names: bool
    ) -> tuple[Section, ...]:
        return ()

    def deployment_blocks(self, car: CAR) -> list[Block]:
        return [Paragraph(image_deployment_line(car)), Paragraph(image_reading_line(car))]

    def match_row(self, car: CAR) -> tuple[str, str] | None:
        label = "Deployed image is the checked image"
        if Stage.POST_DEPLOY not in car.stages:
            return (label, "Not checked, because the record has no post-deploy stage.")
        found = {
            event.evaluation.status for event in car.listed_events if event.assertion.id == DEPLOYED_IMAGE_MATCHES_ID
        }
        return (label, _MATCHED.get(found.pop() if len(found) == 1 else "", _UNDECIDED))

    def uncertain(self, car: CAR) -> list[str]:
        deploy = _deploy(car)
        found = []
        if deploy.deployment is not None:
            found.append(
                "The pipeline reported the deployment no later than the time shown. The record does not show when it "
                "deployed the image."
            )
        if deploy.drift_check is not None:
            found.append(
                "The CLI was given the files of the reading no later than the time shown. The record does not show "
                "when the pipeline read the cluster."
            )
            found.append(
                f"The cluster and the workload are the ones the pipeline named. The record does not show that they "
                f"belong to environment {car.subject.environment_name}."
            )
        return found

    def deployed(self, car: CAR) -> bool:
        return _deploy(car).deployment is not None

    def code_lines(self, car: CAR, location: UnitLocation, subjects: Iterable[str]) -> dict[str, CodeLine]:
        # A deployment's subject is its change, which no line of code declares, so a finding points at the unit's
        # folder.
        return {}

    def scan_lines(self, car: CAR) -> tuple[str, ...]:
        """One line for each scan the accepted build or accepted external image cites: the scanner, its version and the
        platform image. A scan of an accepted build also names the digest of the build record it comes from."""
        deploy = _deploy(car)
        accepted = accepted_image_scans(deploy)
        if accepted is None or accepted.vulnerability_scans is None:
            return ()
        source = "" if deploy.build is None else f", cited from the build record {clean(deploy.build.record_digest)}"
        return tuple(
            f"{stage_name(Stage.PRE_DEPLOY)} stage: {scanner_words(each.scan.tool)} "
            f"{clean(each.scan.run_details.tool_version)} scan of platform image {clean(each.platform_digest)}{source}"
            for each in cited_scans(accepted.vulnerability_scans)
        )

    def reason_notes(self, car: CAR) -> Mapping[str, str]:
        """At a deployment of an accepted build, a gap that comes from the build's scans says to fix it in the build.
        An accepted external image has no build to fix, so it has no such note."""
        if isinstance(accepted_of(_deploy(car)), AcceptedExternalImage):
            return {}
        note = worded(gap_from_the_build_note)
        return {} if note is None else dict.fromkeys(FROM_THE_BUILD_AT_A_DEPLOY, note)

    def vulnerability_notes(self, record: Record, files: KeptFiles, settings: RunSettings | None) -> tuple[str, ...]:
        return vulnerability_notes_of(record, files, settings)

    def finding_lines(self, record: Record, files: KeptFiles) -> Mapping[str, tuple[NoteLine, ...]]:
        return finding_lines_of(record, files)
