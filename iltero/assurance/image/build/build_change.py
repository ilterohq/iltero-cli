"""The record of an image build: the files the pipeline gave, and the ``change`` the record states.

This module keeps each file the pipeline gave about the image, byte for byte, and builds the record's
``change`` from them. It names the image the build pushed, the files that describe it and the commit its
build tool names. The plan stage calls ``record_names``, ``image_build_change`` and ``keep_given_files`` once per check.
"""

from __future__ import annotations

from typing import Any, Final

from iltero_schemas.change_types import IMAGE_BUILD
from iltero_schemas.change_types.image.build import ImageBuild, check_build_metadata
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.image.vulnerability_scans import VulnerabilityScans

from iltero.assurance.car.build import EvidenceEntry
from iltero.assurance.given import GivenFile
from iltero.assurance.image.build.build_files import (
    ATTESTATION_FILE,
    INDEX_FILE,
    METADATA_FILE,
    REPORTS_DIR,
    BuildFiles,
    kept_report_name,
    report_ref,
    role_ref,
)
from iltero.assurance.image.kept_given_file import keep_given_file
from iltero.assurance.run.stage import StageFiles
from iltero.core.exceptions import InvalidInputError
from iltero.core.fs import ensure_output_dir

# The stage a build is checked at.
STAGE: Final = Stage.PLAN
# The activity this stage belongs to: the build of a container image.
ACTIVITY: Final = IMAGE_BUILD


def _roles(files: BuildFiles) -> list[tuple[str, GivenFile | None, str]]:
    """Each role a file the pipeline gave can have, the file given in it, and the name the record keeps it under."""
    return [
        ("metadata", files.metadata_file, METADATA_FILE),
        ("index", files.index_file, INDEX_FILE),
        ("attestation", files.attestation_file, ATTESTATION_FILE),
    ]


def record_names(files: BuildFiles) -> dict[str, str | None]:
    """The name the record gives the file in each role; ``None`` for a role no file was given in."""
    return {role: None if given is None else role_ref(name) for role, given, name in _roles(files)}


def keep_given_files(stage_files: StageFiles, files: BuildFiles) -> list[EvidenceEntry]:
    """Keep every file the pipeline gave, under the names ``record_names`` gives them. Return their register lines."""
    stage_dir = ensure_output_dir(stage_files.layout.stage_dir(STAGE))
    evidence = [
        keep_given_file(stage_files, given, stage_dir / name, role_ref(name))
        for _, given, name in _roles(files)
        if given is not None
    ]
    reports = files.report_files()
    if reports:
        reports_dir = ensure_output_dir(stage_dir / REPORTS_DIR)
        evidence.extend(
            keep_given_file(stage_files, given, reports_dir / kept_report_name(given.digest), report_ref(given.digest))
            for given in reports
        )
    return evidence


def _test_reports(files: BuildFiles) -> list[dict[str, Any]]:
    """Each test report the build was given, by the name the record keeps it under (the digest of its content), with its
    format, the image the pipeline says it is about and the test cases the CLI counted in the report itself. The reports
    come in the record's order already."""
    return [
        {
            "evidence_ref": report_ref(report.file.digest),
            "format": report.entry.format,
            "image_digest": report.entry.image_digest,
            "counts": report.entry.counts.model_dump(mode="json"),
        }
        for report in files.tests
    ]


def image_build_change(
    files: BuildFiles, named: dict[str, str | None], *, sent: bool, scans: VulnerabilityScans | None
) -> ImageBuild:
    """The record's ``change``: the image the build pushed, the files that describe it, and the commit its build tool
    names. ``sent`` says whether the server confirmed it was sent the attestation. ``scans`` is the account of the
    image's vulnerability scans, or ``None`` when the stage records none. Refuse a metadata file the record could not
    stand behind."""
    image = files.image
    metadata = named["metadata"]
    attestation = named["attestation"]
    commit = files.build_commit
    build = ImageBuild.model_validate(
        {
            "activity": ACTIVITY.name,
            "image": {
                "repository": image.repository,
                "digest": image.digest,
                "tag_resolution": None
                if image.tag is None or metadata is None
                else {
                    "tag": image.tag,
                    "read_from": "pipeline_metadata_file",
                    "read_from_evidence_ref": metadata,
                },
            },
            "platform_digests": files.platform_digests,
            "index_evidence_ref": named["index"],
            "reports": _test_reports(files),
            "build_commit": None
            if commit is None or metadata is None
            else {
                "commit": commit,
                "read_from": files.build_commit_read_from,
                "evidence_ref": metadata,
                "verification": "not_verified",
            },
            "attestation": None
            if attestation is None
            else {"evidence_ref": attestation, "verification": "not_verified", "sent_to_server": sent},
            # ``None`` when the stage read no scan and requires none.
            "vulnerability_scans": None if scans is None else scans.model_dump(mode="json", by_alias=True),
        }
    )
    metadata_file = files.metadata_file
    if metadata_file is not None:
        try:
            check_build_metadata(build, metadata_file.data)
        except ValueError as exc:
            raise InvalidInputError(f"{metadata_file.path}: {exc}") from None
    return build
