"""Every file the pipeline gave about one image build, read once and checked together.

Each file is checked on its own when it is read: the metadata file ties the
tag to the image, the index is the image's, and the attestation is about the
image. The rules here hold across the files:

- A tag needs the build tool's metadata file, which ties it to the digest.
- An image needs its index, so the record names its platforms, unless the
  build tool's metadata file says it was pushed as one manifest.
- Each file is a different file: the record names each by its role.
- Each report is kept under the digest of its content (plan/reports/sha256-<hex>.xml).
  The pipeline's name for it stays in the register entry.
- The record keeps every file as the pipeline gave it, so the CLI refuses a
  file in which the redaction policy would hide a value. That covers the
  JSON files, the text of each test report and the statement the attestation
  signs. In the build tool's metadata file and in the attestation's statement,
  the CLI lets through a list that holds only the ids of the build's secrets.
  It still checks each id. A project's own rule for the list comes first, where
  the project can name it.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.image.build_reports import MAX_REPORTS
from iltero_schemas.models.image.report_matches_platform import PlatformImage
from iltero_schemas.redaction.common.paths import PathPattern
from iltero_schemas.redaction.common.policy import ExemptPaths, RedactionPolicy

from iltero.assurance.adapters._io import parse_json
from iltero.assurance.artifacts.writer import refuse_hidden_in_kept_file
from iltero.assurance.car import record_package
from iltero.assurance.file_names import check_file_names
from iltero.assurance.given import GivenFile
from iltero.assurance.image.build.attestation import Attestation, read_attestation
from iltero.assurance.image.build.build_tool import BuildTool
from iltero.assurance.image.build.build_tools import BUILD_TOOLS, BuildMetadata, read_build_metadata
from iltero.assurance.image.build.report_of_tests import TestReportFormat
from iltero.assurance.image.build.reports import GivenTestReport, read_test_report
from iltero.assurance.image.index import ImageIndex, index_of, platform_images, read_index
from iltero.assurance.image.layout import BLOBS_FOLDER, ImageLayout, read_layout
from iltero.assurance.image.reference import ImageReference
from iltero.assurance.image.vulnerability_scans.given_files import GivenScanFiles, ScanFilePaths, read_scan_files
from iltero.core.exceptions import InvalidInputError, UsageError

# The names the record keeps the files of each role under, in the stage's directory.
METADATA_FILE: Final = "build-metadata.json"
INDEX_FILE: Final = "image-index.json"
ATTESTATION_FILE: Final = "attestation.sigstore.json"
# The folder of the stage's directory that the reports are kept in, and the start of the name the record gives each.
REPORTS_DIR: Final = "reports"
_REPORT_REF_PREFIX: Final = f"{Stage.PLAN.value}/{REPORTS_DIR}/"
# The end of a kept report's name. Every report format the contract reads is XML.
_REPORT_SUFFIX: Final = ".xml"


@dataclass(frozen=True)
class BuildFilePaths:
    """The image and the files the pipeline gave about it, as the command resolved them."""

    image: ImageReference
    build_metadata: Path | None
    build_tool: BuildTool
    image_index: Path | None
    attestation: Path | None
    test_reports: tuple[Path, ...]
    test_report_format: TestReportFormat
    image_layout: Path | None
    scans: ScanFilePaths
    age_limit_days: int | None


@dataclass(frozen=True, repr=False)
class BuildFiles:
    """The image, and every file the pipeline gave about it, read and checked."""

    image: ImageReference
    metadata: BuildMetadata | None
    index: ImageIndex | None
    attestation: Attestation | None
    tests: tuple[GivenTestReport, ...]
    # Each platform image the index lists, or the image itself when it was pushed as one manifest.
    platform_images: tuple[PlatformImage, ...]
    # The image layout the pipeline gave, if any: it holds the platform images' manifests.
    layout: ImageLayout | None
    # The vulnerability scan files the pipeline gave, and the age limit it gave for their databases.
    scan_files: GivenScanFiles
    age_limit_days: int | None

    @property
    def platform_digests(self) -> list[str]:
        """The digest of each platform's image, in order; empty for an image pushed as one manifest."""
        return [] if self.index is None else list(self.index.platform_digests)

    @property
    def build_commit(self) -> str | None:
        """The commit the build tool's metadata file says the image was built from; ``None`` when it names none."""
        return None if self.metadata is None else self.metadata.pushed.commit

    @property
    def build_commit_read_from(self) -> str | None:
        """Where the build tool wrote that commit, as the contract names the place; ``None`` when it names none."""
        return None if self.metadata is None else self.metadata.pushed.commit_read_from

    @property
    def metadata_file(self) -> GivenFile | None:
        return None if self.metadata is None else self.metadata.given.file

    @property
    def index_file(self) -> GivenFile | None:
        return None if self.index is None else self.index.file

    @property
    def attestation_file(self) -> GivenFile | None:
        return None if self.attestation is None else self.attestation.given.file

    def report_files(self) -> list[GivenFile]:
        """Every test report the build was given, in the order the record lists them."""
        return [report.file for report in self.tests]

    def all_files(self) -> list[GivenFile]:
        """Every file the pipeline gave, whatever its role."""
        roles = [self.metadata_file, self.index_file, self.attestation_file]
        return [given for given in roles if given is not None] + self.report_files()

    def checked_contents(self) -> list[tuple[Any, Path]]:
        """Everything the redaction check reads under the project's policy, each with the file it came from. The build
        tool's metadata file and the attestation's statement are checked on their own, by ``refuse_hidden_in_metadata``
        and ``refuse_hidden_in_statement``."""
        held: list[tuple[Any, Path]] = []
        if self.index is not None:
            held.append((self.index.given.document, self.index.file.path))
        if self.attestation is not None:
            held.append((self.attestation.given.document, self.attestation.given.file.path))
        held.extend((report.content, report.file.path) for report in self.tests)
        return held


def role_ref(name: str) -> str:
    """The name the record gives the file it keeps under ``name`` in the stage's directory."""
    return f"{Stage.PLAN.value}/{name}"


def kept_report_name(digest: str) -> str:
    """The file name a report is kept under: the digest of its content. The record keeps the name the pipeline gave it
    in the report's register entry, so no name a pipeline chooses ever becomes a path in the record."""
    return f"{digest.replace(':', '-', 1)}{_REPORT_SUFFIX}"


def report_ref(digest: str) -> str:
    """The name the record gives a report it keeps, from the digest of the report's content."""
    return f"{_REPORT_REF_PREFIX}{kept_report_name(digest)}"


def _in_the_records_order(reports: Iterable[GivenTestReport]) -> tuple[GivenTestReport, ...]:
    """The test reports ordered by the name the record keeps each under, which is the order the record lists them in.
    An evaluation input carries them in the same order, so the server can work it out again from the record."""
    return tuple(sorted(reports, key=lambda report: report_ref(report.file.digest)))


def _check_options(paths: BuildFilePaths) -> None:
    """Refuse, before any file is read, options that do not fit together."""
    if paths.image.tag is not None and paths.build_metadata is None:
        raise UsageError(
            f"--image names the tag {paths.image.tag}. Give --build-metadata, the build tool's metadata file, which "
            "ties the tag to the digest, or leave the tag out of --image."
        )
    if len(paths.test_reports) > MAX_REPORTS:
        raise UsageError(f"--test-report: Give at most {MAX_REPORTS} test reports.")
    if paths.image_layout is not None and paths.image_index is not None:
        raise UsageError("--image-layout holds the image's index. Give --image-layout or --image-index, not both.")
    reports = list(paths.test_reports)
    check_file_names(
        {
            "--build-metadata": paths.build_metadata,
            "--image-index": paths.image_index,
            "--attestation": paths.attestation,
            **{f"report {index + 1}": path for index, path in enumerate(reports)},
        }
    )
    scan_paths = [
        *(path for _, path in paths.scans.reports),
        *paths.scans.package_lists,
        *paths.scans.database_metadata.values(),
    ]
    given = [
        path for path in (paths.build_metadata, paths.image_index, paths.attestation, *reports, *scan_paths) if path
    ]
    if sum(path.stat().st_size for path in given if path.is_file()) > record_package.MAX_GIVEN_BYTES:
        raise UsageError(
            f"The files given hold more than {record_package.MAX_GIVEN_BYTES} bytes together, "
            "which is more than a record can keep."
        )


def _check_distinct(files: BuildFiles) -> None:
    """Refuse one file given twice, in two roles or as two reports (exit 5), and a scan file that has the content of
    another given file (exit 2)."""
    seen: dict[str, Path] = {}
    for given in files.all_files():
        if given.digest in seen:
            raise InvalidInputError(
                f"{given.path} and {seen[given.digest]} have the same content. Give each file once."
            )
        seen[given.digest] = given.path
    scans = files.scan_files
    for scan in (
        [report.file for report in scans.reports] + list(scans.package_lists) + list(scans.database_metadata.values())
    ):
        if scan.digest in seen:
            raise UsageError(f"{scan.path} and {seen[scan.digest]} have the same content. Give each file once.")


def refuse_hidden_in_metadata(metadata: BuildMetadata, build_tool: BuildTool, policy: RedactionPolicy) -> None:
    """Refuse the build tool's metadata file when ``policy`` would hide a value in it, outside a list that holds only
    the ids of the build's secrets."""
    document = metadata.given.document
    secret_ids = build_tool.secret_id_lists_in_metadata(document)
    _refuse_hidden_outside(secret_ids, document, policy, metadata.given.file.path)


def refuse_hidden_in_statement(attestation: Attestation, policy: RedactionPolicy) -> None:
    """Refuse the attestation when ``policy`` would hide a value in the statement it signs, outside a list that holds
    only the ids of the build's secrets."""
    statement = attestation.statement
    secret_ids = tuple(rule for tool in BUILD_TOOLS.values() for rule in tool.secret_id_lists_in_statement(statement))
    _refuse_hidden_outside(secret_ids, statement, policy, attestation.given.file.path)


def _refuse_hidden_outside(secret_ids: ExemptPaths, document: Any, policy: RedactionPolicy, path: Path) -> None:
    """Refuse ``document``, read from ``path``, when ``policy`` would hide a value in it outside ``secret_ids``. A
    list the project's policy has its own rule for is checked by that rule alone."""
    added = tuple(rule for rule in secret_ids if not _project_decides(policy, rule[0]))
    try:
        exempted = policy.also_exempting(added)
    except ValueError as exc:
        raise InvalidInputError(
            f"{path}: The build's lists of secret IDs and the project's redaction.exempt_paths "
            f"together break a rule of the redaction policy: {exc}"
        ) from None
    refuse_hidden_in_kept_file(document, exempted, path)


def _project_decides(policy: RedactionPolicy, listed: PathPattern) -> bool:
    """Whether ``policy`` exempts the list at ``listed``, or hides it or anything inside it. The CLI then adds no
    exemption of its own, because an exempt path would win over a path the project hides."""
    keys = tuple(key for key in listed.segments if key is not None)
    return policy.exempt_reason(keys) is not None or any(
        pattern.segments[: len(keys)] == keys for pattern in policy.additional_paths
    )


def read_build_files(paths: BuildFilePaths, policy: RedactionPolicy) -> BuildFiles:
    """Read and check every file the pipeline gave about ``paths.image``."""
    _check_options(paths)
    image = paths.image
    metadata = (
        None if paths.build_metadata is None else read_build_metadata(paths.build_metadata, image, paths.build_tool)
    )
    layout = None if paths.image_layout is None else read_layout(paths.image_layout, image.digest, policy)
    index = _build_index(paths, metadata, layout)
    images = platform_images(image.digest, index)
    files = BuildFiles(
        image=image,
        metadata=metadata,
        index=index,
        attestation=None if paths.attestation is None else read_attestation(paths.attestation, image.digest),
        tests=_in_the_records_order(
            read_test_report(path, paths.test_report_format, image.digest) for path in paths.test_reports
        ),
        platform_images=images,
        layout=layout,
        scan_files=read_scan_files(paths.scans),
        age_limit_days=paths.age_limit_days,
    )
    _check_distinct(files)
    if metadata is not None:
        refuse_hidden_in_metadata(metadata, paths.build_tool, policy)
    if files.attestation is not None:
        refuse_hidden_in_statement(files.attestation, policy)
    for content, path in files.checked_contents():
        refuse_hidden_in_kept_file(content, policy, path)
    return files


def _build_index(
    paths: BuildFilePaths, metadata: BuildMetadata | None, layout: ImageLayout | None
) -> ImageIndex | None:
    """The image's index: the file given, the one in the image layout, or none for an image pushed as one manifest.
    Refuse a missing index, and an index the build tool's metadata file disagrees with."""
    image = paths.image
    pushed_index = None if metadata is None else metadata.pushed.pushed_index
    if layout is not None and layout.index_bytes is not None:
        if pushed_index is False:
            raise InvalidInputError(
                f"{paths.image_layout}: The layout holds the image as an index, but the build metadata says it was "
                "pushed as one manifest."
            )
        name = layout.folder.joinpath(*BLOBS_FOLDER, image.digest.removeprefix("sha256:"))
        return index_of(
            name, layout.index_bytes, parse_json(layout.index_bytes, str(name), markers_allowed=False), image
        )
    if layout is not None and pushed_index:
        raise InvalidInputError(
            f"{paths.image_layout}: The layout holds the image as one manifest, but the build metadata says it was "
            "pushed as an index."
        )
    if paths.image_index is None and pushed_index is not False:
        said = (
            "The build metadata says the image was pushed as an index, built for several platforms."
            if pushed_index
            else "Nothing given says whether the image was built for one platform or for several."
        )
        raise UsageError(
            f"{said} Give --image-index, the index as the registry holds it, or --image-layout, so the record names "
            "the image's platforms. An image pushed as one manifest requires --build-metadata that says so instead."
        )
    return None if paths.image_index is None else read_index(paths.image_index, image)
