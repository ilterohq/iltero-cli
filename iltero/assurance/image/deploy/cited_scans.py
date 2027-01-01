"""The vulnerability scans of the build accepted for a deployment, read from the files the build cites.

A deployment runs no scanner. Its checks read what the scans of the accepted
build found, at the deployment's own time and against the scanners and the
database age limit its environment requires. This module reads each cited file
with the contract's own reader, which ``record verify`` uses again later. It
also says how the deployment's record keeps the files. All of it happens
before the stage writes anything.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Final, TypeVar

from iltero_schemas.change_types.image.scan_files import same_time, tool_scan_of
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.sent_documents import SentDocumentError
from iltero_schemas.models.image.cited_scans import CitedField, CitedFile, CitedScan, PlatformImageScans, cited_scans
from iltero_schemas.models.image.deploy import AcceptedBuild
from iltero_schemas.models.image.package_counts import read_package_counts
from iltero_schemas.models.image.platform_manifest import read_platform_manifest
from iltero_schemas.models.image.scan_outcome import ToolScan
from iltero_schemas.models.image.scanner_reports.readers import read_kept_image_report
from iltero_schemas.models.image.vulnerability_scans import BuildTimeNotStated
from iltero_schemas.redaction.common.policy import RedactionPolicy

from iltero.assurance.given import GivenFile
from iltero.assurance.image.vulnerability_scanners.registry import details_of
from iltero.assurance.image.vulnerability_scanners.report import StatedDatabase
from iltero.assurance.image.vulnerability_scans.placement import KeptScanFile
from iltero.core.exceptions import IntegrityError, InvalidInputError

ReadT = TypeVar("ReadT")

# Where the deployment's record keeps its copies of the build's scan files.
CITED_SCANS_FOLDER: Final = f"{Stage.PRE_DEPLOY.value}/scans"
_DIGEST_PREFIX: Final = "sha256:"
# What a message calls the file each field of a cited scan names.
_WORDS: Final[Mapping[CitedField, str]] = MappingProxyType(
    {
        "report": "the scanner report",
        "platform_manifest": "the platform image's manifest",
        "package_counts": "the package counts",
    }
)


@dataclass(frozen=True, repr=False)
class CitedScans:
    """The scans the accepted build cites: each platform image's scans by its digest, and the files the record
    keeps. Both are empty when the build cites no scan."""

    tool_scans: Mapping[str, list[ToolScan]]
    kept_files: tuple[KeptScanFile, ...]


@dataclass(frozen=True)
class NamedScanFile:
    """One file a cited scan names: the field that names it, the file, and how a message calls it."""

    field: CitedField
    file: CitedFile
    words: str


def named_scan_files(platform_images: Sequence[PlatformImageScans]) -> list[NamedScanFile]:
    """Each file the scans of ``platform_images`` name, in the order they name them."""
    return [
        named for _, platform_digest, scan in cited_scans(platform_images) for named in _files_of(platform_digest, scan)
    ]


def _files_of(platform_digest: str, scan: CitedScan) -> list[NamedScanFile]:
    files: list[tuple[CitedField, CitedFile | None]] = [
        ("report", scan.report),
        ("platform_manifest", scan.platform_manifest),
        ("package_counts", scan.package_counts),
    ]
    about = _about(platform_digest, scan)
    return [
        NamedScanFile(field, file, f"{_WORDS[field]} {file.digest} of the {about}")
        for field, file in files
        if file is not None
    ]


def _about(platform_digest: str, scan: CitedScan) -> str:
    return f"{scan.tool} scan of platform image {platform_digest}"


def read_cited_scans(build: AcceptedBuild | None, files: Mapping[str, bytes], policy: RedactionPolicy) -> CitedScans:
    """The scans ``build`` cites, read from ``files``, the cited files' bytes by digest, under the deployment's
    redaction ``policy``. Raise when a file is not what the build says it is, or when ``policy`` would hide a value in
    it."""
    platform_images = [] if build is None else build.vulnerability_scans or []
    reader = _Reader(files, policy)
    tool_scans: dict[str, list[ToolScan]] = {}
    for _, platform_digest, scan in cited_scans(platform_images):
        tool_scans.setdefault(platform_digest, []).append(reader.tool_scan(platform_digest, scan))
    return CitedScans(tool_scans, tuple(reader.kept[name] for name in sorted(reader.kept)))


class _Reader:
    """Reads the files of the cited scans, and collects each one as the record keeps it, by its name there."""

    def __init__(self, files: Mapping[str, bytes], policy: RedactionPolicy) -> None:
        self.files = files
        self.policy = policy
        self.kept: dict[str, KeptScanFile] = {}

    def tool_scan(self, platform_digest: str, scan: CitedScan) -> ToolScan:
        """The scan of the platform image as the contract judges it."""
        named = {each.field: each for each in _files_of(platform_digest, scan)}
        report = self._read(named["report"], read_kept_image_report)
        manifest = self._read(named["platform_manifest"], read_platform_manifest)
        counts = self._read(named["package_counts"], read_package_counts) if "package_counts" in named else None
        if report.tool != scan.tool:
            raise IntegrityError(
                f"The accepted build cites {named['report'].words}. That report is from another scanner."
            )
        stated = details_of(report).database
        if stated is not None and not _names_its_database(scan, stated):
            raise IntegrityError(
                f"The accepted build cites {named['report'].words}. That report was made with a different "
                "vulnerability database from the one the build names."
            )
        self._keep(f"{scan.tool}-report", scan.report, given=False)
        self._keep("manifest", scan.platform_manifest, given=True)
        if scan.package_counts is not None:
            self._keep("package-counts", scan.package_counts, given=False)
        # A build cites a scan only when it kept every file of it, so no package list of it was refused.
        return tool_scan_of(scan.tool, report, manifest, counts, scan.databases, package_counts_refused=False)

    def _read(self, cited: NamedScanFile, read: Callable[..., ReadT]) -> ReadT:
        data = self.files.get(cited.file.digest)
        if data is None:
            raise IntegrityError(f"The accepted build cites {cited.words}, but this stage did not receive it.")
        try:
            return read(data, size_bytes=cited.file.size_bytes, named_digest=cited.file.digest, policy=self.policy)
        except SentDocumentError as error:
            if error.reason == "holds_a_redacted_value":
                raise InvalidInputError(
                    f"The redaction policy would hide a value in {cited.words}. The CLI keeps an exact copy, so it "
                    "refuses the file. Change the project's redaction policy so that it does not hide the value. "
                    "If the value is a secret, remove it from the image instead."
                ) from None
            raise IntegrityError(
                f"The CLI cannot read a file that the accepted build cites: {str(error).rstrip('.')}. "
                f"The file is {cited.words}."
            ) from None

    def _keep(self, name: str, file: CitedFile, *, given: bool) -> None:
        """Keep the file under a name made from its digest. ``given`` is true for a file the build kept exactly as
        the registry gave it. The record then names that same file as the source of the copy."""
        hexadecimal = file.digest.removeprefix(_DIGEST_PREFIX)
        ref_id = f"{CITED_SCANS_FOLDER}/{name}-{hexadecimal}.json"
        data = self.files[file.digest]
        source = GivenFile(Path(hexadecimal), data, file.digest, file.media_type) if given else None
        self.kept[ref_id] = KeptScanFile(ref_id, data, file.media_type, source, given)


def _names_its_database(scan: CitedScan, stated: StatedDatabase) -> bool:
    """Whether the database the build names for a scan is the one its report says it matched against."""
    return all(
        database.schema_version == stated.schema_version
        and not isinstance(database.built, BuildTimeNotStated)
        and database.built is not None
        and same_time(database.built, stated.built)
        for database in scan.databases
    )
