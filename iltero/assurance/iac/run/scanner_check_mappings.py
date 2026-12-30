"""The scanner check mappings a plan stage applies to the scanner reports it was given, and the copies it keeps.

A scanner check mapping is a document that says which checks of which
scanner decide an assertion, at which stage. It holds one assertion mapping
per assertion. In a local run, a plan stage always applies the
mapping Iltero ships, which decides Iltero's starter assertions. A project may
add one mapping of its own, which decides only the project's own assertions.
The record lists the project's mapping first. In a run the server opened, a
plan stage applies only the mapping the server served, which decides the
assertions of the run's bundle.

The stage keeps a copy of each mapping it applied, so a reader can check
every scanner verdict against the assertion mapping that allowed it.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Final

from iltero_schemas.ast.document import MAX_DOCUMENT_BYTES, DocumentError
from iltero_schemas.canonical import CANONICALIZATION, canonical_bytes, digest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.iac.scanner_check_mapping import (
    AssertionMapping,
    MappingOrigin,
    ScannerCheckMapping,
    check_project_mapping,
)
from iltero_schemas.scanner_check_mappings.iac.load import load_scanner_check_mapping
from iltero_schemas.scanner_check_mappings.iac.shipped import SHIPPED_MAPPING

from iltero.assurance.car.build import EvidenceEntry
from iltero.assurance.evaluation.compile import LOCAL_SOURCE, SERVER_SOURCE, STARTER_SOURCE, CompiledAssertion
from iltero.assurance.evaluation.custom_policy import CUSTOM_REGO
from iltero.assurance.iac.run.project_files import project_file
from iltero.assurance.run.origin import ServedScannerCheckMapping
from iltero.assurance.run.stage import JSON_MEDIA_TYPE, StageFiles
from iltero.core.exceptions import IntegrityError, InvalidInputError, contract_problems
from iltero.core.fs import atomic_write_private, ensure_output_dir, read_capped

# Which mapping may decide an assertion, by where the assertion came from. A source not listed is decided by none.
_DECIDED_BY: Final[dict[str, MappingOrigin]] = {
    STARTER_SOURCE: "shipped",
    LOCAL_SOURCE: "file",
    CUSTOM_REGO: "file",
    SERVER_SOURCE: "served",
}
# Where a plan stage keeps its copy of each mapping, beside its other files. The served mapping is kept under the
# name of the shipped one: a stage applies one or the other, never both.
SHIPPED_COPY = "scanner-check-mapping.json"
SERVED_COPY = SHIPPED_COPY
PROJECT_COPY = "project-scanner-check-mapping.json"


@dataclass(frozen=True)
class AppliedMapping:
    """One scanner check mapping the stage applied, and the copy it kept."""

    mapping: ScannerCheckMapping
    origin: MappingOrigin
    # The path in the project of the file the project's mapping was read from. The shipped and served mappings name
    # none.
    file_path: str | None
    copy: EvidenceEntry
    # The digest of the signed descriptor the server served the mapping in, the key that signed it, and its
    # signature. Set exactly for the served mapping, so a reader can rebuild the descriptor from the copy.
    descriptor_digest: str | None
    key_id: str | None
    signature: str | None

    def as_dict(self) -> dict[str, Any]:
        """The mapping as the record lists it."""
        return {
            "id": self.mapping.metadata.id,
            "version": self.mapping.metadata.version,
            "origin": self.origin,
            "file_path": self.file_path,
            "digest": self.copy.digest,
            "copy_path": self.copy.path,
            "assertions_mapped": len(self.mapping.spec.assertion_mappings),
            "descriptor_digest": self.descriptor_digest,
            "key_id": self.key_id,
            "signature": self.signature,
        }


@dataclass(frozen=True)
class ProjectScannerCheckMapping:
    """The project's own scanner check mapping, read and checked once, and the file it was read from."""

    mapping: ScannerCheckMapping
    # The file's path in the project, as a record names it.
    file_path: str
    # The digest of the file's bytes, the same bytes the mapping was read from.
    file_digest: str


def project_scanner_check_mapping(path: Path, project: Path) -> ProjectScannerCheckMapping:
    """Read the project's own scanner check mapping from ``path``, a file in the ``project`` folder.

    A record names the file by its path in the project, so a file outside it is refused. So is a mapping the contract
    refuses. Both are input errors. See :func:`project_file`.
    """
    resolved, file_path = project_file(path, project, "scanner check mapping")
    data = read_capped(resolved, MAX_DOCUMENT_BYTES)
    try:
        mapping = load_scanner_check_mapping(data.decode("utf-8"))
        check_project_mapping(mapping)
    except (DocumentError, UnicodeDecodeError, ValueError) as exc:
        problems = contract_problems(exc, show_document_keys=True) if isinstance(exc, ValueError) else str(exc)
        raise InvalidInputError(
            f"{path}: This is not a scanner check mapping the CLI can apply: {problems.rstrip('.')}."
        ) from exc
    return ProjectScannerCheckMapping(mapping, file_path, digest(data))


def local_mappings(project: ProjectScannerCheckMapping | None) -> list[ScannerCheckMapping]:
    """The mappings a local run applies, in the order its record lists them: the project's own, then the one Iltero
    ships."""
    return [*([] if project is None else [project.mapping]), SHIPPED_MAPPING]


def keep_scanner_check_mappings(
    files: StageFiles, project: ProjectScannerCheckMapping | None, served: ServedScannerCheckMapping | None
) -> tuple[AppliedMapping, ...]:
    """Keep a copy of each mapping the stage applies.

    In a run the server opened, ``served`` is the mapping the server served, and the stage applies it alone. In a
    local run, the stage applies the project's own mapping, if it has one, then the one Iltero ships.
    """
    directory = ensure_output_dir(files.layout.stage_dir(files.stage))
    if served is not None:
        copy = _keep(files, directory / SERVED_COPY, served.mapping, None)
        # The copy is written from the checked model. Its digest must still be the one the server signed.
        if copy.digest != served.digest:
            raise IntegrityError(
                "The copy of the scanner check mapping the server sent does not have the digest the server gave for it."
            )
        return (
            AppliedMapping(
                served.mapping, "served", None, copy, served.descriptor_digest, served.key_id, served.signature
            ),
        )
    applied: list[AppliedMapping] = []
    if project is not None:
        # The copy is kept canonicalized, so its source keeps the plain digest of the project's file.
        source: dict[str, str | None] = {"name": PurePosixPath(project.file_path).name, "digest": project.file_digest}
        copy = _keep(files, directory / PROJECT_COPY, project.mapping, source)
        applied.append(AppliedMapping(project.mapping, "file", project.file_path, copy, None, None, None))
    shipped = _keep(files, directory / SHIPPED_COPY, SHIPPED_MAPPING, None)
    applied.append(AppliedMapping(SHIPPED_MAPPING, "shipped", None, shipped, None, None, None))
    return tuple(applied)


def assertion_mapping_of(applied: tuple[AppliedMapping, ...], assertion: CompiledAssertion) -> AssertionMapping | None:
    """The assertion mapping that may decide ``assertion``, or None.

    A starter assertion is decided only by the mapping Iltero ships. A project's own assertion is decided only by
    the project's own mapping. An assertion of the run's bundle is decided only by the mapping the server served. The
    assertion mapping must cite the assertion's id, version and document exactly.
    """
    origin = _DECIDED_BY.get(assertion.assertion_source)
    if origin is None:
        return None
    cite = (assertion.id, assertion.version, assertion.document_digest)
    for each in applied:
        if each.origin != origin:
            continue
        for mapped in each.mapping.spec.assertion_mappings:
            if (mapped.assertion.id, mapped.assertion.version, mapped.assertion.digest) == cite:
                return mapped
    return None


def _keep(
    files: StageFiles, path: Path, mapping: ScannerCheckMapping, source: dict[str, str | None] | None
) -> EvidenceEntry:
    """Write the mapping's canonical form at ``path``, so a reader can recompute its digest. Return its register line.

    The line of the project's copy names the file it was read from (``source``). The copy of the mapping Iltero
    ships names none.
    """
    data = canonical_bytes(mapping.model_dump(mode="json", by_alias=True))
    atomic_write_private(path, data, durable=True)
    entry = files.entry(path, JSON_MEDIA_TYPE)
    return EvidenceEntry(
        ref_id=entry.ref_id,
        media_type=entry.media_type,
        digest=entry.digest,
        size_bytes=entry.size_bytes,
        path=entry.path,
        collected_at=entry.collected_at,
        collector=entry.collector,
        source=source,
        canonicalization=CANONICALIZATION,
    )


def unmatched_project_mappings(
    applied: tuple[AppliedMapping, ...], assertions: Iterable[CompiledAssertion], stage: Stage
) -> list[str]:
    """The assertions the project's own mapping maps at ``stage`` that no assertion of the run is, by id, version
    and document.

    Such an assertion mapping decides nothing. Usually the project edited the assertion and its mapping still cites
    the old one, so the CLI names it rather than let the scanner's evidence stop without a word. An assertion
    mapping for another stage is not this stage's to apply, so it is never named here.
    """
    present = {(rule.id, rule.version, rule.document_digest) for rule in assertions}
    return sorted(
        f"{mapped.assertion.id}@{mapped.assertion.version}"
        for each in applied
        if each.origin == "file"
        for mapped in each.mapping.spec.assertion_mappings
        if any(checks.stage is stage for checks in mapped.scanner_checks)
        and (mapped.assertion.id, mapped.assertion.version, mapped.assertion.digest) not in present
    )


def mapped_tools(applied: tuple[AppliedMapping, ...], stage: Stage) -> frozenset[str]:
    """The scanners whose checks some assertion mapping of ``applied`` maps at ``stage``."""
    return frozenset(
        checks.tool
        for each in applied
        for mapped in each.mapping.spec.assertion_mappings
        for checks in mapped.scanner_checks
        if checks.stage is stage
    )
