"""The files a runtime check's record names that the server needs with it, and their bytes.

The server gave the CLI the scanner check mapping, the applied identities documents and the assertions, so they are not
sent back. A reading with no report has no report and no observations to send.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from iltero_schemas.canonical.common.encoding import digest
from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.record_files import EvidenceRef
from iltero_schemas.models.iac.runtime_evaluation_files import evaluation_file_ref_id
from iltero_schemas.models.iac.runtime_resolution_files import resolution_file_ref_id

from iltero.assurance.car.record_package import read_member_up_to
from iltero.cloud.iac.runtime_models import RuntimeFileKind
from iltero.cloud.iac.runtime_routes import FILE_BYTE_LIMITS
from iltero.core.exceptions import IntegrityError, InvalidInputError


@dataclass(frozen=True)
class RecordFile:
    """A file to send, as the record's register names it."""

    kind: RuntimeFileKind
    ref: EvidenceRef

    @property
    def name(self) -> str:
        """The file's name without its directories."""
        return PurePosixPath(self.ref.path).name


def files_of(car: CAR) -> tuple[RecordFile, ...]:
    """The files of ``car`` to send, in the order to send them."""
    change = car.change
    if not isinstance(change, IacRuntimeCheck):
        raise IntegrityError("The record is not the record of a runtime check.")
    refs = car.evidence_refs
    by_digest = {ref.digest: ref for ref in refs}
    by_path = {ref.path: ref for ref in refs}
    by_id = {(ref.ref_id, ref.digest): ref for ref in refs}
    scanners = car.stages[Stage.RUNTIME].scanners
    named: list[tuple[RuntimeFileKind, EvidenceRef | None]] = []
    for report in () if scanners is None else scanners.reports:
        named.append(("runtime_report", by_digest.get(report.report_digest)))
        named.append(("runtime_observations", by_path.get(report.observations)))
    named.append(("runtime_unresolved", by_digest.get(change.unresolved_resources_digest)))
    named += [
        ("runtime_resolutions", by_id.get((resolution_file_ref_id(number), each.digest)))
        for number, each in enumerate(change.resolutions.files, 1)
    ]
    named += [
        ("runtime_evaluations", by_id.get((evaluation_file_ref_id(number), each.digest)))
        for number, each in enumerate(change.evaluations.files, 1)
    ]
    found: list[RecordFile] = []
    for kind, ref in named:
        if ref is None:
            raise IntegrityError("The record names a file that its list of files does not hold.")
        found.append(RecordFile(kind, ref))
    return tuple(found)


def read_file(out_dir: Path, file: RecordFile) -> bytes:
    """The bytes to send for ``file``, once they are exactly the ones the record names and within their limit."""
    ref = file.ref
    limit = FILE_BYTE_LIMITS[file.kind]
    if ref.size_bytes > limit:
        raise InvalidInputError(f"The file {ref.path} is larger than the server accepts ({limit} bytes).")
    # One byte more than the record says is read, so a file that grew is seen without reading the rest.
    content = read_member_up_to(out_dir, ref.path, ref.size_bytes + 1)
    if len(content) != ref.size_bytes or digest(content) != ref.digest:
        raise IntegrityError(
            f"The file {ref.path} is not the one the record names. The file changed after the CLI wrote the record."
        )
    return content
