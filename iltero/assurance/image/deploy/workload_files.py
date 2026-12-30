"""The files a pipeline read a workload from, read once, redacted, and kept as redacted.

Each file is read once and digested as given. The redaction policy runs over
it, with what the platform's reader says to hide whatever it looks like. The
CLI reads the workload from the redacted copy and keeps that copy, so the
record holds exactly what the reading was taken from.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.redaction.common.policy import REUSE_MIN_CHARS, RedactionPolicy

from iltero.assurance.artifacts.writer import JSON_MEDIA_TYPE, redacted_given
from iltero.assurance.car.record_package import MAX_MEMBER_BYTES
from iltero.assurance.given import GivenFile, given_file, read_given_json
from iltero.assurance.image.deploy.workload_reader import WorkloadFile, WorkloadFiles, WorkloadReader
from iltero.core.exceptions import InvalidInputError

# The largest file a reading is taken from, and the largest copy the record keeps: the most ``record verify`` reads
# back. A pod list of the 10,000 pods the contract reads at most fits under it.
MAX_WORKLOAD_FILE_BYTES: Final = MAX_MEMBER_BYTES
# The name the record keeps each file under, by the field of the reading that names it.
FILE_NAMES: Final = {
    "workload_before_pods_listing": "workload-before-pods-listing.json",
    "workload_after_pods_listing": "workload-after-pods-listing.json",
    "pods": "pods.json",
    "pod_owners": "pod-owners.json",
}


@dataclass(frozen=True, repr=False)
class KeptFile:
    """One file the reading was taken from: the file as given, and what it holds after redaction."""

    given: GivenFile
    tree: Any

    @property
    def read(self) -> WorkloadFile:
        return WorkloadFile(self.given.path, self.tree)


def read_kept(paths: dict[str, Path], reader: WorkloadReader, policy: RedactionPolicy) -> KeptFiles:
    """Each file in ``paths``, by the field of the reading that names it, read once and redacted by ``policy`` with
    what ``reader`` says to hide. A value ``reader`` hides in one file is hidden wherever it appears in any of them.
    Refuse a file whose redacted copy is larger than the record can keep."""
    read = {field: read_given_json(path, max_bytes=MAX_WORKLOAD_FILE_BYTES) for field, path in paths.items()}
    marks = {field: reader.marks(document) for field, (_, document) in read.items()}
    hidden = {
        value
        for _, document in read.values()
        for value in reader.sensitive_values(document)
        if len(value) >= REUSE_MIN_CHARS
    }
    files = {}
    for field, (data, document) in read.items():
        path = paths[field]
        tree = redacted_given(document, marks[field], policy, known_sensitive=sorted(hidden), path=path)
        if len(canonical_bytes(tree)) > MAX_MEMBER_BYTES:
            raise InvalidInputError(
                f"{path}: Once redacted, this file is larger than the {MAX_MEMBER_BYTES} bytes a record keeps."
            )
        files[field] = KeptFile(given_file(path, data, JSON_MEDIA_TYPE), tree)
    return KeptFiles(files)


@dataclass(frozen=True, repr=False)
class KeptFiles:
    """The files one reading was taken from, by the field of the reading that names each."""

    files: dict[str, KeptFile]

    def workload_files(self) -> WorkloadFiles:
        pod_owners = self.files.get("pod_owners")
        return WorkloadFiles(
            workload_before_pods_listing=self.files["workload_before_pods_listing"].read,
            workload_after_pods_listing=self.files["workload_after_pods_listing"].read,
            pods=self.files["pods"].read,
            pod_owners=None if pod_owners is None else pod_owners.read,
        )
