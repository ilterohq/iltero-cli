"""The record a package was built from, worked out again from the paths its manifest keeps.

``record build`` rewrites every path field of a record to where the package keeps the file, and the manifest keeps the
path each field held before. ``record verify`` puts those paths back to recompute the record as it was written, and
names its digest: the digest a run statement names for the record. The manifest is not signed, so this shows the
package is consistent, nothing more. Only a run statement shows which record the server accepted.

No file is ever read at one of the paths before packaging: they are only put back into the record to work out its
digest.
"""

from __future__ import annotations

from iltero_schemas.statement import (
    PackagedRecordError,
    record_path_fields,
    unpackaged_record,
    unpackaged_record_digest,
)

from iltero.assurance.car.loaded_record import Problem, Record
from iltero.assurance.car.record_package import MANIFEST_FILE

# What ``record verify`` says of the record a package was built from.
UNPACKAGED_DIGEST = (
    "The record as it was written, before it was packaged, has digest {digest}. A run statement of this run would name "
    "this digest."
)


def unpackaged_problems(record: Record) -> tuple[list[Problem], list[str]]:
    """The problems with the paths a package's manifest keeps, and a note naming the record's digest before packaging.

    A record that is not packaged has neither."""
    paths = record.unpackaged_paths
    if paths is None:
        return [], []
    where = f"{MANIFEST_FILE}.unpackaged_paths"
    packaged = record_path_fields(record.car)
    if set(paths) == set(packaged) and not _one_to_one(packaged, paths):
        return [Problem(where, "gives two places in the package to one path from before packaging")], []
    try:
        unpackaged_record(record.car, paths)
    except PackagedRecordError as exc:
        return [Problem(where, str(exc))], []
    return [], [UNPACKAGED_DIGEST.format(digest=unpackaged_record_digest(record.car, paths))]


def _one_to_one(packaged: dict[str, str], unpackaged: dict[str, str]) -> bool:
    """Whether each path before packaging has one place in the package. Two paths may share one place: the package
    keeps a file once, by its digest, however many paths named it."""
    pairs = {(packaged[pointer], unpackaged[pointer]) for pointer in packaged}
    return len({before for _, before in pairs}) == len(pairs)
