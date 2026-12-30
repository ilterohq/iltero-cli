"""Build the record package of a record a run wrote.

A record package is a repackage of what the run recorded, never a re-derivation: the
record is read back from the run's output directory, and the record package holds
what it says. A record whose expected stages have not all run is not a
finished record, so building one is a refusal unless the caller says it
knows.
"""

from __future__ import annotations

from pathlib import Path

from iltero_schemas.canonical import canonical_bytes

from iltero.assurance.car.completeness import missing_stages
from iltero.assurance.car.read_back import first_difference
from iltero.assurance.car.record_package import WrittenPackage, read_record, record_package_name, write_record_package
from iltero.assurance.run.layout import OutLayout
from iltero.core.exceptions import IntegrityError, InvalidInputError, UsageError
from iltero.core.fs import chosen_scratch_dir, resolve_out_dir
from iltero.core.settings import IlteroSettings


def build_record_package(out: Path, unit: str, *, partial: bool) -> WrittenPackage:
    """The record package of ``unit``'s record under ``out``; pending stages refuse unless ``partial``."""
    out_dir = resolve_out_dir(out, scratch_dir=chosen_scratch_dir(None, IlteroSettings().scratch_dir))
    layout = OutLayout(out_dir, unit)
    if not layout.car_file.exists():
        raise InvalidInputError(
            f"{layout.car_file}: There is no record for unit {unit!r}. "
            "First run `iltero iac check` or `iltero image check` with --out set to this folder."
        )
    car, document = read_record(layout.car_file)
    # The package keeps the record as the contract writes it, and a run statement names the digest of the record
    # file's bytes. A record file in any other form would change in the package, so it is refused.
    differs = first_difference(car, document)
    if differs is not None or layout.car_file.read_bytes() != canonical_bytes(document):
        raise IntegrityError(
            f"{layout.car_file}: This record is not written as the contract writes one, so the CLI did not package it."
        )
    pending = missing_stages(car)
    if pending and not partial:
        raise UsageError(
            f"These stages have not run: {', '.join(pending)}. To build without them, use --allow-missing-stages."
        )
    return write_record_package(car, source_root=out_dir, dest=layout.unit_dir / record_package_name(car))
