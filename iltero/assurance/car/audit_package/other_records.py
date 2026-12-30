"""The other accepted records of a unit that a record in an audit package is compared with, found in the package and
then in the folder given beside it.

The run statement lists each record the server accepted for a unit. The package may hold them under the run's
``other-records`` folder. A reader may also give the run's storage beside the package, where ``--store`` keeps
each record under the digest of its bytes, so a listed record is found at ``<run id>/<digest in hex>`` in the given
folder.

The contract's ``unit_records_given`` looks in the package first and decides which files are the records they were
given for. This module hands it the package's files and the folder, and says what the unit's exit code is once the
contract's report has compared the records.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from iltero_schemas.audit_package import PackagedRun, UnitRecordsGiven, unit_records_given
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.report_unit_records import UnitRecordsFinding
from iltero_schemas.statement import VerifiedRunStatement
from iltero_schemas.verifier.unit_records import record_digest_of

from iltero.assurance.car.audit_package.given_folder import GivenFolder, GivenRecordFiles
from iltero.core.exit_codes import ExitCode, highest


@dataclass(frozen=True)
class OtherRecords:
    """What looking for the other accepted records of a unit beside the package found."""

    found: UnitRecordsGiven
    # Whether a folder of cited files was given beside the package.
    folder_given: bool
    # How many uploads the run statement lists for the unit as having conflicted with a record that counts. The CLI
    # does not look for them.
    conflicting_uploads: int


def exit_code_of(finding: UnitRecordsFinding | None) -> ExitCode:
    """What the other accepted records make the unit exit with, from the contract's report of the comparison.

    A file given for an accepted record that is not that record makes the unit exit 9. An accepted record that was not
    given, or was left unread because of the limit, makes it exit 6. A report that does not say which records are
    missing changes nothing.
    """
    if finding is None:
        return ExitCode.OK
    codes = [ExitCode.OK]
    if finding.some_given_file_is_wrong:
        codes.append(ExitCode.INTEGRITY_FAILED)
    if finding.some_accepted_record_is_not_compared:
        codes.append(ExitCode.COVERAGE_GAP)
    return highest(codes)


def other_records_of(
    car: CAR,
    packaged: PackagedRun,
    statement: VerifiedRunStatement,
    files: Mapping[str, bytes],
    given: GivenFolder | None,
) -> OtherRecords:
    """The other accepted records of ``car``'s unit, as the contract finds them in the package, then in the folder."""
    stages = [stage for each in statement.statement.predicate.units if each.unit == car.unit for stage in each.stages]
    own = {record_digest_of(car)}
    listed = packaged.record_files.get(car.unit)
    if listed is not None:
        own.add(listed.prefixed_digest)
    accepted = {record.digest for stage in stages for record in stage.accepted_records}
    uploads = {digest for stage in stages for digest in stage.conflicting_uploads} - accepted - own
    found = unit_records_given(car, packaged, statement, files=files, given=GivenRecordFiles(given))
    return OtherRecords(found, given is not None, len(uploads))
