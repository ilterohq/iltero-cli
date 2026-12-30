"""The other records of a record's unit and run that the verifier is given."""

from __future__ import annotations

from collections.abc import Collection, Sequence
from dataclasses import dataclass
from typing import Any, Final

from iltero_schemas.audit_package import UnitRecordsGiven
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.report_trust import OTHER_RECORD_WRONG_FILE, RECORDS_OF_THE_UNIT_DISAGREE

__all__ = ["NO_RECORDS_TO_COMPARE", "UNIT_RECORDS_FAILURES", "RecordsToCompare"]

# The reasons that fail a record because of the other records of its unit, not because of its run statement.
UNIT_RECORDS_FAILURES: Final = frozenset({RECORDS_OF_THE_UNIT_DISAGREE, OTHER_RECORD_WRONG_FILE})


@dataclass(frozen=True)
class RecordsToCompare:
    """The other records of a record's unit and run that the verifier is given, and what it is told of the rest.

    ``NO_RECORDS_TO_COMPARE`` is a check that looked for no other record, so the verifier is not required to compare
    every record its run statement accepts for the unit.
    """

    # The other records found, as they were written.
    records: Sequence[CAR]
    # Whether the verifier must report each accepted record of the unit that it was not given.
    every_accepted_record_required: bool
    # The digests of the accepted records for which the file given is not that record.
    records_given_with_a_wrong_file: Collection[str]
    # The digests of the accepted records left unread, because at most the contract's limit are compared.
    records_not_read: Collection[str]

    def verifier_arguments(self) -> dict[str, Any]:
        """The keywords the contract's report takes for these records."""
        return {
            "other_records": self.records,
            "every_accepted_record_required": self.every_accepted_record_required,
            "records_given_with_a_wrong_file": self.records_given_with_a_wrong_file,
            "records_not_read": self.records_not_read,
        }

    @classmethod
    def found(cls, found: UnitRecordsGiven) -> RecordsToCompare:
        """What looking for every other accepted record of the unit found, in a check that requires them all."""
        return cls(found.records, True, found.digests_of_wrong_files, found.over_the_limit)


# What a check that looked for no other record gives the verifier.
NO_RECORDS_TO_COMPARE: Final = RecordsToCompare((), False, (), ())
