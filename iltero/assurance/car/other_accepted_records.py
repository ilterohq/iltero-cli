"""What a check of one record says about the other records its run statement accepts for the unit."""

from __future__ import annotations

import dataclasses

from iltero_schemas.statement import read_run_statement
from iltero_schemas.statement.envelope import read_envelope
from iltero_schemas.statement.packaged import unpackaged_record_digest
from iltero_schemas.verifier.unit_records import accepted_records, record_digest_of

from iltero.assurance.car.loaded_record import Record
from iltero.assurance.car.verified import VerifyReport
from iltero.assurance.run.explain import plural

NOT_COMPARED = (
    "The run statement accepts {records} of this unit. This command does not compare them. An audit package grades "
    "this record self-attested until they are compared."
)


def with_not_compared_note(report: VerifyReport, record: Record, statement: bytes | None) -> VerifyReport:
    """``report`` with a note that says how many other records of the unit the run statement accepts, when the
    statement accepts this record (its trust level is policy-enforced) and accepts others. The count comes from the
    statement alone. No file is read."""
    if statement is None or report.verification.trust_level.level != "policy_enforced":
        return report
    predicate = read_run_statement(read_envelope(statement).payload).predicate
    own = record_digest_of(record.car)
    if record.unpackaged_paths is not None:
        own = unpackaged_record_digest(record.car, record.unpackaged_paths)
    others = {each.digest for each in accepted_records(predicate, record.car.unit)} - {own}
    if not others:
        return report
    note = NOT_COMPARED.format(records=plural(len(others), "other record", "other records"))
    return dataclasses.replace(report, notes=(*report.notes, note))
