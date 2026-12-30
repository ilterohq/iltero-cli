"""A test helper: every evaluation of a record, collected into a list, and the resolutions its files give.

The CLI never holds the evaluations of a runtime check's record. A test that wants to look at all of them collects
them here, from the files, as the contract's own reader gives them one at a time.
"""

from __future__ import annotations

from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.iac.runtime_evaluation_reading import EvaluationObserver
from iltero_schemas.models.iac.runtime_file_checks import RuntimeFileProblems, runtime_file_problems

from iltero.assurance.car.kept_files import record_kept_files
from iltero.assurance.car.loaded_record import Record
from iltero.assurance.car.resolutions import Resolutions, resolutions_of


class _Collect:
    def __init__(self) -> None:
        self.events: list[AssuranceEvent] = []

    def see(self, index: int, event: AssuranceEvent) -> None:
        assert index == len(self.events)
        self.events.append(event)


def runtime_files_read(record: Record, observer: EvaluationObserver | None = None) -> RuntimeFileProblems:
    """What the contract's reader gives for the files of a runtime check's ``record``, which is read once."""
    change = record.car.change
    assert isinstance(change, IacRuntimeCheck)
    return runtime_file_problems(record.car, change, record_kept_files(record), observer)


def collected_events(record: Record) -> list[AssuranceEvent]:
    """Every evaluation of ``record``, in the order of its files."""
    found = _Collect()
    if isinstance(record.car.change, IacRuntimeCheck):
        runtime_files_read(record, found)
    else:
        for index, event in enumerate(record.car.listed_events):
            found.see(index, event)
    return found.events


def record_resolutions(record: Record) -> Resolutions | None:
    """The resources that resolve to the record's unit, as its resolution files give them, or ``None`` when the
    record is not a runtime check or the files do not give them all."""
    if not isinstance(record.car.change, IacRuntimeCheck):
        return None
    return resolutions_of(runtime_files_read(record).resolutions_read)
