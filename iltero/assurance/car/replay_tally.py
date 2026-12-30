"""What a replay needs to know of every evaluation a record holds, kept as the evaluations go by.

A runtime check's record can hold a million evaluations in its files. Replay reads them one file at a time and never
holds an evaluation. This observer keeps only what replay asks of all of them: how many there are, how many could be
run again, how many a scanner decided, and which subjects each assertion was evaluated about.
"""

from __future__ import annotations

from collections import defaultdict

from iltero_schemas.models.common.evaluation_batches import is_decided_again
from iltero_schemas.models.common.event import AssuranceEvent

from iltero.assurance.car.kept_files import decided_by_scanner
from iltero.assurance.context.subjects import recorded_name


def replayable(event: AssuranceEvent) -> bool:
    """Whether this check can be run again here: the contract's rule for the evaluations the server decides again.

    A verdict a scanner's result stands behind cannot: the tool ran
    somewhere else, and the record holds its output rather than a program to
    execute. Such a check is reported as not replayable, never as reproduced.
    """
    return is_decided_again(event)


class ReplayTally:
    """The counts and the subjects of the evaluations given to ``see``. It holds one name for each distinct subject of
    each assertion, and nothing for each evaluation."""

    def __init__(self) -> None:
        self.subjects: dict[str, set[str | None]] = defaultdict(set)
        self.total = 0
        self.replayable_count = 0
        self.decided_by_scanner_count = 0

    def see(self, index: int, event: AssuranceEvent) -> None:
        """Take the evaluation into account."""
        self.total += 1
        self.subjects[event.assertion.id].add(recorded_name(event.subject))
        if replayable(event):
            self.replayable_count += 1
        if decided_by_scanner(event) and event.evaluation.status != "not_evaluated":
            self.decided_by_scanner_count += 1

    @property
    def not_replayable_count(self) -> int:
        """How many evaluations cannot be run again here."""
        return self.total - self.replayable_count
