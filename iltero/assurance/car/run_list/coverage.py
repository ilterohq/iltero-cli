"""Which run list each run statement and record given beside the run lists was compared with, and why not."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.reference_time import REFERENCE_TIME_FROM_THE_SERVER
from iltero_schemas.models.common.run_list import RunListStatement, month_label, month_of
from iltero_schemas.run_list.held import listed_runs
from iltero_schemas.run_list.reasons import NO_RUN_LIST_HELD, TOO_MANY_RUNS_TO_LIST
from iltero_schemas.statement import VerifiedRunStatement

NOT_OPENED_BY_THE_SERVER: Final = "run_not_opened_by_the_server"
NO_SERVER_TIME: Final = "record_holds_no_time_from_the_server"
NOT_COMPARED_SENTENCES: Final = {
    NO_RUN_LIST_HELD: "The CLI was given no run list for that month.",
    TOO_MANY_RUNS_TO_LIST: (
        "The month's run list names no runs, because the server counted more runs than a run list can name."
    ),
    NOT_OPENED_BY_THE_SERVER: "The server did not open the run, so no run list lists it.",
    NO_SERVER_TIME: "The record holds no time from the server, so the CLI cannot choose a month.",
}


@dataclass(frozen=True)
class NotCompared:
    """A month an input was not compared for, or ``None`` when no month applies, and why."""

    month: str | None
    reason: str

    @property
    def sentence(self) -> str:
        return NOT_COMPARED_SENTENCES[self.reason]


@dataclass(frozen=True)
class InputCoverage:
    """A run statement or record given beside the run lists: the months of its run lists it was compared with, as
    ``YYYY-MM``, and the months it was not, with the reason."""

    shown_as: str
    kind: str
    compared_months: tuple[str, ...]
    not_compared: tuple[NotCompared, ...]


def _month_coverage(held: Mapping[str, RunListStatement], months: Sequence[str]) -> tuple[list[str], list[NotCompared]]:
    compared: list[str] = []
    not_compared: list[NotCompared] = []
    for month in months:
        label = month_label(month)
        if month not in held:
            not_compared.append(NotCompared(label, NO_RUN_LIST_HELD))
        elif listed_runs(held, month) is None:
            not_compared.append(NotCompared(label, TOO_MANY_RUNS_TO_LIST))
        else:
            compared.append(label)
    return compared, not_compared


def statement_coverage(
    shown_as: str, statement: VerifiedRunStatement, held: Mapping[str, RunListStatement]
) -> InputCoverage:
    """The month the run of ``statement`` ended in, against the run lists ``held`` by the month they are for."""
    compared, not_compared = _month_coverage(held, [month_of(statement.statement.predicate.run.ended_at)])
    return InputCoverage(shown_as, "run statement", tuple(compared), tuple(not_compared))


def record_coverage(shown_as: str, car: CAR, held: Mapping[str, RunListStatement]) -> InputCoverage:
    """Each month a server time of the record falls in, against the run lists ``held``. A record of a run the tool
    opened is not compared with any."""
    if car.run.opened_by != "server":
        return InputCoverage(shown_as, "record", (), (NotCompared(None, NOT_OPENED_BY_THE_SERVER),))
    months = sorted(
        {
            month_of(stage.reference_time.value)
            for stage in car.stages.values()
            if stage.reference_time.source == REFERENCE_TIME_FROM_THE_SERVER
        }
    )
    if not months:
        return InputCoverage(shown_as, "record", (), (NotCompared(None, NO_SERVER_TIME),))
    compared, not_compared = _month_coverage(held, months)
    return InputCoverage(shown_as, "record", tuple(compared), tuple(not_compared))
