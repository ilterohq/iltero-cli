"""The vulnerability notes an image build and an image deployment share: how old the scans' databases were, and the
age limit they were held to.

Every value a note shows comes from a record model the contract validated. Each value is cleaned the same way before
it is worded, and a note the contract refuses to word is left out, never shown half filled.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Final

from iltero_schemas.models.common.display_words import NOT_SHOWN_SOURCE, THIS_RUN_SOURCE
from iltero_schemas.models.image.database_age import OldestDatabase, ScanDatabases, oldest_counted_database_age
from iltero_schemas.models.image.served_databases import VulnerabilityDatabaseAgeLimit

from iltero.assurance.car.report.display import age_limit_note, database_age_note, database_words, platform_words
from iltero.core.console import flatten_text
from iltero.core.exceptions import EvaluatorError

# The most characters of a record's value a note shows. A longer value is cut, so one value never fills a line.
MAX_NOTE_VALUE_CHARACTERS: Final = 200


def clean(value: str) -> str:
    """A value of a record as a note shows it: on one line, with no control character, and cut at the cap."""
    return flatten_text(value, cap=MAX_NOTE_VALUE_CHARACTERS)


def platform_name(platform: str | None) -> str:
    """The platform an index names for a platform image, cleaned, or the contract's words when it names none."""
    return platform_words(None if platform is None else clean(platform))


def worded(make: Callable[[], str]) -> str | None:
    """The sentence ``make`` words, or ``None`` when the contract refuses a value in it: that note is left out."""
    try:
        return make()
    except EvaluatorError:
        return None


@dataclass(frozen=True)
class AgeLimit:
    """The age limit a stage's databases were held to, and where it came from: a key of the contract's limit
    sentences, with the version of the policy that set it when a policy did."""

    days: int
    source: str
    policy_version: str | None


def age_limit_of(
    days: int | None, served: VulnerabilityDatabaseAgeLimit | None, *, run_is_local: bool
) -> AgeLimit | None:
    """The limit a stage's record names, with its source.

    A local run sets its own limit. In a run the server opened, the source is the one a verified run statement names
    for the same number of days, and none is shown when no such statement was read. ``None`` when the record names no
    limit.
    """
    if days is None:
        return None
    if run_is_local:
        return AgeLimit(days, THIS_RUN_SOURCE, None)
    if served is not None and served.days == days:
        return AgeLimit(days, served.source, served.policy_version)
    return AgeLimit(days, NOT_SHOWN_SOURCE, None)


def _age_note(oldest: OldestDatabase) -> str | None:
    return worded(
        lambda: database_age_note(database=database_words(oldest.tool, oldest.database), age_days=str(oldest.age_days))
    )


def _limit_note(limit: AgeLimit) -> str | None:
    values = {"limit_days": str(limit.days)}
    if limit.policy_version is not None:
        values["policy_version"] = clean(limit.policy_version)
    return worded(lambda: age_limit_note(limit.source, values))


def age_and_limit_notes(
    scans: Sequence[ScanDatabases],
    reference_time: str,
    limit: AgeLimit | None,
    *,
    ages_known: bool,
    reference_time_after_the_scans: bool,
) -> list[str]:
    """The notes about the databases the scans matched against: the age of the oldest one counted, then the limit.

    Neither note is shown when no scan names a database. The age is left out when it is not known: a build time is
    missing, or ``ages_known`` is false because a kept report that says which databases count could not be read. The
    limit is shown even then. ``reference_time_after_the_scans`` says ``reference_time`` was taken after the scans ran.
    """
    if not any(scan.databases for scan in scans):
        return []
    notes: list[str | None] = []
    oldest = (
        oldest_counted_database_age(
            scans, reference_time, reference_time_after_the_scans=reference_time_after_the_scans
        )
        if ages_known
        else None
    )
    if oldest is not None:
        notes.append(_age_note(oldest))
    if limit is not None:
        notes.append(_limit_note(limit))
    return [note for note in notes if note is not None]
