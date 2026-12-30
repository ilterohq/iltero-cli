"""Showing what was found of the cited files given beside an audit package, as text and as JSON."""

from __future__ import annotations

from typing import Any, Final

from iltero.assurance.car.audit_package.unit_result import UnitResult
from iltero.assurance.car.audit_package.verify import PackageResult
from iltero.assurance.car.report.display import given_files_not_used_count
from iltero.assurance.run.explain import plural
from iltero.core.console import print_info, print_styled

# The most names of unused given files that are printed. The JSON lists every one.
MOST_UNUSED_LISTED: Final = 20
# What a reader must do before running the command that is printed beside a record whose cited files were given. The
# command reads the files from the paths the record cites them by, not from the given folder.
PLACEMENT_NOTE: Final = (
    "Before you run this command, also copy the files given beside the package into the run's folder. Put each file "
    "at the path the record cites it by."
)
_SOURCE_GIVEN: Final = "given"


def _shown(name: str) -> str:
    """A name from the given folder as text that can always be printed: a byte that is not UTF-8 shows as an escape."""
    return name.encode("utf-8", "backslashreplace").decode("utf-8")


def used_given_files(unit: UnitResult) -> bool:
    """Whether the record's check used a file from the given folder."""
    return _SOURCE_GIVEN in unit.sources.values()


def placement_note(unit: UnitResult) -> str | None:
    """What the reader must do before running the command printed for ``unit``, or ``None`` when no file was given."""
    return PLACEMENT_NOTE if unit.command is not None and used_given_files(unit) else None


def shows_its_command(unit: UnitResult) -> bool:
    """Whether the text printed for ``unit`` holds the command, which only the JSON shows of a verified record."""
    return unit.command is not None and unit.sentence is not None and unit.command in unit.sentence


def sources_sentence(unit: UnitResult) -> str | None:
    """How many of the unit's cited files came from the package and how many from the given folder."""
    if not unit.sources:
        return None
    given = sum(1 for source in unit.sources.values() if source == _SOURCE_GIVEN)
    return f"Cited files checked: {len(unit.sources) - given} from the package, {given} from the given folder."


def unused_sentence(result: PackageResult) -> str | None:
    """How many given files nothing in the package uses, or ``None`` when there are none."""
    unused = result.given_files_not_used
    return given_files_not_used_count(len(unused)) if unused else None


def render_given_text(result: PackageResult) -> None:
    """The given folder once, with what was done with its files, then the files nothing uses."""
    if result.given_folder is None:
        return
    print_info(
        f"Cited files given from {result.given_folder}: {plural(result.given_count, 'file', 'files')}, "
        f"{result.given_compared_count} read to check a record, "
        f"{result.given_not_read_count} known by their names and not read. The CLI does not read a file that the "
        "package holds or that only a run statement names. It also skips a file when the check of the record that "
        "cites it stopped early."
    )
    sentence = unused_sentence(result)
    if sentence is None:
        return
    print_info(sentence)
    unused = result.given_files_not_used
    for name in unused[:MOST_UNUSED_LISTED]:
        print_styled(_shown(name), indent=2)
    if len(unused) > MOST_UNUSED_LISTED:
        print_styled(f"and {len(unused) - MOST_UNUSED_LISTED} more", indent=2)


def given_files_json(result: PackageResult) -> dict[str, Any] | None:
    """The folder of cited files given, and what was done with its files, or ``None`` when none was given."""
    if result.given_folder is None:
        return None
    return {
        "folder": str(result.given_folder),
        "given_count": result.given_count,
        "compared_count": result.given_compared_count,
        "not_read_count": result.given_not_read_count,
        "not_used_count": len(result.given_files_not_used),
        "not_used": list(result.given_files_not_used),
        "sentence": unused_sentence(result),
    }
