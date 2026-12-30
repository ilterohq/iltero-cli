"""Showing an unsigned audit package: what it says of itself is the holder's word, and nothing in it is signed.

The sentences about the package come from the contract. The notes beside the package's own values, and the sentence
for why an unsigned package has a coverage gap, are the CLI's.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any, Final

from iltero.assurance.car.audit_package.verify import CAUSE_MONTH_NOT_CHECKED, CAUSE_UNSIGNED, PackageResult
from iltero.assurance.car.report.display_period import (
    disclaimer_sentences,
    unsigned_audit_package_checks,
    unsigned_audit_package_not_signed,
)
from iltero.core.console import print_document, print_info, print_styled, print_warning

# The note after a value the package states about itself, which no key signs.
HOLDERS_WORD_NOTE: Final = "the holder's word, not signed by the server"
# What the statement digest is, for a package whose statement is not signed.
DIGEST_NOTE: Final = "not signed"
# The paths of the contract's disclaimers that an unsigned package shows before its runs, when its period report lists
# them. The rest are shown after its runs.
COMPLIANCE: Final = "always_shown.compliance"
SHOWN_FIRST: Final = (
    COMPLIANCE,
    "unsigned_audit_package.does_not_show",
    "period_report.nothing_signed",
)
# The path of the disclaimer that the JSON keeps in its own field, so it is not in `does_not_show`.
PERIOD_REPORT_OWN: Final = "period_report.does_not_show"
_CAUSE_REASONS: Final = {
    CAUSE_UNSIGNED: "it is unsigned",
    CAUSE_MONTH_NOT_CHECKED: "one or more months of its period were not compared with a run list",
}


def causes_sentence(causes: Iterable[str], *, failed: bool) -> str:
    """The sentence that names why an unsigned package has a coverage gap. A package that also failed says it "also"
    has the gap, so the failure stays the lead."""
    reasons = " and ".join(_CAUSE_REASONS[cause] for cause in causes)
    return f"This package {'also ' if failed else ''}has a coverage gap because {reasons}."


def does_not_show_sentences(disclaimers: Iterable[str]) -> list[str]:
    """What an unsigned package does not show, in the order of the contract's disclaimers. The compliance sentence is
    left out, because the period report's own list already starts with it."""
    return disclaimer_sentences([path for path in disclaimers if path not in (PERIOD_REPORT_OWN, COMPLIANCE)])


def head_paths(disclaimers: Iterable[str]) -> list[str]:
    """The contract's disclaimers that the package's head shows, in the contract's order."""
    return [path for path in disclaimers if path in SHOWN_FIRST]


def closing_paths(disclaimers: Iterable[str]) -> list[str]:
    """The disclaimers an unsigned package shows last: those its head did not show."""
    return [path for path in disclaimers if path not in SHOWN_FIRST]


def render_unsigned_head(result: PackageResult, shown_as: str, checked_by: str) -> None:
    """The package's first lines: that it is not signed, who checked it, its own words marked as the holder's, what
    reading checks, and the disclaimers the period report lists, starting with the compliance sentence."""
    predicate = result.package.predicate
    print_info(f"Audit package {shown_as}")
    print_styled(unsigned_audit_package_not_signed(predicate.package_id, predicate.issued_at), indent=2)
    print_styled(checked_by, indent=2)
    print_styled(f"Statement digest: {result.package.digest} ({DIGEST_NOTE})", indent=2)
    print_styled(f"Server: {predicate.server} ({HOLDERS_WORD_NOTE})", indent=2)
    print_styled(f"Organization: {predicate.organization_id} ({HOLDERS_WORD_NOTE})", indent=2)
    print_styled(
        f"Period: from {predicate.period_start} up to, but not including, {predicate.period_end} ({HOLDERS_WORD_NOTE})",
        indent=2,
    )
    print_styled(f"Issued at: {predicate.issued_at} ({HOLDERS_WORD_NOTE})", indent=2)
    print_document(f"{unsigned_audit_package_checks()}\n")
    for sentence in disclaimer_sentences(head_paths(result.outputs.period_report.disclaimers)):
        print_info(sentence)


def unsigned_package_json(result: PackageResult) -> dict[str, Any]:
    """The fields of an unsigned package's JSON that differ from a signed one's."""
    return {
        "signed_by": None,
        "replaces": None,
        "checks": unsigned_audit_package_checks(),
        "does_not_show": does_not_show_sentences(result.outputs.period_report.disclaimers),
        "coverage_gap_causes": list(result.coverage_gap_causes),
    }


def warn_not_signed(result: PackageResult) -> None:
    """Say on stderr that the package is not signed, so a script that reads only the JSON on stdout still hears it."""
    predicate = result.package.predicate
    print_warning(unsigned_audit_package_not_signed(predicate.package_id, predicate.issued_at))
