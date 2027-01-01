"""The report section about failed results outside the unit's own resources.

A runtime check reads every resource of an environment. A scanner may report a failed result on a resource that the
run matched to no unit, or about a whole account or region. The first is no part of any unit's result. The second can
leave the result of a resource undecided. This section shows both so a reader can see them. A local run matches no
resource to a unit, so it shows how many failed results there are and no rows.

The section lists only failed results of checks that have a mapping. It holds names (resources, accounts, regions)
only when the report is written to a file. Everywhere else it holds counts.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
from iltero_schemas.models.iac.runtime_resolutions import RuntimeResolution
from iltero_schemas.models.iac.scanner_observations import AccountOrRegionFailure, ScannerObservations
from iltero_schemas.models.iac.unresolved_resources import UnresolvedResources

from iltero.assurance.car.loaded_record import Record
from iltero.assurance.car.report.model import Block, Paragraph, Section, Table
from iltero.assurance.car.report.text import MAX_CHANGES, plain
from iltero.assurance.car.resolutions import Resolutions
from iltero.assurance.iac.runtime.kept_files import reading_files
from iltero.assurance.iac.runtime.reading import CANNOT_TELL_FILTERED_SENTENCE, reading_is_empty
from iltero.assurance.run.explain import plural

QUESTION: Final = "What failed outside this unit's resources?"
NOT_PART_OF_THE_RESULT: Final = "These results are not part of this unit's result."
NOT_COMPLETE: Final = (
    "Only failed results of checks that have a mapping are counted. Failed results of checks without a mapping are not "
    f"listed, so this section does not show that the scan was complete. {CANNOT_TELL_FILTERED_SENTENCE}"
)
NO_REPORT: Final = (
    "The pipeline said the scanner wrote no report, so the record keeps no report. Nothing shows what the scanner "
    "found."
)
COULD_NOT_BE_COUNTED: Final = (
    "could not be counted, because a file the record keeps for them is missing, does not match its digest, cannot "
    "be read or is refused."
)
SEE_NAMES: Final = "Write the report with --out to see names."
UNDECIDED_BY_ACCOUNT: Final = "Such a failure can leave the result of a resource undecided."
# What the reason column says for each reason a resource matched to no unit. The contract defines the reasons.
REASON_WORDS: Final[dict[str, str]] = {
    "no_applied_identities_served": "The run was served no applied identities document, so none could be matched.",
    "withheld_by_the_server": "The server withheld this resource from every unit whose document lists it.",
    "read_before_the_binding_was_recorded": (
        "The scanner's report was made before the document that ties this resource to a unit was recorded."
    ),
    "deleted_by_the_latest_tracked_apply": (
        "A document lists this resource as deleted by its apply, and none ties it to a unit. "
        "The scanner's report may be older than the deletion."
    ),
    "possibly_managed_identity_unknown": (
        "A unit lists a resource without a readable cloud identifier that could be this one."
    ),
    "not_in_any_applied_identities_served": (
        "No applied identities document served for the run lists this resource as current or deleted."
    ),
}
_ALL_REGIONS: Final = "Every region"


@dataclass(frozen=True)
class _Failures:
    """The failed results of a record's mapped checks, sorted by where they are."""

    # The check, the resource and the reason it matched no unit, for each failed result on such a resource.
    matched_to_no_unit: list[tuple[str, str, str]]
    # Failed results on resources that the record lists neither under the unit nor as matched to no unit.
    listed_nowhere: int
    # All failed results of mapped checks on a resource.
    on_a_resource: int
    about_an_account_or_region: list[AccountOrRegionFailure]
    # Results the stage could not read, or whose values redaction hid. A failure among them is not counted.
    unread: int


def _are(count: int) -> str:
    return "is" if count == 1 else "are"


def failed_results(observations: list[ScannerObservations]) -> list[tuple[str, str]]:
    """The check and the resource of each failed result of a mapped check on a deployed resource."""
    return [
        (result.rule_id, result.scanner_address)
        for each in observations
        for result in each.results
        if result.input_kind == "deployed_resources" and result.decision == "fail" and result.scanner_address
    ]


def _failures(
    observations: list[ScannerObservations], unmatched: Mapping[str, str] | None, in_the_unit: set[str]
) -> _Failures:
    """``unmatched`` is each resource matched to no unit with its reason, or ``None`` when that is not known."""
    failed = failed_results(observations)
    rows: list[tuple[str, str, str]] = []
    nowhere = 0
    for rule, resource in failed:
        if unmatched is not None and resource in unmatched:
            rows.append((rule, resource, REASON_WORDS[unmatched[resource]]))
        elif resource not in in_the_unit:
            nowhere += 1
    return _Failures(
        rows,
        nowhere,
        len(failed),
        [failure for each in observations for failure in each.failures_about_an_account_or_region],
        sum(each.redacted_results + each.malformed_results for each in observations),
    )


def _capped(total: int) -> str:
    return f"{plural(total - MAX_CHANGES, 'more row is', 'more rows are')} not shown."


def _account_blocks(found: list[AccountOrRegionFailure], list_names: bool) -> list[Block]:
    if not found:
        return [Paragraph("No failed result about an account or a region as a whole is kept.")]
    count = plural(len(found), "failed result", "failed results")
    blocks: list[Block] = [
        Paragraph(f"{count} {_are(len(found))} about an account or a region as a whole. {UNDECIDED_BY_ACCOUNT}")
    ]
    if list_names:
        rows = tuple(
            (plain(each.rule_id), plain(each.account), plain(each.region or _ALL_REGIONS))
            for each in found[:MAX_CHANGES]
        )
        blocks.append(Table(("Check", "Account", "Region"), rows, (True, True, True)))
        if len(found) > MAX_CHANGES:
            blocks.append(Paragraph(_capped(len(found))))
    return blocks


def _resource_blocks(found: _Failures, list_names: bool) -> list[Block]:
    count = len(found.matched_to_no_unit)
    if count == 0:
        blocks: list[Block] = [Paragraph("No failed result of a mapped check is on a resource matched to no unit.")]
    else:
        results = plural(count, "failed result", "failed results")
        text = f"{results} of mapped checks {_are(count)} on resources matched to no unit. {NOT_PART_OF_THE_RESULT}"
        blocks = [Paragraph(text)]
    if list_names and count:
        shown = found.matched_to_no_unit[:MAX_CHANGES]
        rows = tuple((plain(rule), plain(resource), reason) for rule, resource, reason in shown)
        blocks.append(Table(("Check", "Resource", "Why it matched no unit"), rows, (True, True, False)))
        if count > MAX_CHANGES:
            blocks.append(Paragraph(_capped(count)))
    if found.listed_nowhere:
        nowhere = found.listed_nowhere
        blocks.append(
            Paragraph(
                f"{plural(nowhere, 'failed result', 'failed results')} {_are(nowhere)} on resources that the record "
                f"lists neither as belonging to this unit nor as matched to no unit. They may belong to another unit."
            )
        )
    return blocks


def _unread_block(unread: int) -> list[Block]:
    if not unread:
        return []
    return [
        Paragraph(
            f"{plural(unread, 'result', 'results')} of the report had a value that redaction hid or that could not be "
            "read. A failed result among them is not counted here."
        )
    ]


def _local_blocks(observations: list[ScannerObservations]) -> list[Block]:
    found = _failures(observations, None, set())
    accounts = plural(len(found.about_an_account_or_region), "failed result", "failed results")
    on_a_resource = plural(found.on_a_resource, "failed result", "failed results")
    blocks: list[Block] = [
        Paragraph(
            "This is a local check. It matches no resource to a unit, so it lists no rows. "
            f"The reading holds {on_a_resource} of mapped checks on a resource, and {accounts} about an account or a "
            "region as a whole."
        )
    ]
    if found.on_a_resource:
        blocks.append(
            Paragraph(
                "The failed results on a resource are not part of this unit's result. Some of them may be on this "
                "unit's resources."
            )
        )
    return [*blocks, *_unread_block(found.unread)]


def _served_blocks(
    observations: list[ScannerObservations],
    unresolved: UnresolvedResources | None,
    resolved: list[RuntimeResolution] | None,
    list_names: bool,
) -> list[Block]:
    if unresolved is None or resolved is None:
        found = _failures(observations, None, set())
        return [
            Paragraph(f"Failed results on resources matched to no unit {COULD_NOT_BE_COUNTED}"),
            *_account_blocks(found.about_an_account_or_region, list_names),
            *_unread_block(found.unread),
        ]
    reasons = {each.identity.value: each.resolution.reason for each in unresolved.resources}
    found = _failures(observations, reasons, {each.identity.value for each in resolved})
    named = bool(found.matched_to_no_unit or found.about_an_account_or_region)
    return [
        *_resource_blocks(found, list_names),
        *_account_blocks(found.about_an_account_or_region, list_names),
        *_unread_block(found.unread),
        *([Paragraph(SEE_NAMES)] if named and not list_names else []),
    ]


def unmatched_section(
    record: Record, change: IacRuntimeCheck, resolutions: Resolutions | None, *, list_names: bool
) -> Section:
    """The section on failed results outside the unit's resources. ``resolutions`` are what the record's resolution
    files gave. ``list_names`` says whether it lists them."""
    head = [Paragraph(NOT_COMPLETE)]
    if reading_is_empty(record.car):
        return Section(QUESTION, (*head, Paragraph(NO_REPORT)))
    files = reading_files(record, change)
    if files.observations is None:
        return Section(QUESTION, (*head, Paragraph(f"Failed results {COULD_NOT_BE_COUNTED}")))
    if record.car.run.opened_by == "local":
        return Section(QUESTION, (*head, *_local_blocks(files.observations)))
    served = _served_blocks(files.observations, files.unresolved, resolutions, list_names)
    return Section(QUESTION, (*head, *served))
