"""What ``record verify`` says about reading the deployed resources back after the deployment.

The post-verify stage records a drift check: what two readings of the unit's deployed resources, taken by the
pipeline after the apply, found. The line says what the readings found, and what they cannot see. The same pipeline
took the apply and both readings, so the line reports what that pipeline saw, never that the resources match.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Final

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.iac.drift_check import Difference, DriftedResource, DriftReadings

from iltero.assurance.car.change import iac_change, not_shown_for
from iltero.assurance.car.completeness import left_out_entry
from iltero.assurance.car.report.words import LEFT_OUT_BECAUSE
from iltero.assurance.run.explain import plural

# What two readings cannot see, said after what they found.
UNSEEN: Final = "Readings do not cover resources outside the state, or values the tool does not read back"
NOT_READ_BACK: Final = "NOT READ BACK — the record has no post-verify stage yet"


def changed_and_deleted(differences: Sequence[DriftedResource]) -> str:
    """How many resources changed, and how many were deleted."""
    changed = sum(1 for each in differences if each.difference == "changed")
    return f"{changed} changed and {len(differences) - changed} deleted"


def drift_readings(check: DriftReadings) -> str:
    """What the pipeline says two readings found, in whole sentences. The resources that did not drift but differed in
    some other way are counted too."""
    found = "no difference in" if check.differences_count == 0 else f"{changed_and_deleted(check.differences)} of"
    if check.empty_tags_only_differences and not check.differences_count:
        found = "no resource changed or deleted among"
    text = (
        f"The pipeline says that, by the times of its IaC tool ({check.tool} {check.tool_version}), the two "
        f"readings were taken at {check.first_reading_at} and {check.second_reading_at}, at least "
        f"{check.minimum_interval_seconds} seconds apart. It says the latest reading found {found} the "
        f"{plural(check.resources_read, 'resource', 'resources')} they read."
    )
    if check.first_reading_only_differences:
        text += (
            f" The first reading alone found {changed_and_deleted(check.first_reading_only_differences)}. "
            "The record does not say why."
        )
    empty_tags = len(check.empty_tags_only_differences)
    if empty_tags:
        text += (
            f" For {plural(empty_tags, 'resource', 'resources')}, the pipeline says the last difference found was only "
            "that tags that were not set read as empty. This does not count as a change, and the record keeps no "
            "reading to check it with."
        )
    return text


def differing_addresses(check: DriftReadings) -> tuple[tuple[str, list[str]], ...]:
    """Each list of the resources a reading found different, under a label, leaving out the empty ones."""

    def of_kind(differences: Sequence[DriftedResource], kind: Difference) -> list[str]:
        return [each.address for each in differences if each.difference == kind]

    once = check.first_reading_only_differences
    named = (
        ("Drift check: changed", of_kind(check.differences, "changed")),
        ("Drift check: deleted", of_kind(check.differences, "deleted")),
        ("Drift check: changed in the first reading only", of_kind(once, "changed")),
        ("Drift check: deleted in the first reading only", of_kind(once, "deleted")),
        ("Drift check: differed only by empty tags", check.empty_tags_only_differences),
    )
    return tuple((label, addresses) for label, addresses in named if addresses)


def drift_line(car: CAR) -> str:
    """What the drift check found, or why the record has none."""
    not_shown = not_shown_for(car)
    if not_shown is not None:
        return not_shown
    check = iac_change(car).drift_check
    if check is None:
        left_out = left_out_entry(car, Stage.POST_VERIFY)
        if left_out is None:
            return NOT_READ_BACK
        return f"NOT READ BACK — the post-verify stage is not in scope: {LEFT_OUT_BECAUSE[left_out.reason]}"
    found = "no difference in" if check.differences_count == 0 else f"{check.differences_count} changed or deleted of"
    if check.empty_tags_only_differences and not check.differences_count:
        found = "none changed or deleted of"
    read = plural(check.resources_read, "resource", "resources")
    once, empty_tags = len(check.first_reading_only_differences), len(check.empty_tags_only_differences)
    first_only = f". The first reading alone found {once} changed or deleted" if once else ""
    # A resource may be in both lists, so this says "last": the first reading may have found it changed.
    tagged = plural(empty_tags, "resource", "resources")
    tags_only = f". For {tagged}, the last difference was only empty tags, which is not counted" if empty_tags else ""
    # ``record verify`` prints 500 characters of the line. The longest one is shorter than that.
    return (
        f"REPORTED BY THE PIPELINE — by the IaC tool's times, two readings were taken at "
        f"{check.first_reading_at} and {check.second_reading_at}, at least {check.minimum_interval_seconds} "
        f"seconds apart. The latest found {found} the {read} the deployment left{first_only}{tags_only}. {UNSEEN}."
    )
