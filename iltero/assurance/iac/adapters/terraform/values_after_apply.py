"""Read, from ``terraform show -json`` of a state, the values of a few named resources.

The post-verify stage checks again a plan-stage check that read a value the
plan knew only after the apply. It reads that value from the state the apply
left. This module takes from the state only the resources it is asked for:
each one's values, and Terraform's marks of which values are sensitive. The
caller redacts them before any check reads them. The state is never kept.
"""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import Any

from iltero_schemas.redaction.common.marks import Mark
from iltero_schemas.redaction.common.paths import TreePath
from iltero_schemas.redaction.common.shown_settings import shown_settings_in
from iltero_schemas.redaction.iac.terraform import marks_from_flags

from iltero.assurance.adapters._io import check_shape, load_json, mapping
from iltero.assurance.iac.adapters.terraform.plan import SENSITIVE
from iltero.assurance.iac.adapters.terraform.state import (
    MAX_STATE_BYTES,
    PLAN_KEYS,
    TerraformStateDetail,
    managed_entries,
    state_of,
)
from iltero.assurance.iac.readings import ValuesAfterApply
from iltero.core.exceptions import InvalidInputError


def load_values_after_apply(path: Path, addresses: Iterable[str]) -> ValuesAfterApply:
    """The values the state at ``path`` holds for each of ``addresses``. A file that is not a state is refused.

    The whole state is read even with no address, because the record names it by a digest taken from its content in a
    local run.
    """
    wanted = set(addresses)
    loaded = load_json(path, max_bytes=MAX_STATE_BYTES, required_keys=("format_version",), markers_allowed=True)
    if any(key in loaded.document for key in PLAN_KEYS):
        raise InvalidInputError(f"{path}: This file is a plan, not a state. Give the output of `terraform show -json`.")
    # The whole state is read first, so a state the identities could not be read from is refused here too.
    state = state_of(loaded.document, f"{path}", loaded.digest)
    # This adapter's own reader always returns its own detail; the check only narrows the type.
    unfinished = sorted(wanted & state.detail.tainted) if isinstance(state.detail, TerraformStateDetail) else []
    if unfinished:
        shown = ", ".join(unfinished[:3])
        marked = (
            f"Terraform marked these as tainted: {shown}"
            if len(unfinished) <= 3
            else f"Terraform marked {len(unfinished)} resources as tainted. The first three are {shown}"
        )
        raise InvalidInputError(
            f"{path}: The apply did not finish every resource. {marked}. So the CLI cannot run the postponed "
            "checks on their values."
        )
    resources: dict[str, dict[str, Any]] = {}
    marks: list[Mark] = []
    shown_settings: dict[TreePath, str] = {}
    for address, entry, what in managed_entries(loaded.document, f"{path}"):
        if address not in wanted:
            continue
        if "values" not in entry:
            raise InvalidInputError(f"{what}: The resource has no values.")
        values = mapping(entry["values"], f"{what}: values")
        # A value the check reads must not pass for a marker the CLI writes.
        check_shape(values, f"{what}: values")
        resources[address] = values
        flags = entry.get("sensitive_values", {})
        marks.extend(marks_from_flags(flags, (address,), SENSITIVE, declared_sensitive=True))
        shown_settings.update(shown_settings_in(entry.get("type"), values, (address,)))
    return ValuesAfterApply(
        resources={address: resources[address] for address in sorted(resources)},
        marks=tuple(marks),
        shown_settings=shown_settings,
        state=state,
    )
