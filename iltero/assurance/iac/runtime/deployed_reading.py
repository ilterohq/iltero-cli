"""What the report of a scanner of the deployed resources covers and names, for any such scanner.

The contract reads each scanner's report. It gives the time of the findings, the accounts and regions they are about
and the identifiers of the resources. This module is the only runtime code that knows which type the contract gives
them in.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import TypeAlias

from iltero_schemas.models.iac.scanner_reports.deployed_resources_reading import DeployedResourcesReading
from iltero_schemas.models.iac.scanner_reports.readers import TOOL_READINGS

# What the contract reads from a report of any scanner of the deployed resources.
DeployedReading: TypeAlias = DeployedResourcesReading


def deployed_reading_reader(tool: str) -> Callable[[object, list[str]], DeployedReading] | None:
    """The contract's way of reading what a report of ``tool`` covers, given the report and the checks the scanner
    check mappings name. ``None`` when the contract defines none."""
    return TOOL_READINGS.get(tool)


def resource_names(reading: DeployedReading | None) -> tuple[str, ...]:
    """The resources the findings of ``reading`` are about, sorted, each named once. Empty for the empty reading."""
    return () if reading is None else tuple(reading.resource_identifiers)
