"""The population table and the period report of an audit package, made from what was found in its run folders.

The contract arranges what the checks found: one row of the table for each run and unit, and the facts of the report.
Neither verifies anything again.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from iltero_schemas.audit_package import (
    PeriodReportFacts,
    ReadAuditPackage,
    period_report_facts,
    period_report_facts_json,
    population_csv,
    population_rows,
)

from iltero.assurance.car.audit_package.population import PopulationResult
from iltero.assurance.car.audit_package.runs import RunResult


@dataclass(frozen=True)
class PackageOutputs:
    """The two documents an audit package gives: the bytes of each, as ``--out`` writes them, and the report's facts."""

    population_csv: bytes
    period_report_json: bytes
    period_report: PeriodReportFacts
    # How many records the period report counts: those checked with no problem, in runs that hold.
    records_counted: int

    def period_report_document(self) -> dict[str, Any]:
        """The period report's facts as a JSON document, the one ``period-report.json`` holds."""
        document: dict[str, Any] = json.loads(self.period_report_json)
        return document


def package_outputs(
    package: ReadAuditPackage, runs: Sequence[RunResult], population: PopulationResult
) -> PackageOutputs:
    """The population table and the period report of ``package``, whose run folders were checked as ``runs`` and which
    was compared with its run lists as ``population``."""
    readings = [run.reading for run in runs]
    facts = period_report_facts(package, readings, population.population)
    table = population_csv(population_rows(package, readings, population.population))
    counted = sum(count.records for count in facts.counts)
    return PackageOutputs(table, period_report_facts_json(facts), facts, counted)
