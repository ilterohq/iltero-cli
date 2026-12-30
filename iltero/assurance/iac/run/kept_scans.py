"""What a stage keeps for one scanner report, and the register lines of its two files.

A kept scan is the redacted copy of a report the stage was given, the results read from that copy, and the
observations file those results are written to.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from iltero_schemas.canonical import CANONICALIZATION
from iltero_schemas.models.iac.scanner_observations import ScannerObservations
from iltero_schemas.redaction.common.policy import RedactionPolicy
from iltero_schemas.scanners import SCANNER_PIN_DIGEST

from iltero.assurance.artifacts.writer import EvidenceRef
from iltero.assurance.car.build import EvidenceEntry
from iltero.assurance.iac.run.pinned_scans import what_ran
from iltero.assurance.run.digest_rule import DigestRule
from iltero.assurance.run.stage import JSON_MEDIA_TYPE, StageFiles
from iltero.assurance.scanners.pinned import InstalledScanner

# What a contract reader raises for a report it cannot read.
UNREADABLE = (ValueError,)
# The name a stage keeps a tool's observations under, beside its other files.
OBSERVATIONS_FILE = "{tool}-observations.json"


@dataclass(frozen=True)
class Redaction:
    """How the stage redacts each report: under its policy, and hiding every value the stage marks sensitive, such as
    the values of a plan."""

    policy: RedactionPolicy
    # The values the stage marks sensitive. A report may quote them, so they are hidden there too. A stage with none
    # gives an empty sequence.
    known_sensitive: Sequence[str]
    # How the run names a report the record keeps redacted: keyed in a run the server opened, by no digest otherwise.
    digests: DigestRule


def report_anchors(document: object) -> tuple[tuple[int, ...], ...]:
    """Where the policy's paths are read from: the report's root, or each item of a report that is a list.

    A tool that ran several times writes one item for each run, such as Checkov for each framework, so a path such as
    ``results.failed_checks[*].check_name`` applies to each one.
    """
    if isinstance(document, list):
        return tuple((position,) for position in range(len(document)))
    return ((),)


@dataclass(frozen=True)
class KeptScan:
    """One report the stage kept, the results it read from it, and the register line of each file."""

    observations: ScannerObservations
    # Where the observations file is, relative to the run's output directory, as the record names it.
    observations_path: str
    # The register lines of the kept report and of the observations read from it.
    report: EvidenceEntry
    observations_entry: EvidenceEntry
    # How many values redaction hid in the kept report, for each reason, as the record counts them.
    redacted_values: dict[str, int]
    # The pinned scanner this CLI ran to write the report. ``None`` for a report the pipeline gave.
    ran: InstalledScanner | None

    @property
    def entries(self) -> tuple[EvidenceEntry, EvidenceEntry]:
        """The register lines of both files, the report first."""
        return (self.report, self.observations_entry)


def observations_entry(files: StageFiles, path: Path, report: EvidenceRef, policy: RedactionPolicy) -> EvidenceEntry:
    """The register line of an observations file. Like its report's, it names the file the pipeline gave.

    The observations were read from the redacted report, so the same redaction policy stands behind them.
    """
    return dataclasses.replace(
        files.entry(path, JSON_MEDIA_TYPE),
        source=report.source,
        canonicalization=CANONICALIZATION,
        redaction_policy=policy.identity(),
    )


def scanner_pin_digest_of(reports: Sequence[dict[str, Any]]) -> str | None:
    """The scanner pin the scanners section of a stage names. It is the shipped pin when the CLI ran one of the
    scanners whose report the stage keeps. It is None when the pipeline ran every one."""
    return SCANNER_PIN_DIGEST if any(report["scanner_digest"] is not None for report in reports) else None


def scan_report_block(kept: KeptScan) -> dict[str, Any]:
    """The record's account of one kept report: the scanner, the counts of what it read, and what redaction hid."""
    observations = kept.observations
    return {
        "tool": observations.tool,
        "tool_version": observations.tool_version,
        "ran_by": observations.ran_by,
        **what_ran(kept.ran),
        "input_kinds": list(observations.input_kinds),
        "report_digest": observations.report_digest,
        "observations": kept.observations_path,
        "results_read": len(observations.results),
        "malformed_results": observations.malformed_results,
        "redacted_results": observations.redacted_results,
        "results_about_other_inputs": observations.results_about_other_inputs,
        "written_configuration_results": observations.written_configuration_results,
        "tool_parsing_errors": observations.tool_parsing_errors,
        "results_not_listed": observations.results_not_listed,
        "redacted_values": kept.redacted_values,
    }
