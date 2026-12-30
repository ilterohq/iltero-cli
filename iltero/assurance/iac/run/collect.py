"""Keep a scanner's report as evidence, read against the plan it scanned, without evaluating anything.

A pipeline runs Checkov or Trivy anyway, and its report is usually thrown
away with the build. ``evidence collect`` keeps it the same way a plan stage
does: the plan and the report, each redacted and kept under its own digest,
and the results the shared contract reads from the kept report, each
resolved to a resource of that plan. Nothing decides an assertion here,
because there are no assertions to decide.

A manifest beside the files says what each one is: where it came from, by
its file name, when it was collected, and which redaction policy hid what.
It names no digest of the files as they were given, because it keeps them
only redacted. The policy is kept too, so a reader can see what it hides.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from iltero_schemas.canonical import canonical_bytes, now_rfc3339_milliseconds
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.base import API_VERSION
from iltero_schemas.models.common.scanners import PIPELINE
from iltero_schemas.models.iac.scanner_reports.common import Source
from iltero_schemas.redaction.common.policy import RedactionPolicy

from iltero.assurance.iac.readings import PlanReading
from iltero.assurance.iac.run.kept_scans import UNREADABLE, KeptScan, Redaction
from iltero.assurance.iac.run.plan_scanners import (
    keep_scans,
    refuse_another_plan,
)
from iltero.assurance.iac.run.plan_stage import keep_plan
from iltero.assurance.iac.run.scanners import reader_of
from iltero.assurance.iac.tool import IacTool
from iltero.assurance.run.digest_rule import TOOL_RUN_DIGESTS
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.stage import StageFiles
from iltero.core.exceptions import InvalidInputError, UsageError
from iltero.core.fs import atomic_write_private, ensure_output_dir
from iltero.core.validation import DEFAULT_UNIT
from iltero.version import __version__

# The manifest's name and kind. It is the CLI's own file, outside the contract.
MANIFEST_FILE: Final = "evidence-manifest.json"
MANIFEST_KIND: Final = "EvidenceCollection"


def _check_against_the_plan(tool: str, report: Path, plan: Path, iac_tool: IacTool, reading: PlanReading) -> None:
    """Refuse, before anything is written, a report none of whose results is about a resource of ``plan``.

    The report is read here only to count its results. What is kept is read again later, from the redacted copy.
    """
    reader = reader_of(tool, named_by="the scanner")
    loaded = reader.load(report, known=[])
    addresses = iac_tool.scanner_plan(reading.source_digest, reading.document).addresses
    # Only to count the results: nothing built from this source is written.
    source = Source(
        report_digest=loaded.source_digest,
        kept_plan_digest=reading.source_digest,
        rules_digest=None,
        configuration_digest=None,
        ran_by=PIPELINE,
        input_kind=None,
    )
    try:
        results = reader.read(loaded.document, addresses, source).results
    except UNREADABLE as exc:
        raise InvalidInputError(f"{report}: The {reader.tool} report cannot be read.") from exc
    refuse_another_plan(results, report=report, tool=tool)


@dataclass(frozen=True)
class Collected:
    """What was kept: the plan, the report and the results read from it, and the manifest that names them."""

    plan: Path
    scan: KeptScan
    manifest: Path

    @property
    def resolved(self) -> int:
        """How many of the report's results are about a resource of the plan."""
        return sum(1 for result in self.scan.observations.results if result.plan_address is not None)


def collect(
    tool: str, report: Path, *, plan: Path, iac_tool: IacTool, policy: RedactionPolicy, out_dir: Path
) -> Collected:
    """Keep ``plan`` and ``report`` under ``out_dir``, the way a plan stage of the default unit keeps them.

    A report none of whose results is about a resource of ``plan`` is an input error, and nothing is written. It
    was almost certainly taken of another plan, and keeping it would look like evidence about this one. An
    ``out_dir`` that already holds a run or collected evidence is refused, so nothing kept there is replaced.
    """
    layout = OutLayout(out_dir, DEFAULT_UNIT)
    manifest = layout.stage_dir(Stage.PLAN) / MANIFEST_FILE
    if layout.run_file.exists() or manifest.exists():
        # The files would land where that run or that collection keeps its own, and would replace them.
        raise UsageError(f"{out_dir} already holds a run or collected evidence. Give a new folder with --out.")
    reading = iac_tool.read_plan(plan)
    _check_against_the_plan(tool, report, plan, iac_tool, reading)
    # A collected folder is handed over as evidence, so it names no plain digest of a file it keeps only redacted.
    kept_plan = keep_plan(
        reading, iac_tool, plan, policy, layout, source_digest=TOOL_RUN_DIGESTS.given_file(reading.source_digest)
    )
    scanner_plan = iac_tool.scanner_plan(kept_plan.digest, json.loads(kept_plan.path.read_bytes()))
    files = StageFiles(layout, Stage.PLAN, now_rfc3339_milliseconds())
    (scan,) = keep_scans(
        files, ((tool, report),), (), scanner_plan, Redaction(policy, reading.sensitive_values, TOOL_RUN_DIGESTS)
    )
    entries = [files.artifact_entry(kept_plan), *scan.entries, files.redaction_policy(policy)]
    ensure_output_dir(manifest.parent)
    document = {
        "apiVersion": API_VERSION,
        "kind": MANIFEST_KIND,
        "collected_at": files.observed_at,
        "collector": {"tool": "iltero", "version": __version__},
        "evidence_refs": [entry.as_dict() for entry in entries],
    }
    atomic_write_private(manifest, canonical_bytes(document), durable=True)
    return Collected(kept_plan.path, scan, manifest)
