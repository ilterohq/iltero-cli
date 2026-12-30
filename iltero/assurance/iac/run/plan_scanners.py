"""Keep the scanner reports a plan stage was given, and read each one's results from what was kept.

A report arrives as a file the pipeline already produced. In a run the server
opened, the stage runs the pinned scanners on the plan itself instead, and each
report is one of theirs. For each report, the stage does three things in this
order:

1. It redacts the report and keeps it as an artifact, named by its digest.
2. It reads the results from that kept copy with the shared contract's reader
   for the tool. A verdict then rests on exactly what the record keeps.
3. It keeps those results as a ``ScannerObservations`` document beside the
   stage's other files, so a reader can check every scanner verdict against it.

The results name the plan the stage kept, by its digest. Each result's
resource address is resolved against that plan's resources.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.models.common.assertion import Stage, TechnicalAssertion
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.redaction import redacted_value_counts
from iltero_schemas.models.common.scanners import (
    ILTERO_CLI,
    PIPELINE,
    ScannerRequirement,
    ScannerRequirements,
    ScannerRequirementSource,
)
from iltero_schemas.models.iac.scanner_observations import ScannerObservations, ScannerResult
from iltero_schemas.models.iac.scanner_reports.common import Source
from iltero_schemas.models.iac.scanner_requirements import MAPS_NOTHING, scanner_requirement_problems
from iltero_schemas.models.iac.scanner_results_not_required import (
    NO_SCANNER_DECIDED_REASONS,
    count_scanner_results_not_required,
)
from iltero_schemas.models.iac.stage_scanners import Scanners

from iltero.assurance.artifacts.writer import write_artifact
from iltero.assurance.car.build import EvidenceEntry
from iltero.assurance.car.report.words import engine_name, scanner_group_words
from iltero.assurance.context.builder import RedactedContext
from iltero.assurance.context.subjects import named_in
from iltero.assurance.documents import parsed_document
from iltero.assurance.evaluation.compile import CompiledAssertion
from iltero.assurance.evaluation.provenance import RunProvenance
from iltero.assurance.iac.run.kept_scans import (
    OBSERVATIONS_FILE,
    UNREADABLE,
    KeptScan,
    Redaction,
    observations_entry,
    report_anchors,
    scan_report_block,
    scanner_pin_digest_of,
)
from iltero.assurance.iac.run.local_exceptions import ExceptionMatcher, KeptExceptions, keep_exceptions
from iltero.assurance.iac.run.pinned_scans import (
    PLAN_INPUT,
    CliScan,
    refuse_unlike_the_pin,
    run_configuration_digest,
)
from iltero.assurance.iac.run.scanner_check_mappings import (
    AppliedMapping,
    ProjectScannerCheckMapping,
    assertion_mapping_of,
    keep_scanner_check_mappings,
    local_mappings,
    mapped_tools,
    unmatched_project_mappings,
)
from iltero.assurance.iac.run.scanner_events import scanner_events
from iltero.assurance.iac.run.scanners import reader_of
from iltero.assurance.iac.tool import ScannerPlan
from iltero.assurance.run.origin import ServedScannerCheckMapping
from iltero.assurance.run.stage import StageFiles
from iltero.assurance.scanners.pinned import InstalledScanner
from iltero.config.load import LoadedConfig
from iltero.config.sources import scanner_requirements_declared_in
from iltero.core.console import print_warning
from iltero.core.exceptions import EvaluatorError, InvalidInputError, UsageError, contract_problems
from iltero.core.fs import atomic_write_private, ensure_output_dir


def refuse_another_plan(results: Sequence[ScannerResult], *, report: Path, tool: str) -> None:
    """Refuse a report that names resources, none of which is a resource of the plan the stage checked.

    Such a report was almost certainly taken of another plan, so keeping it would look like evidence about this
    one. A report whose results name no resource says nothing either way, and is kept: a report with no result at
    all, or one that lists only checks that passed about no resource, as Trivy does for a plan with no failure.
    """
    named = [result for result in results if result.scanner_address is not None]
    if named and not any(result.plan_address is not None for result in named):
        raise InvalidInputError(
            f"{report}: None of the {len(named)} results of this {tool} report is about a resource of the plan. "
            "Give the report the scanner wrote for this plan."
        )


def keep_scans(
    files: StageFiles,
    scans: tuple[tuple[str, Path], ...],
    cli_scans: tuple[CliScan, ...],
    plan: ScannerPlan,
    redaction: Redaction,
) -> tuple[KeptScan, ...]:
    """Keep every report the stage was given, in the order given, then every report a pinned scanner wrote, with the
    results read from each kept copy. A stage keeps one report of each tool, so one report speaks for each tool."""
    kept = [_keep(files, tool, path, plan, redaction, None) for tool, path in scans]
    kept += [_keep(files, scan.scanner.tool, scan.report, plan, redaction, scan.scanner) for scan in cli_scans]
    tools = [each.observations.tool for each in kept]
    if len(set(tools)) != len(tools):
        raise EvaluatorError("the stage would keep two reports of one scanner")
    return tuple(kept)


def _keep(
    files: StageFiles, tool: str, path: Path, plan: ScannerPlan, redaction: Redaction, ran: InstalledScanner | None
) -> KeptScan:
    policy = redaction.policy
    reader = reader_of(tool, named_by="--scanner")
    loaded = reader.load(path, known=[])
    artifact = write_artifact(
        loaded.document,
        source=path,
        source_digest=redaction.digests.given_file(loaded.source_digest),
        marks=(),
        anchors=report_anchors(loaded.document),
        known_sensitive=redaction.known_sensitive,
        names=(),
        policy=policy,
        collector=reader.tool,
        out_dir=files.layout.unit_dir,
    )
    # The results are read from the copy the record keeps, never from the file as the pipeline gave it.
    kept = json.loads(artifact.path.read_bytes())
    source = Source(
        report_digest=artifact.digest,
        kept_plan_digest=plan.digest,
        rules_digest=None,
        configuration_digest=run_configuration_digest(ran),
        ran_by=PIPELINE if ran is None else ILTERO_CLI,
        # The CLI gave its own scanner the plan, so the observations name it even when the scanner found nothing.
        input_kind=None if ran is None else PLAN_INPUT,
    )
    try:
        observations = reader.read(kept, plan.addresses, source)
    except UNREADABLE as exc:
        if ran is not None:
            # The CLI ran the scanner, so a report it cannot read is the scanner's failure, not the pipeline's input.
            raise EvaluatorError(
                f"The {reader.tool} report cannot be read: {contract_problems(exc).rstrip('.')}."
            ) from exc
        raise InvalidInputError(
            f"{path}: The {reader.tool} report cannot be read: {contract_problems(exc).rstrip('.')}."
        ) from exc
    if ran is not None:
        refuse_unlike_the_pin(ran, observations)
    refuse_another_plan(observations.results, report=path, tool=reader.tool)
    redacted_values = redacted_value_counts(kept)
    if redacted_values:
        # The kept report holds a redaction marker in place of each hidden value, and the record counts them.
        hidden = sum(redacted_values.values())
        values = "value" if hidden == 1 else "values"
        print_warning(
            f"{path}: The CLI hid {hidden} {values} of this {reader.tool} report, because the redaction policy hides "
            "them or the plan marks them as sensitive. The kept copy holds a redaction marker in place of each one."
        )
    observations_file = ensure_output_dir(files.layout.stage_dir(files.stage)) / OBSERVATIONS_FILE.format(tool=tool)
    atomic_write_private(
        observations_file, canonical_bytes(observations.model_dump(mode="json", by_alias=True)), durable=True
    )
    return KeptScan(
        observations=observations,
        observations_path=files.layout.relative(observations_file),
        report=files.artifact_entry(artifact),
        observations_entry=observations_entry(files, observations_file, artifact, policy),
        redacted_values=redacted_values,
        ran=ran,
    )


@dataclass(frozen=True)
class RequirementSources:
    """Where the groups of scanners a plan stage requires came from, as its record states it.

    A run the server opened requires the groups the server served and names no project file. Any other run requires
    the project file's groups, plus one group of its own for each scanner given with ``--require-scanner``.
    """

    # True in a run the server opened.
    served: bool
    # The scanners given with ``--require-scanner``. Each is a group of one.
    command_line: frozenset[str]
    # The project file the stage read, or ``None`` when it read none or the server opened the run.
    declared_in: dict[str, str] | None

    def source_of(self, group: frozenset[str]) -> ScannerRequirementSource:
        """Where ``group`` came from: ``server``, ``command_line`` or ``project_file``. A scanner given on the command
        line is a group of one."""
        if self.served:
            return "server"
        return "command_line" if len(group) == 1 and group <= self.command_line else "project_file"


def requirement_sources_of(
    served: bool, command_line: Iterable[str], config: LoadedConfig | None
) -> RequirementSources:
    """Where the groups of scanners a plan stage requires came from. ``served`` is true in a run the server opened,
    ``command_line`` holds the scanners given with ``--require-scanner``, and ``config`` is the project file read. A
    scanner the project file already requires as a group of one is that group, so the file is its source."""
    in_the_file = (
        set()
        if config is None
        else {each.any_of[0] for each in config.config.assertions.iac_scanner_requirements if len(each.any_of) == 1}
    )
    return RequirementSources(
        served=served,
        command_line=frozenset(command_line) - in_the_file,
        declared_in=scanner_requirements_declared_in(config, served=served),
    )


@dataclass(frozen=True)
class ScannerEvidence:
    """Everything a plan stage kept for its scanner reports, and the verdicts those reports give.

    It is the runner's ``ExtraEvents``: for each assertion a scanner check mapping
    allows a scanner to decide, it gives one event per subject and per mapped
    scanner whose report the stage kept.
    """

    run: RunProvenance
    stage: Stage
    applied: tuple[AppliedMapping, ...]
    scans: tuple[KeptScan, ...]
    plan: ScannerPlan
    # Where the record keeps the redacted plan the reports were read against, as its evidence register names it.
    redacted_plan: str
    # The groups of scanners the run requires, one scanner of each. A member that gave no report leaves each subject
    # its checks cover undecided by it, and a group none of whose counted members read the plan is a gap.
    requirements: ScannerRequirements
    # Where each group of ``requirements`` came from.
    requirement_sources: RequirementSources
    # The project's own exceptions, the copy of them the stage kept, and what the record says of the file. None
    # without any.
    exceptions: ExceptionMatcher | None
    kept_exceptions: KeptExceptions | None

    def events(self, assertion: CompiledAssertion, contexts: list[RedactedContext]) -> list[dict[str, Any]]:
        mapped = assertion_mapping_of(self.applied, assertion)
        if mapped is None:
            return []
        observations: dict[str, ScannerObservations] = {
            kept.observations.tool: kept.observations for kept in self.scans
        }
        addresses = [named_in(context.document["subject"]) for context in contexts]
        # A subject a scanner's verdict cannot be about would otherwise get no event at all.
        if None in addresses:
            raise EvaluatorError(f"{assertion.id}: a subject has no plan address of its own a scanner can name")
        subjects = {
            address: context.document["subject"]
            for address, context in zip(addresses, contexts, strict=True)
            if address
        }
        if len(subjects) != len(contexts):
            raise EvaluatorError(
                f"{assertion.id}: two subjects share one plan address, so a scanner cannot tell them apart"
            )
        return scanner_events(
            self.run,
            self.stage,
            assertion,
            mapped,
            observations,
            self.plan,
            subjects,
            self.required_members,
            None if self.exceptions is None else self.exceptions.exception_for,
        )

    @property
    def required_members(self) -> frozenset[str]:
        """Every scanner named in a group the run requires."""
        return members_of(self.requirements)

    @property
    def entries(self) -> list[EvidenceEntry]:
        """The register lines of every file kept for the reports.

        They are the scanner check mapping copies, the reports and the observations.
        """
        kept = [] if self.kept_exceptions is None else [self.kept_exceptions.entry]
        return [*(each.copy for each in self.applied), *(entry for scan in self.scans for entry in scan.entries), *kept]

    def as_dict(self) -> dict[str, Any]:
        """The stage's ``scanners`` part of the record."""
        reports = [scan_report_block(kept) for kept in self.scans]
        return {
            "scanner_check_mappings": [each.as_dict() for each in self.applied],
            "scanner_requirements": [
                {"any_of": sorted(group), "source": self.requirement_sources.source_of(group)}
                for group in self.requirements
            ],
            "scanner_requirements_declared_in": self.requirement_sources.declared_in,
            "reports": reports,
            "scanner_pin_digest": scanner_pin_digest_of(reports),
            "redacted_plan": self.redacted_plan,
            "local_exceptions": (
                None if self.kept_exceptions is None else self.kept_exceptions.used.model_dump(mode="json")
            ),
        }


def members_of(requirements: ScannerRequirements) -> frozenset[str]:
    """Every scanner named in a group of ``requirements``."""
    return frozenset(tool for group in requirements for tool in group)


def _documents(assertions: Iterable[CompiledAssertion]) -> dict[str, TechnicalAssertion]:
    """The document of each assertion, by its digest. A rule written by hand has none."""
    return {
        assertion.document_digest: TechnicalAssertion.model_validate(
            parsed_document(assertion.declaration[1].decode("utf-8"))
        )
        for assertion in assertions
        if assertion.ast is not None
    }


def results_not_required(
    assertions: Iterable[CompiledAssertion],
    events: Iterable[dict[str, Any]],
    requirements: ScannerRequirements,
    scanners: ScannerEvidence | None,
) -> int:
    """How many checks only a scanner can decide were decided by none, where the run required no scanner sure to decide
    them. ``scanners`` is what the stage kept of its scanner reports, ``None`` when it was given and required none."""
    listed = list(events)
    if not any(event["evaluation"]["status_reason"] in NO_SCANNER_DECIDED_REASONS for event in listed):
        return 0
    return count_scanner_results_not_required(
        [AssuranceEvent.model_validate(event) for event in listed],
        documents=_documents(assertions),
        scanner_requirements=requirements,
        mappings=[] if scanners is None else [applied.mapping for applied in scanners.applied],
        scanners=None if scanners is None else Scanners.model_validate(scanners.as_dict()),
    )


def check_requirements_can_be_met(
    requirements: ScannerRequirements,
    assertions: Iterable[CompiledAssertion],
    project_mapping: ProjectScannerCheckMapping | None,
    served_mapping: ServedScannerCheckMapping | None,
) -> None:
    """Refuse a group of scanners the run requires that is mapped to no assertion of the run: it requires nothing,
    which is never what a project means. Warn about a group that can never give some assertion a pass.

    The groups are read against the mappings the stage applies: ``served_mapping`` alone in a run the server opened,
    otherwise the project's own mapping and the one Iltero ships.

    A group that names only scanners which report a resource only when it fails can never pass an assertion that only
    scanners decide. Such a check stays a gap. The stage still runs, and the record shows the gap, so the warning says
    why it will be there.
    """
    if not requirements:
        return
    groups = [ScannerRequirement.model_validate({"any_of": sorted(group)}) for group in requirements]
    # A rule written by hand declares no assertion document, and no scanner check mapping can name it.
    documents = list(_documents(assertions).values())
    mappings = [served_mapping.mapping] if served_mapping is not None else local_mappings(project_mapping)
    problems = scanner_requirement_problems(groups, documents, mappings)
    # The contract names a requirement by its place in the sorted list. A person knows it by its scanners.
    named = {f"scanner_requirements.{index}": scanner_group_words(group.any_of) for index, group in enumerate(groups)}
    empty = [where for where, what in problems if what == MAPS_NOTHING]
    if empty:
        raise UsageError(f"The run requires {named[empty[0]]}, but that requirement {MAPS_NOTHING}.")
    for where, what in problems:
        print_warning(f"The run requires {named[where]}, but that requirement {what}.")


def scanner_evidence(
    files: StageFiles,
    run: RunProvenance,
    *,
    scans: tuple[tuple[str, Path], ...],
    cli_scans: Callable[[], tuple[CliScan, ...]],
    requirements: ScannerRequirements,
    requirement_sources: RequirementSources,
    project_mapping: ProjectScannerCheckMapping | None,
    served_mapping: ServedScannerCheckMapping | None,
    exceptions: ExceptionMatcher | None,
    plan_of: Callable[[], ScannerPlan],
    redacted_plan: str,
    redaction: Redaction,
    assertions: Iterable[CompiledAssertion],
) -> ScannerEvidence | None:
    """Keep the scanner check mappings, the reports and their observations. None when the stage was given no report and
    requires no scanner.

    ``plan_of`` reads the kept plan. It is called only when there is a report to read against it. ``redacted_plan`` is
    where the record keeps that plan. ``cli_scans`` runs the pinned scanners the stage runs itself on the plan, after
    the scanner check mappings are kept.
    """
    if not scans and not requirements:
        return None
    assertions = list(assertions)
    plan = plan_of()
    applied = keep_scanner_check_mappings(files, project_mapping, served_mapping)
    stale = unmatched_project_mappings(applied, assertions, files.stage)
    if stale:
        print_warning(
            f"The project's own scanner check mapping names {', '.join(stale)}, but no assertion of this run matches "
            "them. Those entries decide nothing. Update them to name your assertions as they are now."
        )
    unbound = sorted(members_of(requirements) - mapped_tools(applied, files.stage))
    if unbound:
        one = len(unbound) == 1
        print_warning(
            f"The run requires {', '.join(engine_name(tool) for tool in unbound)}, but no scanner check mapping this "
            f"stage applies names a check of {'it' if one else 'them'}. A missing report leaves no gap. Map the "
            f"checks, or stop requiring the {'scanner' if one else 'scanners'}."
        )
    # The exceptions file is kept only beside scanner evidence: only a scanner's result can rest on one.
    kept = None if exceptions is None else keep_exceptions(files, exceptions.exceptions)
    scans_kept = keep_scans(files, scans, cli_scans(), plan, redaction)
    return ScannerEvidence(
        run, files.stage, applied, scans_kept, plan, redacted_plan, requirements, requirement_sources, exceptions, kept
    )
