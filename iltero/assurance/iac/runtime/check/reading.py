"""Keep the reading a runtime check was given: the scanner report of the deployed resources, or the empty reading.

The pipeline runs the scanner and gives the CLI its report. The CLI checks that file, cuts it down to the fields the
contract reads, and redacts it. Only the redacted copy is kept or reported. Everything the check says afterwards comes
from that copy: the observations, the time of the reading, the accounts and regions it covers and the resources it
names. The report as the pipeline gave it is never written or reported.

When the scanner wrote no report, the pipeline says so, and the CLI keeps the empty reading instead: an empty list, as
a document the CLI made itself. No file of the pipeline stands behind it, so its register line names no source.

Keeping a reading takes two steps. The first checks and redacts the report and writes nothing. The second writes
what the first found. Every refusal of the report itself happens in the first step, so a refused report leaves nothing
behind. A run the server opened also refuses a reading of an account the server does not expect, and a reading whose
time does not fit the run's token (``refusals``). It does so before it writes any record.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from iltero_schemas.canonical import CanonicalizationError, canonical_bytes, digest, now_rfc3339_milliseconds
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.change_type import IAC_RUNTIME_CHECK_ACTIVITY
from iltero_schemas.models.common.cloud_accounts import AccountsRead
from iltero_schemas.models.common.fields import (
    NANOSECONDS_PER_SECOND,
    RUNNER_CLOCK_ALLOWANCE_SECONDS,
    nanoseconds_between,
)
from iltero_schemas.models.common.redaction import redacted_value_counts
from iltero_schemas.models.common.scanners import PIPELINE
from iltero_schemas.models.common.sent_documents import SentDocumentLimits, within_json_shape
from iltero_schemas.models.iac.scanner_check_mapping import checks_to_run
from iltero_schemas.models.iac.scanner_observations import ScannerObservations
from iltero_schemas.models.iac.scanner_reports.common import Source
from iltero_schemas.models.iac.sent_document_limits import sent_document_limits
from iltero_schemas.redaction.common.apply import Redacted
from iltero_schemas.statement.runtime_differences import RUNTIME_SCAN_ALLOWANCE_SECONDS

from iltero.assurance.artifacts.writer import keep_redacted, keep_redacted_without_source, redact_document
from iltero.assurance.car.build import EvidenceEntry
from iltero.assurance.file_names import recorded_file_name
from iltero.assurance.iac.run.kept_scans import (
    OBSERVATIONS_FILE,
    UNREADABLE,
    KeptScan,
    Redaction,
    observations_entry,
    report_anchors,
)
from iltero.assurance.iac.run.scanner_check_mappings import (
    AppliedMapping,
    ProjectScannerCheckMapping,
    keep_scanner_check_mappings,
    local_mappings,
)
from iltero.assurance.iac.run.scanners import reader_at
from iltero.assurance.iac.runtime.deployed_reading import DeployedReading, deployed_reading_reader, resource_names
from iltero.assurance.run.explain import plural
from iltero.assurance.run.origin import ServedScannerCheckMapping
from iltero.assurance.run.stage import StageFiles
from iltero.core.exceptions import EvaluatorError, InvalidInputError, contract_problems
from iltero.core.fs import atomic_write_private, ensure_output_dir

# What the redaction report calls a runtime check's input.
READING_SUBJECT = "deployed_resources"
_EMPTY_READING_NAME = "the empty reading"
# What the register line names as the file of a report from which redaction hid a value.
HIDDEN_FILE_NAME = "scanner-report.json"
# How a runtime check of a run the server opened names the report file in a message. The file's own name may hold an
# account number, so it is never printed.
GIVEN_REPORT = "The file given with --scanner-report"
_SECONDS_PER_HOUR = 3600
_SECONDS_PER_MINUTE = 60


@dataclass(frozen=True)
class KeptReading:
    """The reading a runtime check keeps, as it was kept: redacted. Nothing here comes from the raw report."""

    tool: str
    # The register line of the kept report, or of the empty reading. Its digest names the reading.
    report: EvidenceEntry
    # What redaction did to the report, as the stage's record states it.
    redaction: dict[str, Any]
    # The kept report as a document. An empty list for the empty reading.
    kept_report: object = field(repr=False)
    # The kept report with the observations read from it and their file. ``None`` for the empty reading.
    scan: KeptScan | None = field(repr=False)
    # The scanner check mappings the stage applied, and the copy it kept of each.
    mappings: tuple[AppliedMapping, ...]
    # What the contract reads from the kept report: when it was read, the accounts and regions its findings of mapped
    # checks name, and the resources they are about, with the cloud provider. ``None`` for the empty reading.
    contract_reading: DeployedReading | None = field(repr=False)

    @property
    def read_at(self) -> str | None:
        """When the kept report says the scanner read the resources. ``None`` for the empty reading."""
        return None if self.contract_reading is None else self.contract_reading.read_at

    @property
    def reading_covers(self) -> tuple[AccountsRead, ...]:
        """The accounts and regions the findings of mapped checks name. Empty when they name none, and also when
        redaction hid the account or the region of every such finding."""
        return covered_by(self.contract_reading)

    @property
    def resource_names(self) -> tuple[str, ...]:
        """The resources those findings are about, sorted, each named once. Empty when they name none, and also when
        redaction hid the name or the place of every such resource."""
        return resource_names(self.contract_reading)

    @property
    def report_digest(self) -> str:
        """The digest that names the reading."""
        return self.report.digest

    @property
    def is_empty(self) -> bool:
        """Whether the pipeline said the scanner wrote no report."""
        return self.scan is None

    @property
    def tool_version(self) -> str | None:
        """The version of the scanner the kept report names. ``None`` for the empty reading."""
        return None if self.scan is None else self.scan.observations.tool_version


def covered_by(reading: DeployedReading | None) -> tuple[AccountsRead, ...]:
    """The accounts and regions a reading covers. Empty when it names none, and for the empty reading."""
    covers = None if reading is None else reading.covers
    return (covers,) if covers is not None and (covers.accounts or covers.regions) else ()


@dataclass(frozen=True)
class CheckedReportFile:
    """What the check of the pipeline's report file found. Nothing of it is written yet."""

    path: Path
    # The digest of the file as the pipeline gave it.
    source_digest: str
    observations: ScannerObservations = field(repr=False)
    observations_bytes: bytes = field(repr=False)
    contract_reading: DeployedReading = field(repr=False)


@dataclass(frozen=True)
class CheckedReading:
    """A reading that passed every check and is redacted, with what writing it needs. Nothing of it is written yet."""

    tool: str
    redacted: Redacted = field(repr=False)
    # The redacted report as a document. An empty list for the empty reading.
    kept_report: object = field(repr=False)
    # ``None`` for the empty reading.
    report_file: CheckedReportFile | None = field(repr=False)
    project_mapping: ProjectScannerCheckMapping | None
    redaction: Redaction
    # The mapping the server served, in a run the server opened. ``None`` in a local run.
    served_mapping: ServedScannerCheckMapping | None


def check_report_file(tool: str, report: Path | None) -> None:
    """Refuse a scanner that reads no deployed resources, and a report file the CLI cannot use.

    A command calls it before it asks the server for anything. It checks what needs nothing from the server: the
    file's name and size, that it is strict JSON, its shape, and its age by this machine's clock. ``report`` is
    ``None`` when the scanner wrote none.
    """
    reader = reader_at(tool, Stage.RUNTIME, named_by="--scanner")
    if report is None:
        return
    recorded_file_name(report, "--scanner-report", named=GIVEN_REPORT)
    loaded = reader.load(report, [], named=GIVEN_REPORT)
    try:
        read_at = _reading_of(reader.tool)(loaded.document, []).read_at
    except UNREADABLE as exc:
        raise InvalidInputError(
            f"{GIVEN_REPORT}: The {reader.tool} report cannot be read: {contract_problems(exc).rstrip('.')}."
        ) from exc
    _refuse_a_report_outside_the_time(read_at, now_rfc3339_milliseconds())


def _refuse_a_report_outside_the_time(read_at: str | None, now: str) -> None:
    """Refuse a report made too long ago, or dated too far ahead, by this machine's clock.

    The server's time is compared again after it answers. This refusal comes first, so that nothing is asked of it.
    """
    if read_at is None:
        return
    age = nanoseconds_between(read_at, now)
    allowed = RUNNER_CLOCK_ALLOWANCE_SECONDS * NANOSECONDS_PER_SECOND
    minutes = plural(RUNNER_CLOCK_ALLOWANCE_SECONDS // _SECONDS_PER_MINUTE, "minute", "minutes")
    if age > RUNTIME_SCAN_ALLOWANCE_SECONDS * NANOSECONDS_PER_SECOND + allowed:
        hours = plural(RUNTIME_SCAN_ALLOWANCE_SECONDS // _SECONDS_PER_HOUR, "hour", "hours")
        raise InvalidInputError(
            f"{GIVEN_REPORT}: By this machine's clock, the report was made more than {hours} and {minutes} ago. Scan "
            "again, or correct the clock of this machine."
        )
    if -age > allowed:
        raise InvalidInputError(
            f"{GIVEN_REPORT}: By this machine's clock, the report is dated more than {minutes} in the future. Scan "
            "again, or correct the clock of this machine."
        )


def keep_reading(
    files: StageFiles,
    *,
    tool: str,
    report: Path | None,
    project_mapping: ProjectScannerCheckMapping | None,
    redaction: Redaction,
) -> KeptReading:
    """Keep the reading of ``tool``, a scanner of the deployed resources, and the scanner check mappings it is read
    against. It checks the reading, then writes it.
    """
    checked = check_reading(
        files, tool=tool, report=report, project_mapping=project_mapping, redaction=redaction, served_mapping=None
    )
    return write_reading(files, checked)


def check_reading(
    files: StageFiles,
    *,
    tool: str,
    report: Path | None,
    project_mapping: ProjectScannerCheckMapping | None,
    redaction: Redaction,
    served_mapping: ServedScannerCheckMapping | None,
    report_label: str | None = None,
) -> CheckedReading:
    """Check and redact the reading of ``tool``, and write nothing.

    ``served_mapping`` is the mapping the server served. The reading is then read against it alone.
    ``report`` is the file the scanner wrote, or ``None`` when the pipeline says it wrote none. A report the CLI cannot
    read, a report or observations over the contract's limits, and a report dated more than the runner's clock
    allowance after the stage observed are refused with ``InvalidInputError``. A refusal names the file as
    ``report_label``, or by its path when that is ``None``.
    """
    _refuse_another_stage(files)
    reader = reader_at(tool, Stage.RUNTIME, named_by="--scanner")
    try:
        mappings = local_mappings(project_mapping) if served_mapping is None else [served_mapping.mapping]
        mapped = checks_to_run(mappings, reader.tool, Stage.RUNTIME)
    except ValueError as exc:
        if served_mapping is not None:
            raise InvalidInputError(
                f"The scanner check mapping the server served names no check of {reader.tool} at the runtime stage. "
                "Report it to whoever runs the server."
            ) from exc
        raise InvalidInputError(
            f"No scanner check mapping names a check of {reader.tool} at the runtime stage."
        ) from exc
    if report is None:
        redacted = redact_document(
            [],
            marks=(),
            anchors=((),),
            known_sensitive=redaction.known_sensitive,
            names=(),
            policy=redaction.policy,
            subject=READING_SUBJECT,
            what=_EMPTY_READING_NAME,
        )
        return CheckedReading(reader.tool, redacted, redacted.tree, None, project_mapping, redaction, served_mapping)
    label = report_label or str(report)
    loaded = reader.load(report, mapped, named=report_label)
    redacted = redact_document(
        loaded.document,
        marks=(),
        anchors=report_anchors(loaded.document),
        known_sensitive=redaction.known_sensitive,
        names=(),
        policy=redaction.policy,
        subject=READING_SUBJECT,
        what=label,
    )
    limits = sent_document_limits(IAC_RUNTIME_CHECK_ACTIVITY, Stage.RUNTIME).documents
    kept_bytes = _canonical(redacted.tree, label)
    _refuse_over(limits["scanner_report"], kept_bytes, label, "the kept report")
    # Everything below is read from the kept copy, never from the report as the pipeline gave it.
    kept = json.loads(kept_bytes)
    source = Source(
        report_digest=digest(kept_bytes),
        kept_plan_digest=None,
        rules_digest=None,
        configuration_digest=None,
        ran_by=PIPELINE,
        input_kind=None,
    )
    try:
        observations = reader.read(kept, mapped, source)
        reading = _reading_of(reader.tool)(kept, mapped)
    except UNREADABLE as exc:
        raise InvalidInputError(
            f"{label}: The {reader.tool} report cannot be read: {contract_problems(exc).rstrip('.')}."
        ) from exc
    _refuse_a_late_reading(reading, files.observed_at, label)
    observations_bytes = _canonical(observations.model_dump(mode="json", by_alias=True), label)
    _refuse_over(limits["scanner_observations"], observations_bytes, label, "the observations read from it")
    checked_file = CheckedReportFile(report, loaded.source_digest, observations, observations_bytes, reading)
    return CheckedReading(reader.tool, redacted, kept, checked_file, project_mapping, redaction, served_mapping)


def write_reading(files: StageFiles, checked: CheckedReading) -> KeptReading:
    """Write a checked reading in the stage's own folder under the unit's, with the scanner check mappings applied.

    A report of a scanner version the mappings do not allow is kept, with its version. It decides nothing: the
    contract gives every evaluation about it the reason ``scanner_version_not_allowed``.
    """
    _refuse_another_stage(files)
    given = checked.report_file
    if given is None:
        return _write_empty_reading(files, checked)
    redacted_values = redacted_value_counts(checked.kept_report)
    # The name of the file the pipeline gave may hold what redaction hid, such as an account number. When redaction
    # hid anything, the register line names a fixed name in its place.
    named = Path(HIDDEN_FILE_NAME) if sum(redacted_values.values()) > 0 else given.path
    ref = keep_redacted(
        checked.redacted,
        source=named,
        source_digest=checked.redaction.digests.given_file(given.source_digest),
        collector=checked.tool,
        out_dir=files.layout.unit_dir,
        directory=Stage.RUNTIME.value,
    )
    report_entry = files.artifact_entry(ref)
    observations_file = ensure_output_dir(files.layout.stage_dir(Stage.RUNTIME)) / OBSERVATIONS_FILE.format(
        tool=checked.tool
    )
    atomic_write_private(observations_file, given.observations_bytes, durable=True)
    return KeptReading(
        tool=checked.tool,
        report=report_entry,
        redaction=ref.redaction,
        kept_report=checked.kept_report,
        scan=KeptScan(
            observations=given.observations,
            observations_path=files.layout.relative(observations_file),
            report=report_entry,
            observations_entry=observations_entry(files, observations_file, ref, checked.redaction.policy),
            redacted_values=redacted_values,
            ran=None,
        ),
        mappings=keep_scanner_check_mappings(files, checked.project_mapping, checked.served_mapping),
        contract_reading=given.contract_reading,
    )


def _write_empty_reading(files: StageFiles, checked: CheckedReading) -> KeptReading:
    """Keep the empty list as the reading, as a document the CLI made. It names no source."""
    ref = keep_redacted_without_source(
        checked.redacted,
        what=_EMPTY_READING_NAME,
        collector=checked.tool,
        out_dir=files.layout.unit_dir,
        directory=Stage.RUNTIME.value,
    )
    return KeptReading(
        tool=checked.tool,
        report=files.artifact_entry(ref),
        redaction=ref.redaction,
        kept_report=checked.kept_report,
        scan=None,
        mappings=keep_scanner_check_mappings(files, checked.project_mapping, checked.served_mapping),
        contract_reading=None,
    )


def _refuse_another_stage(files: StageFiles) -> None:
    if files.stage is not Stage.RUNTIME:
        raise EvaluatorError(f"A runtime check keeps its reading at the runtime stage, not at {files.stage.value}.")


def _reading_of(tool: str) -> Callable[[object, list[str]], DeployedReading]:
    """The contract's way of reading what ``tool``'s report covered."""
    read = deployed_reading_reader(tool)
    if read is None:
        raise EvaluatorError(
            f"The installed iltero-schemas package defines no way to read what a {tool} report covered."
        )
    return read


def _canonical(document: Any, report: str) -> bytes:
    try:
        return canonical_bytes(document)
    except CanonicalizationError as exc:
        raise InvalidInputError(f"{report}: A value has no canonical form ({type(exc).__name__}).") from exc


def _refuse_over(limits: SentDocumentLimits, data: bytes, report: str, what: str) -> None:
    """Refuse ``data`` when it is over the byte or the value limit the contract sets for the file a stage keeps."""
    if len(data) > limits.max_bytes:
        raise InvalidInputError(
            f"{report}: The size of {what} is over the limit of {limits.max_bytes} bytes a record may keep."
        )
    if not within_json_shape(data, limits.max_values):
        raise InvalidInputError(
            f"{report}: The content of {what} has more than {limits.max_values} values, or nests deeper than a record "
            "may keep."
        )


def _refuse_a_late_reading(reading: DeployedReading, observed_at: str, report: str) -> None:
    """Refuse a report dated later than the stage observed, beyond the allowance for the runner's clock."""
    if reading.read_at is None:
        return
    if nanoseconds_between(observed_at, reading.read_at) > RUNNER_CLOCK_ALLOWANCE_SECONDS * NANOSECONDS_PER_SECOND:
        raise InvalidInputError(
            f"{report}: The report is dated more than {RUNNER_CLOCK_ALLOWANCE_SECONDS} seconds after the check. "
            "Check the clock of the machine that ran the scanner."
        )
