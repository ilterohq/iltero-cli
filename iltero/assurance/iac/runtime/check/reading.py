"""Keep the reading a runtime check was given: the scanner report of the deployed resources, or the empty reading.

The pipeline runs the scanner and gives the CLI its report. The CLI checks that file, cuts it down to the fields the
contract reads, and redacts it. Only the redacted copy is kept or reported. Everything the check says afterwards comes
from that copy: the observations, the time of the reading, the accounts and regions it covers and the resources it
names. The report as the pipeline gave it is never written or reported.

When the scanner wrote no report, the pipeline says so, and the CLI keeps the empty reading instead: an empty list, as
a document the CLI made itself. No file of the pipeline stands behind it, so its register line names no source.

Every refusal happens before the first file is written, so a refused reading leaves nothing behind.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from iltero_schemas.canonical import CanonicalizationError, canonical_bytes, digest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.change_type import IAC_RUNTIME_CHECK_ACTIVITY
from iltero_schemas.models.common.fields import (
    NANOSECONDS_PER_SECOND,
    RUNNER_CLOCK_ALLOWANCE_SECONDS,
    nanoseconds_between,
)
from iltero_schemas.models.common.redaction import redacted_value_counts
from iltero_schemas.models.common.scanners import PIPELINE
from iltero_schemas.models.common.sent_documents import SentDocumentLimits, within_json_shape
from iltero_schemas.models.iac.scanner_check_mapping import checks_to_run
from iltero_schemas.models.iac.scanner_reports.common import Source
from iltero_schemas.models.iac.scanner_reports.prowler_reading import ProwlerReading
from iltero_schemas.models.iac.scanner_reports.readers import TOOL_READINGS
from iltero_schemas.models.iac.sent_document_limits import sent_document_limits
from iltero_schemas.models.providers.aws import AwsAccountsRead

from iltero.assurance.artifacts.writer import keep_redacted, keep_redacted_without_source, redact_document
from iltero.assurance.car.build import EvidenceEntry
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
from iltero.assurance.run.stage import StageFiles
from iltero.core.exceptions import EvaluatorError, InvalidInputError, contract_problems
from iltero.core.fs import atomic_write_private, ensure_output_dir

# What the redaction report calls a runtime check's input.
READING_SUBJECT = "deployed_resources"
_EMPTY_READING_NAME = "the empty reading"
# What the register line names as the file of a report from which redaction hid a value.
HIDDEN_FILE_NAME = "scanner-report.json"


@dataclass(frozen=True)
class KeptReading:
    """The reading a runtime check keeps, as it was kept: redacted. Nothing here comes from the raw report."""

    tool: str
    # The register line of the kept report, or of the empty reading. Its digest names the reading.
    report: EvidenceEntry
    # What redaction did to the report, as the stage's record states it.
    redaction: dict[str, Any]
    # The kept report as a document. An empty list for the empty reading.
    kept_report: object
    # The kept report with the observations read from it and their file. ``None`` for the empty reading.
    scan: KeptScan | None
    # The scanner check mappings the stage applied, and the copy it kept of each.
    mappings: tuple[AppliedMapping, ...]
    # What the contract reads from the kept report: when it was read, the accounts and regions its findings of mapped
    # checks name, and the resources they are about, with the cloud provider. ``None`` for the empty reading.
    contract_reading: ProwlerReading | None

    @property
    def read_at(self) -> str | None:
        """When the kept report says the scanner read the resources. ``None`` for the empty reading."""
        return None if self.contract_reading is None else self.contract_reading.read_at

    @property
    def reading_covers(self) -> tuple[AwsAccountsRead, ...]:
        """The accounts and regions the findings of mapped checks name. Empty when they name none, and also when
        redaction hid the account or the region of every such finding."""
        covers = None if self.contract_reading is None else self.contract_reading.covers
        return (covers,) if covers is not None and (covers.accounts or covers.regions) else ()

    @property
    def resource_arns(self) -> tuple[str, ...]:
        """The resources those findings are about, sorted, each named once. Empty when they name none, and also when
        redaction hid the name or the place of every such resource."""
        return () if self.contract_reading is None else tuple(self.contract_reading.resource_arns)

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


def keep_reading(
    files: StageFiles,
    *,
    tool: str,
    report: Path | None,
    project_mapping: ProjectScannerCheckMapping | None,
    redaction: Redaction,
) -> KeptReading:
    """Keep the reading of ``tool``, a scanner of the deployed resources, and the scanner check mappings it is read
    against.

    ``report`` is the file the scanner wrote, or ``None`` when the pipeline says it wrote none. The stage keeps its
    files in its own folder under the unit's. A report the CLI cannot read, a report or observations over the
    contract's limits, and a report dated more than the runner's clock allowance after the stage observed are refused
    with ``InvalidInputError``. A refusal writes nothing.

    A report of a scanner version the mappings do not allow is kept, with its version. It decides nothing: the
    contract gives every evaluation about it the reason ``scanner_version_not_allowed``.
    """
    if files.stage is not Stage.RUNTIME:
        raise EvaluatorError(f"A runtime check keeps its reading at the runtime stage, not at {files.stage.value}.")
    reader = reader_at(tool, Stage.RUNTIME, named_by="--scanner")
    try:
        mapped = checks_to_run(local_mappings(project_mapping), reader.tool, Stage.RUNTIME)
    except ValueError as exc:
        raise InvalidInputError(
            f"No scanner check mapping names a check of {reader.tool} at the runtime stage."
        ) from exc
    if report is None:
        return _empty_reading(files, reader.tool, project_mapping, redaction)
    loaded = reader.load(report, mapped)
    redacted = redact_document(
        loaded.document,
        marks=(),
        anchors=report_anchors(loaded.document),
        known_sensitive=redaction.known_sensitive,
        names=(),
        policy=redaction.policy,
        subject=READING_SUBJECT,
        what=str(report),
    )
    limits = sent_document_limits(IAC_RUNTIME_CHECK_ACTIVITY, Stage.RUNTIME).documents
    kept_bytes = _canonical(redacted.tree, report)
    _refuse_over(limits["scanner_report"], kept_bytes, report, "the kept report")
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
            f"{report}: The {reader.tool} report cannot be read: {contract_problems(exc).rstrip('.')}."
        ) from exc
    _refuse_a_late_reading(reading, files.observed_at, report)
    observations_bytes = _canonical(observations.model_dump(mode="json", by_alias=True), report)
    _refuse_over(limits["scanner_observations"], observations_bytes, report, "the observations read from it")
    # Every check is done. From here the reading is written.
    redacted_values = redacted_value_counts(kept)
    # The name of the file the pipeline gave may hold what redaction hid, such as an account number. When redaction
    # hid anything, the register line names a fixed name in its place.
    named = Path(HIDDEN_FILE_NAME) if sum(redacted_values.values()) > 0 else report
    ref = keep_redacted(
        redacted,
        source=named,
        source_digest=redaction.digests.given_file(loaded.source_digest),
        collector=reader.tool,
        out_dir=files.layout.unit_dir,
        directory=Stage.RUNTIME.value,
    )
    report_entry = files.artifact_entry(ref)
    observations_file = ensure_output_dir(files.layout.stage_dir(Stage.RUNTIME)) / OBSERVATIONS_FILE.format(
        tool=reader.tool
    )
    atomic_write_private(observations_file, observations_bytes, durable=True)
    return KeptReading(
        tool=reader.tool,
        report=report_entry,
        redaction=ref.redaction,
        kept_report=kept,
        scan=KeptScan(
            observations=observations,
            observations_path=files.layout.relative(observations_file),
            report=report_entry,
            observations_entry=observations_entry(files, observations_file, ref, redaction.policy),
            redacted_values=redacted_values,
            ran=None,
        ),
        mappings=keep_scanner_check_mappings(files, project_mapping, None),
        contract_reading=reading,
    )


def _empty_reading(
    files: StageFiles, tool: str, project_mapping: ProjectScannerCheckMapping | None, redaction: Redaction
) -> KeptReading:
    """Keep the empty list as the reading, as a document the CLI made. It names no source."""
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
    ref = keep_redacted_without_source(
        redacted,
        what=_EMPTY_READING_NAME,
        collector=tool,
        out_dir=files.layout.unit_dir,
        directory=Stage.RUNTIME.value,
    )
    return KeptReading(
        tool=tool,
        report=files.artifact_entry(ref),
        redaction=ref.redaction,
        kept_report=redacted.tree,
        scan=None,
        mappings=keep_scanner_check_mappings(files, project_mapping, None),
        contract_reading=None,
    )


def _reading_of(tool: str) -> Callable[[object, list[str]], ProwlerReading]:
    """The contract's way of reading what ``tool``'s report covered."""
    try:
        return TOOL_READINGS[tool]
    except KeyError:
        raise EvaluatorError(
            f"The installed iltero-schemas package defines no way to read what a {tool} report covered."
        ) from None


def _canonical(document: Any, report: Path) -> bytes:
    try:
        return canonical_bytes(document)
    except CanonicalizationError as exc:
        raise InvalidInputError(f"{report}: A value has no canonical form ({type(exc).__name__}).") from exc


def _refuse_over(limits: SentDocumentLimits, data: bytes, report: Path, what: str) -> None:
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


def _refuse_a_late_reading(reading: ProwlerReading, observed_at: str, report: Path) -> None:
    """Refuse a report dated later than the stage observed, beyond the allowance for the runner's clock."""
    if reading.read_at is None:
        return
    if nanoseconds_between(observed_at, reading.read_at) > RUNNER_CLOCK_ALLOWANCE_SECONDS * NANOSECONDS_PER_SECOND:
        raise InvalidInputError(
            f"{report}: The report is dated more than {RUNNER_CLOCK_ALLOWANCE_SECONDS} seconds after the check. "
            "Check the clock of the machine that ran the scanner."
        )
