"""The runtime stage of a run the server opened: decide each check for each deployed resource of each unit.

The pipeline ran the scanner once and gave its report. The server gave the run one applied identities document for each
unit that has one, and a run token for each unit. The stage keeps the reading redacted and ties each resource of the
reading to the unit it belongs to. It writes one record for each unit.

The stage works in two phases. The first uses what the first run token fixed: it checks the reading, keeps every unit's
files, assembles every unit's record and checks it. So when one unit's record is wrong, no unit's record is written. The
second takes one unit at a time, with the unit's own run token, which the command asks for just before it uploads the
record. It gives the record that token's time as its reference time and writes it. A token can be renewed before the
upload, so a unit can be written again with the new token. A failure leaves the records of the units already written
complete. ``run.json`` lists those units under ``units``, every unit of the run under ``units_due``, and the run's exit
code under ``exit_codes``, from the first unit on.

A refusal can leave kept files behind, and no record names them.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterator, Mapping
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from typing import Any

from iltero_schemas.canonical import now_rfc3339_milliseconds
from iltero_schemas.models.iac.identity_resolution import identity_key, read_identity_named

from iltero.assurance.iac.run.kept_scans import Redaction
from iltero.assurance.iac.runtime.check.reading import GIVEN_REPORT, check_reading, covered_by
from iltero.assurance.iac.runtime.check.record import (
    ACTIVITY,
    RUNTIME_SCOPE,
    STAGE,
    keep_runtime_record,
    refuse_a_folder_in_use,
    with_reference_time,
)
from iltero.assurance.iac.runtime.check.refusals import (
    refuse_a_reading_outside_its_time,
    refuse_accounts_not_expected,
)
from iltero.assurance.iac.runtime.check.resolution import index_documents, resolve_reading
from iltero.assurance.iac.runtime.check.run_result import RunResult, fold_unit_results, reasons_of
from iltero.assurance.iac.runtime.check.tracked_events import TRACKED_FEWER
from iltero.assurance.iac.runtime.check.tracked_inputs import SharedReading, TrackedCheckInputs
from iltero.assurance.iac.runtime.check.tracked_unit import PreparedUnit, defect, prepare_unit
from iltero.assurance.iac.runtime.deployed_reading import resource_names
from iltero.assurance.iac.runtime.unmatched import failed_results
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.origin import RulePaths, RunTerms, ServedRun
from iltero.assurance.run.record import open_run
from iltero.assurance.run.result import NOTHING_TO_CHECK
from iltero.assurance.run.stage import AssureOutcome, StageFiles, finish, stage_reference_time
from iltero.core.exceptions import EvaluatorError, IntegrityError
from iltero.core.fs import ensure_output_dir, exclusive

# The server's value for knowing the current units from the applied identities documents it holds, and nothing else.
_APPLIED_DOCUMENTS_ONLY = "applied_documents_only"
_REPORT_IT = "Report it to whoever runs the server."


@dataclass(frozen=True)
class UnitTerms:
    """A unit with what the server fixed in the answer that gave the unit's own run token."""

    unit: str
    terms: RunTerms


class PreparedRuntimeCheck:
    """Every unit's record of a run, assembled and checked, and the run's result. No record is written yet."""

    def __init__(self, shared: SharedReading, prepared: Mapping[str, PreparedUnit], result: RunResult) -> None:
        self._shared = shared
        self._prepared = dict(prepared)
        self._written: set[str] = set()
        self._write_failed: set[str] = set()
        self._open = True
        # The result of the run, known before any record is written.
        self.result = result

    @property
    def units(self) -> tuple[str, ...]:
        """The units that have no record yet, in the order to write them."""
        return tuple(unit for unit in self._prepared if unit not in self._written)

    @property
    def read_at(self) -> str | None:
        """When the report says the scanner read the resources, or ``None`` for the empty reading."""
        return self._shared.read_at

    @property
    def checks_required(self) -> int:
        """How many checks the run requires."""
        return int(self._coverages()[0]["assertions_required"]["value"])

    @property
    def checks_applied(self) -> int:
        """How many of the required checks selected at least one resource of at least one unit."""
        return len(
            {stem for each in self._coverages() for stem, found in each["subjects_per_assertion"].items() if found}
        )

    def _coverages(self) -> list[dict[str, Any]]:
        return [each.car["stages"][STAGE.value]["coverage"] for each in self._prepared.values()]

    @property
    def units_not_tried(self) -> tuple[str, ...]:
        """The units that have no record and whose record the caller has not tried to write."""
        return tuple(unit for unit in self.units if unit not in self._write_failed)

    def write(self, given: UnitTerms) -> AssureOutcome:
        """Write the unit's record and summary with the terms of its own run token.

        The record takes that token's time as its reference time, because the unit's record is uploaded with that
        token. A unit can be written again while the context that prepared the check is open, when its token is renewed.
        """
        if not self._open or given.unit not in self._prepared:
            raise ValueError(f"no record of unit {given.unit!r} can be written")
        try:
            return self._write(given)
        except BaseException:
            self._write_failed.add(given.unit)
            raise

    def _write(self, given: UnitTerms) -> AssureOutcome:
        prepared = self._prepared[given.unit]
        first, served = _served(self._shared.inputs.terms), _served(given.terms)
        if _of_the_run(served) != _of_the_run(first):
            raise IntegrityError(
                f"The run tokens of the units do not all belong to the same run, commit and environment. {_REPORT_IT}"
            )
        refuse_a_reading_outside_its_time(self._shared.read_at, served.server_time)
        written, stage_record = _keep_record(self._shared, prepared, given.terms, self.result)
        # The record is on disk from here, whatever happens to its summary.
        self._written.add(given.unit)
        return _summarise(prepared, given.terms, self.result, written, stage_record)

    def close(self) -> None:
        """Refuse any further writing. The locks of the folder are released after this."""
        self._open = False


@contextmanager
def prepared_runtime_check(inputs: TrackedCheckInputs) -> Iterator[PreparedRuntimeCheck]:
    """The first phase of the check: keep every unit's files and assemble and check every unit's record.

    The folder is locked for as long as the context is open. The caller writes each unit's record in it. Leaving the
    context without an error while the caller never tried to write a unit's record is a defect of the caller, and is
    refused. A unit whose write failed is the caller's to report.
    """
    # A wrong ``--environment`` or commit is refused before the stage writes anything.
    inputs.terms.environment(inputs.environment, inputs.source, None)
    inputs.terms.check_source(inputs.source)
    _refuse_units_that_disagree(inputs)
    units = sorted(inputs.units)
    layouts = [OutLayout(inputs.out_dir, unit) for unit in units]
    for layout in layouts:
        refuse_a_folder_in_use(layout)
    for layout in layouts:
        ensure_output_dir(layout.unit_dir)
    with ExitStack() as locks:
        locks.enter_context(exclusive(layouts[0].run_file))
        for layout in layouts:
            locks.enter_context(exclusive(layout.car_file))
        # Another check may have finished between the first look and the locks.
        for layout in layouts:
            refuse_a_folder_in_use(layout)
        shared = _read_the_run(inputs, layouts[0])
        prepared = {unit: prepare_unit(shared, unit, layout) for unit, layout in zip(units, layouts, strict=True)}
        check = PreparedRuntimeCheck(shared, prepared, _result_of(shared, prepared))
        try:
            yield check
            if check.units_not_tried:
                raise EvaluatorError(
                    f"The check ended before it wrote the record of these units: {', '.join(check.units_not_tried)}. "
                    "This is a defect of the CLI. Report it."
                )
        finally:
            check.close()


def _served(terms: RunTerms) -> ServedRun:
    if terms.served is None:
        raise EvaluatorError("A runtime check of a run the server opened was given the terms of a local run.")
    return terms.served


def _of_the_run(served: ServedRun) -> tuple[Any, ...]:
    """What every run token of one run says alike."""
    return served.issued_id, served.commit, served.environment, served.expected_stages, served.advisory


def _refuse_units_that_disagree(inputs: TrackedCheckInputs) -> None:
    """Refuse units that do not cover every unit the server named, each once."""
    names = inputs.units
    documented = [entry.unit for entry in inputs.applied_identities]
    without = set(inputs.units_without_applied_identities)
    if not names or len(set(names)) != len(names) or len(set(documented)) != len(documented):
        raise IntegrityError(f"The server named no unit, or named one unit more than once. {_REPORT_IT}")
    if not set(documented) | without <= set(names) or without & set(documented):
        raise IntegrityError(
            f"The units of the run do not agree with the applied identities the server served. {_REPORT_IT}"
        )


def _read_the_run(inputs: TrackedCheckInputs, layout: OutLayout) -> SharedReading:
    """Check the reading and everything that could refuse it, and resolve its resources. No record is written."""
    observed_at = now_rfc3339_milliseconds()
    compiled = inputs.rules.rules(ACTIVITY, STAGE, None, RulePaths([], []), inputs.scratch).compiled
    checked = check_reading(
        StageFiles(layout, STAGE, observed_at),
        tool=inputs.scanner,
        report=inputs.report,
        report_label=GIVEN_REPORT,
        project_mapping=None,
        redaction=Redaction(inputs.policy, (), inputs.terms.digests),
        served_mapping=inputs.scanner_check_mapping,
    )
    contract = None if checked.report_file is None else checked.report_file.contract_reading
    refuse_accounts_not_expected(inputs.expected_cloud_accounts, covered_by(contract))
    read_at = None if contract is None else contract.read_at
    refuse_a_reading_outside_its_time(read_at, _served(inputs.terms).server_time)
    index = index_documents(inputs.applied_identities, inputs.documents)
    provider = "" if contract is None else contract.covers.provider
    names = list(resource_names(contract))
    resolved = resolve_reading(provider, names, read_at, index)
    named = {identity_key(read_identity_named(provider, name)) for name in names}
    return SharedReading(inputs, observed_at, compiled, checked, index, resolved, named, read_at)


def _result_of(shared: SharedReading, prepared: Mapping[str, PreparedUnit]) -> RunResult:
    """The result of the run, from every unit's result and the reading."""
    reading = shared.checked.report_file
    observations = [] if reading is None else [reading.observations]
    failed = {resource for _, resource in failed_results(observations)}
    unresolved = shared.resolved.unresolved
    return fold_unit_results(
        [each.result for each in prepared.values()],
        reading_is_empty=reading is None,
        reading_names_no_account=reading is not None
        and not any(covers.accounts for covers in covered_by(reading.contract_reading)),
        applied_documents_only=shared.inputs.current_units_known_from == _APPLIED_DOCUMENTS_ONLY,
        unresolved_by_reason=Counter(each.resolution.reason for each in unresolved),
        unresolved_failed=sum(1 for each in unresolved if each.identity.value in failed),
        unknown_opening_unit=shared.inputs.unknown_opening_unit,
    )


def _keep_record(
    shared: SharedReading, prepared: PreparedUnit, terms: RunTerms, result: RunResult
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Write a unit's checked record at ``terms``' time. Returns ``run.json`` as written and the stage record."""
    layout = prepared.layout
    reference_time = stage_reference_time(terms.served, shared.observed_at)
    try:
        car, stage_record = with_reference_time(
            layout, prepared.car, prepared.stage_record, reference_time, TRACKED_FEWER
        )
        # The run file holds the units written so far, so it is read again for each unit.
        current = open_run(
            layout,
            run_identity=prepared.run_record["run"],
            content_digest=prepared.reading_digest,
            environment=prepared.run_record["environment"],
            started_at=shared.observed_at,
            stages=terms.stage_scope(RUNTIME_SCOPE),
            units_file=shared.inputs.units_file,
        )
        written = keep_runtime_record(
            layout,
            car,
            # The run's code and every unit it owes are in the run file from its first write.
            run_record={
                **current,
                "units_due": sorted(shared.inputs.units),
                "exit_codes": {**current["exit_codes"], STAGE.value: int(result.exit_code)},
            },
            stage_record=stage_record,
            outcome=prepared.outcome,
            enforcement_mode=stage_record["enforcement_mode"],
            required_assertion_digest=prepared.required_assertion_digest,
        )
    except EvaluatorError as exc:
        raise defect(layout, exc) from None
    return written, stage_record


def _summarise(
    prepared: PreparedUnit,
    terms: RunTerms,
    result: RunResult,
    written: dict[str, Any],
    stage_record: dict[str, Any],
) -> AssureOutcome:
    """Write the unit's summary. It adds what the unit's record alone does not show: the run's exit code and its
    reasons, and that the unit had nothing to check."""
    also_say: dict[str, Any] = {"run_exit_code": int(result.exit_code)}
    if reasons := reasons_of(prepared.result, result):
        also_say["run_reasons"] = list(reasons)
    if prepared.result.note is not None:
        also_say |= {"outcome": NOTHING_TO_CHECK, "note": prepared.result.note}
    return finish(
        activity=ACTIVITY,
        run=written,
        unit=prepared.layout.unit,
        outcome=prepared.outcome,
        events_path=None,
        enforcement_mode=stage_record["enforcement_mode"],
        checks_enforced_in_advisory_mode=terms.checks_enforced_in_advisory_mode(ACTIVITY, STAGE),
        production=terms.production,
        files=prepared.files,
        findings=prepared.findings,
        problem=None,
        waiver=None,
        checks_only_a_server_decides=(),
        also_say=also_say,
    )
