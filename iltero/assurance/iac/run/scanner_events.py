"""The events of an assertion that a scanner's results decide, one per subject and per mapped scanner.

An assertion mapping names, for one assertion, which checks of which scanner
decide it, at which stage. Each scanner's checks for that assertion at one
stage are a scanner checks entry. For each such scanner whose report the
stage kept, the shared contract gives one verdict per subject
(``scanner_verdicts``). This module turns each verdict into an event. The
event names the scanner checks entry, the report the verdict was read from,
the checks it rests on and the resources those results were about.

A reader of the record recomputes every one of these verdicts from the kept
files (``scanner_evidence_problems``), so they are computed here from the same
inputs: the observations read from the kept report, and the kept plan.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.iac.local_exceptions import LocalExceptionRef
from iltero_schemas.models.iac.scanner_check_mapping import AssertionMapping, ScannerChecks
from iltero_schemas.models.iac.scanner_evaluator import SCANNER_NOT_RUN, SUPPRESSED_IN_SOURCE
from iltero_schemas.models.iac.scanner_observations import ScannerObservations
from iltero_schemas.models.iac.scanner_verdicts import ScannerVerdict, scanner_verdicts

from iltero.assurance.evaluation.compile import CompiledAssertion
from iltero.assurance.evaluation.provenance import RunProvenance
from iltero.assurance.events.check import check_event
from iltero.assurance.iac.tool import ScannerPlan

# Finds the project's exception a suppressed result rests on, by the assertion's id and the event's subject.
ExceptionFor = Callable[[str, dict[str, Any]], LocalExceptionRef | None]


def scanner_provenance_block(
    run: RunProvenance,
    assertion: CompiledAssertion,
    *,
    evaluator: dict[str, Any],
    checks_digest: str,
    report_digest: str | None,
) -> dict[str, Any]:
    """The ``provenance`` of an event that a scanner's results decided.

    Nothing ran here, so there is no bundle, no module and no compiler to name.
    ``evaluator`` names the tool, the checks its scanner checks entry names and
    what the verdict rests on. ``checks_digest`` names that entry. ``report_digest``
    is the digest of the tool's report as the stage kept it, which is the
    document the verdict was read from.
    """
    return {
        "run": {"id": run.run_id, "unit": run.unit},
        "source_commit": run.source_commit,
        "checked_content": run.checked_content.model_dump(mode="json"),
        "input_digest": report_digest,
        "evaluator": evaluator,
        "bundle": None,
        "scanner_checks": {"digest": checks_digest},
        "assertion_source": assertion.assertion_source,
        "assertion_source_digest": assertion.source_digest,
        "compiled_digest": None,
        "compiler": None,
        "executor": run.executor.model_dump(mode="json"),
        "served_by": run.served_by,
    }


def scanner_events(
    run: RunProvenance,
    stage: Stage,
    assertion: CompiledAssertion,
    mapped: AssertionMapping,
    observations: Mapping[str, ScannerObservations],
    plan: ScannerPlan,
    subjects: Mapping[str, dict[str, Any]],
    required: frozenset[str],
    exception_for: ExceptionFor | None,
) -> list[dict[str, Any]]:
    """The events ``mapped`` gives ``assertion`` at ``stage``, one per subject for each mapped scanner.

    ``subjects`` maps each subject's plan address to the subject an event names. A scanner whose report the stage
    kept decides each subject from its results. A scanner the run requires that gave no report decides nothing, and
    each subject is left not evaluated with ``scanner_not_run``, a gap no pass fills. Any other scanner whose report
    the stage was not given has no event here. A result the scanned source suppressed names the project's exception it
    rests on, when ``exception_for`` finds one.
    """
    events: list[dict[str, Any]] = []
    for checks in mapped.scanner_checks:
        if checks.stage is not stage:
            continue
        observed = observations.get(checks.tool)
        verdicts: Mapping[str, ScannerVerdict]
        if observed is not None:
            verdicts = scanner_verdicts(checks, observed, sorted(subjects), plan.configures, plan.unknown_paths)
        elif checks.tool in required:
            not_run = ScannerVerdict("not_evaluated", SCANNER_NOT_RUN, (), (), (), tuple(checks.rule_ids))
            verdicts = {address: not_run for address in subjects}
        else:
            continue
        digest = mapped.scanner_checks_digest(checks)
        for address in sorted(subjects):
            events.append(
                scanner_event(
                    run,
                    stage,
                    assertion,
                    checks,
                    observed,
                    verdicts[address],
                    digest,
                    subjects[address],
                    _exception(exception_for, assertion.id, verdicts[address], subjects[address]),
                )
            )
    return events


def _exception(
    exception_for: ExceptionFor | None, assertion_id: str, verdict: ScannerVerdict, subject: dict[str, Any]
) -> dict[str, Any] | None:
    """The exception a result the scanned source suppressed rests on, as an event names it. None for any other."""
    if exception_for is None or verdict.status_reason != SUPPRESSED_IN_SOURCE:
        return None
    found = exception_for(assertion_id, subject)
    return None if found is None else found.model_dump(mode="json")


def scanner_event(
    run: RunProvenance,
    stage: Stage,
    assertion: CompiledAssertion,
    checks: ScannerChecks,
    observed: ScannerObservations | None,
    verdict: ScannerVerdict,
    checks_digest: str,
    subject: dict[str, Any],
    local_exception: dict[str, Any] | None,
) -> dict[str, Any]:
    """The event of one verdict that the scanner checks entry ``checks`` gives ``assertion`` about ``subject``.

    ``observed`` holds the observations of the tool's kept report, or is ``None`` when a required tool gave none.
    ``checks_digest`` names the entry.
    """
    ran = {
        "engine": checks.tool,
        # A required scanner that gave no report has no version to name.
        "version": None if observed is None else observed.tool_version,
        "rule_ids": list(checks.rule_ids),
        "subject_match": checks.subject_match,
        "result_addresses": list(verdict.result_addresses),
        "unknown_paths": list(verdict.unknown_paths),
        "failed_rule_ids": list(verdict.failed_rule_ids),
        "undecided_rule_ids": list(verdict.undecided_rule_ids),
        "local_exception": local_exception,
    }
    return check_event(
        {
            "assertion": {"id": assertion.id, "version": assertion.version, "digest": assertion.document_digest},
            "subject": subject,
            "evaluation": {
                "activity": run.activity,
                "stage": stage.value,
                "status": verdict.status,
                "status_reason": verdict.status_reason,
                "status_detail": None,
                "policy_reason": None,
                "observations": None,
            },
            "provenance": scanner_provenance_block(
                run,
                assertion,
                evaluator=ran,
                checks_digest=checks_digest,
                report_digest=None if observed is None else observed.report_digest,
            ),
            "observed_at": run.observed_at,
        }
    )
