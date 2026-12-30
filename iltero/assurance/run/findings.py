"""The checks of a stage that did not pass, as a person reads them.

A finding names the subject the check was about, the assertion and its
title, and why the check did not pass. A failure says what the check found.
A check that could not be decided says why it could not. A check that
passed, or that did not apply, is not a finding.

The summary keeps the findings, so the terminal, a pull-request comment and
any other reader show the same list. Every text in a finding is made plain:
no control or invisible character, and no CI command a log would act on.
Escaping for a format such as Markdown is left to the reader that writes it.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from iltero_schemas.models.common.event import EventSubject
from iltero_schemas.models.common.event_reasons import NO_ENGINE
from iltero_schemas.models.iac.scanner_evaluator import SUPPRESSED_IN_SOURCE

from iltero.assurance.context.subjects import recorded_name
from iltero.assurance.evaluation.compile import CompiledSet
from iltero.assurance.run.explain import every_part_must_hold, failure_lines, reason_sentence
from iltero.core.console import flatten_text

FAIL = "fail"
# The statuses that are findings. A pass or a not_applicable is not one.
FINDING_STATUSES = frozenset({"not_evaluated", "error", "unknown", FAIL})
RESOURCE = "resource"
# The engine an event names when the policy evaluator decided it. Any other engine is a scanner that reported.
POLICY_EVALUATOR = "opa"
# What a finding names when the check had no subject in scope.
NO_SUBJECT = "no subject in scope"


@dataclass(frozen=True)
class About:
    """What an assertion says of itself in words: its title, and what to do when a subject fails it."""

    title: str
    remediation: str | None


@dataclass(frozen=True)
class Finding:
    """One check that did not pass."""

    status: str
    # The subject as a person names it: a resource's address, or the kind and name of a change or deployment.
    subject: str
    assertion_id: str
    title: str
    # Why it did not pass. For a failure, what the check found. Otherwise, the sentence for its reason.
    why: tuple[str, ...]
    # The contract's reason code when the check could not be decided. A failure has none.
    reason: str | None
    # What the runner added about this one check, such as which input could not be read.
    detail: str | None
    # What the assertion's author says to do when a subject fails it. Only a failure carries it.
    remediation: str | None
    # The evaluator that gave this check's result (``opa``, a scanner, or ``none``), and the key of its subject. The
    # summary uses them to pick, for each assertion and subject, the result that decided the combined one.
    engine: str
    subject_key: str | None

    def as_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "subject": self.subject,
            "assertion": self.assertion_id,
            "title": self.title,
            "why": list(self.why),
            "reason": self.reason,
            "detail": self.detail,
            "remediation": self.remediation,
        }


def _plain(text: str) -> str:
    return flatten_text(text)


def subject_named(subject: EventSubject) -> str:
    """The subject of a check as a person names it, with no control or invisible character."""
    name = recorded_name(subject)
    if name is None:
        return NO_SUBJECT
    return _plain(name if subject.kind.value == RESOURCE else f"{subject.kind.value} {name}")


def _engine(event: dict[str, Any]) -> str:
    provenance = event.get("provenance")
    evaluator = provenance.get("evaluator") if isinstance(provenance, dict) else None
    if isinstance(evaluator, dict) and isinstance(evaluator.get("engine"), str):
        return str(evaluator["engine"])
    return NO_ENGINE


def _unexplained(event: dict[str, Any]) -> str:
    """Why a failure failed when it records no comparison and no reason: the scanner that reported it, if any."""
    provenance = event.get("provenance")
    evaluator = provenance.get("evaluator") if isinstance(provenance, dict) else None
    if isinstance(evaluator, dict) and isinstance(evaluator.get("engine"), str):
        if evaluator["engine"] != POLICY_EVALUATOR:
            return f"{evaluator['engine']} {evaluator.get('version')} reported this assertion as failed."
    return "The assertion failed, and its policy gave no reason."


def _exception_line(event: dict[str, Any], code: str | None) -> tuple[str, ...]:
    """For a result the scanned source suppressed, which of the project's exceptions explains it, or that none does.

    An exception explains the gap and never fills it, so the result stays undecided either way.
    """
    if code != SUPPRESSED_IN_SOURCE:
        return ()
    evaluator = event["provenance"].get("evaluator") or {}
    named = evaluator.get("local_exception")
    if named is None:
        return ("No exception of the project's own covers this suppression.",)
    return (
        f"The project's exception {named['id']} explains this suppression. It is the project's own statement. The "
        "record holds no approval of it from outside the project. The CLI used the runner's clock to decide that it "
        "is in force.",
    )


def _finding(event: dict[str, Any], about: dict[str, About], worded: frozenset[str]) -> Finding:
    evaluation = event["evaluation"]
    status, code, detail = evaluation["status"], evaluation.get("status_reason"), evaluation.get("status_detail")
    assertion_id = event["assertion"]["id"]
    described = about.get(assertion_id, About(assertion_id, None))
    if status == FAIL:
        why = failure_lines(evaluation, word_comparisons=assertion_id in worded) or (_unexplained(event),)
    else:
        why = (reason_sentence(code), *_exception_line(event, code))
    return Finding(
        status=status,
        subject=subject_named(EventSubject.model_validate(event["subject"])),
        assertion_id=assertion_id,
        title=_plain(described.title),
        why=tuple(_plain(line) for line in why),
        reason=None if status == FAIL else code,
        detail=_plain(detail) if detail else None,
        remediation=_plain(described.remediation) if status == FAIL and described.remediation else None,
        engine=_engine(event),
        subject_key=event["subject"].get("key"),
    )


def _worded(compiled: CompiledSet) -> frozenset[str]:
    """The assertions whose false comparisons are the reasons they fail: compiled ones that ask every part to hold."""
    return frozenset(
        assertion.id
        for assertion in compiled.assertions
        if assertion.ast is not None and every_part_must_hold(json.loads(assertion.ast[1]))
    )


def findings_from(events: Iterable[dict[str, Any]], about: dict[str, About], worded: frozenset[str]) -> list[Finding]:
    """Every check among ``events`` that did not pass: failures first, in the order they ran.

    ``about`` says what each assertion says of itself, by id. ``worded`` names the assertions whose false
    comparisons are the reasons they fail.
    """
    found = [_finding(e, about, worded) for e in events if e["evaluation"]["status"] in FINDING_STATUSES]
    return sorted(found, key=lambda finding: finding.status != FAIL)


def findings_of(events: list[dict[str, Any]], compiled: CompiledSet) -> list[Finding]:
    """Every check of the stage that did not pass, described by the assertions the stage compiled."""
    about = {assertion.id: About(assertion.title, assertion.remediation) for assertion in compiled.assertions}
    return findings_from(events, about, _worded(compiled))


def failures_by_subject(findings: Iterable[dict[str, Any]]) -> list[tuple[str, list[dict[str, Any]]]]:
    """The failures among recorded findings, grouped by subject, subjects in name order."""
    grouped: dict[str, list[dict[str, Any]]] = {}
    for finding in findings:
        if finding["status"] == FAIL:
            grouped.setdefault(finding["subject"], []).append(finding)
    return sorted(grouped.items())


def undecided_by_reason(findings: Iterable[dict[str, Any]]) -> list[tuple[str, list[dict[str, Any]]]]:
    """The checks among recorded findings that could not be decided, grouped by the sentence for their reason."""
    grouped: dict[str, list[dict[str, Any]]] = {}
    for finding in findings:
        if finding["status"] != FAIL:
            grouped.setdefault(" ".join(finding["why"]), []).append(finding)
    return list(grouped.items())
