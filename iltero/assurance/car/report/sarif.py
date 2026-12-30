"""Write a report's findings as SARIF, for a code-scanning service to show.

SARIF (Static Analysis Results Interchange Format) is a standard JSON format
for the results of analysis tools. GitHub code scanning and other services
read it. The SARIF report holds the checks that did not pass, as the other
report formats list them. A check that failed is an error. A check that
could not be evaluated is a warning. Each assertion is a rule, with its
title and the action its author suggests.

Each finding points at the line of code that declares its resource, or at
the folder that holds the unit's code when no line is found. It also names
the resource as a logical location. Each finding carries a fingerprint made
from its unit, its stage, its assertion and its subject, which lets a
service tell one finding from another and follow it from one run to the
next. The fingerprint leaves out the line, so moving code opens no alert.
Each stage of each environment of each unit is its own category, so one
upload never replaces the findings of another unit, another environment or
a stage the record does not hold.

A service treats an upload as the whole list of a category's open findings.
So the CLI writes SARIF only for a record that verifies. Each reason the
record did not re-check everything is an error of its own. It stays open
while the reason lasts and says that the alerts this upload closes may not
be fixed.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR

from iltero.assurance.car.record_evaluations import partial_list_sentence
from iltero.assurance.car.report.location import CodeLine, UnitLocation
from iltero.assurance.car.report.model import Report
from iltero.assurance.car.report.rechecked import TITLES, NotRechecked, not_rechecked
from iltero.assurance.car.report.words import OUT_OF_SCOPE_REASONS, stage_name, words
from iltero.assurance.run.findings import FAIL, NO_SUBJECT, Finding
from iltero.core.exceptions import IntegrityError
from iltero.version import TOOL_NAME, __version__

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
# A check that failed, and one that could not be evaluated.
FAILED_LEVEL = "error"
UNDECIDED_LEVEL = "warning"
# The name GitHub code scanning matches a finding by from one run to the next. The value is this CLI's own hash
# of the finding, not a hash of a line of code.
FINGERPRINT = "primaryLocationLineHash"
# The category's part for a record that names no environment. An environment's name starts with a letter, so this
# cannot be one.
NO_ENVIRONMENT = "-"
# A stage out of scope is a note: it fails nothing, and it says why the stage's earlier alerts closed. A stage the
# IaC tool does not support had no alerts to close, so it gets no note.
OUT_OF_SCOPE = "iltero/out-of-scope"
NOT_SUPPORTED = "not_supported"
OUT_OF_SCOPE_LEVEL = "note"
# The statement that says the record lists only some of the evaluations that did not pass. It is an error so a service
# keeps the reason open and does not close the alerts the record does not list. It is not a check that was not re-run.
PARTIAL_LIST = "iltero/partial-list"
PARTIAL_LIST_LEVEL = "error"
UNVERIFIED = (
    "This record failed verification, so the CLI writes no SARIF report for it. Run `iltero record verify` to see why."
)


NOT_DECIDED = (
    "This record could not be verified, so the CLI writes no SARIF report for it. "
    "Run `iltero record verify` to see why."
)


def message_text(text: str) -> str:
    """``text`` as a SARIF message shows it: no part of it reads as a link or as a placeholder for a value."""
    escaped = text.replace("\\", "\\\\").replace("[", "\\[").replace("]", "\\]")
    return escaped.replace("{", "{{").replace("}", "}}")


@dataclass(frozen=True)
class _Target:
    """What every run of one document points at: the record, the unit's folder and the line of each resource."""

    car: CAR
    location: UnitLocation
    lines: Mapping[str, CodeLine]
    # The sentences that follow a failed check's reasons, by the name of its stage and its assertion id.
    notes: Mapping[tuple[str, str], tuple[str, ...]]

    @property
    def environment(self) -> str:
        return self.car.subject.environment_name or NO_ENVIRONMENT


def _rules(findings: list[Finding]) -> list[dict[str, Any]]:
    """One rule for each assertion, in the order its first finding comes."""
    rules: dict[str, dict[str, Any]] = {}
    for finding in findings:
        rule = rules.setdefault(
            finding.assertion_id,
            {
                "id": finding.assertion_id,
                "shortDescription": {"text": finding.title},
                "defaultConfiguration": {"level": FAILED_LEVEL},
            },
        )
        if finding.remediation and "help" not in rule:
            rule["help"] = {"text": f"Suggested action: {finding.remediation}"}
    return list(rules.values())


def _opening(stage: str, finding: Finding) -> str:
    """The first sentence: what happened, to which resource, at which stage. A service shows the check's title and
    its id beside the message, so the message does not repeat them."""
    at = f"at the {stage.lower()} stage"
    if finding.status == FAIL:
        return f"The resource {finding.subject} does not pass this assertion {at}."
    if finding.subject == NO_SUBJECT:
        return f"This assertion could not be decided {at}, and no resource was checked."
    return f"This assertion could not be decided for the resource {finding.subject} {at}."


def _message(stage: str, finding: Finding, notes: tuple[str, ...]) -> str:
    sentences = [_opening(stage, finding), *finding.why, *notes]
    if finding.detail:
        sentences.append(f"It concerns {finding.detail}.")
    return message_text(" ".join(sentences))


def _fingerprint(*named: str | int) -> str:
    return hashlib.sha256(json.dumps(named, ensure_ascii=False).encode("utf-8")).hexdigest()


def _where(finding: Finding, location: UnitLocation, lines: Mapping[str, CodeLine]) -> dict[str, Any]:
    """The line that declares the finding's resource, or the unit's folder when the resource has no line."""
    line = lines.get(finding.subject)
    physical: dict[str, Any] = {"artifactLocation": {"uri": location.uri if line is None else line.uri}}
    if line is not None:
        physical["region"] = {"startLine": line.line}
    where: dict[str, Any] = {"physicalLocation": physical}
    if finding.subject != NO_SUBJECT:
        where["logicalLocations"] = [{"fullyQualifiedName": finding.subject}]
    return where


def _result(stage: Stage, finding: Finding, target: _Target, rule_index: int, seen: int) -> dict[str, Any]:
    """One finding as a result. ``seen`` counts the earlier findings with the same name, which only a check with no
    subject can have, so each keeps a fingerprint of its own. The fingerprint leaves out the line, so moving the
    code does not make the finding new."""
    location, environment = target.location, target.environment
    return {
        "ruleId": finding.assertion_id,
        "ruleIndex": rule_index,
        "level": FAILED_LEVEL if finding.status == FAIL else UNDECIDED_LEVEL,
        "message": {
            "text": _message(
                stage_name(stage), finding, target.notes.get((stage_name(stage), finding.assertion_id), ())
            )
        },
        "locations": [_where(finding, location, target.lines)],
        "partialFingerprints": {
            FINGERPRINT: _fingerprint(
                location.uri, location.unit, environment, stage, finding.assertion_id, finding.subject, seen
            )
        },
        "properties": {"stage": stage_name(stage), "status": finding.status},
    }


def _gap_result(
    rule_id: str, stage: Stage, message: str, level: str, target: _Target, rule_index: int
) -> dict[str, Any]:
    """One statement about a whole stage, such as a reason the record did not re-check everything, at the folder."""
    location = target.location
    return {
        "ruleId": rule_id,
        "ruleIndex": rule_index,
        "level": level,
        "message": {"text": message_text(message)},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": location.uri}}}],
        "partialFingerprints": {
            FINGERPRINT: _fingerprint(location.uri, location.unit, target.environment, rule_id, stage)
        },
        "properties": {"stage": stage_name(stage)},
    }


def _gap_rule(rule_id: str, title: str, level: str) -> dict[str, Any]:
    return {"id": rule_id, "shortDescription": {"text": title}, "defaultConfiguration": {"level": level}}


def _findings(report: Report) -> dict[str, list[Finding]]:
    """The report's findings by the name of their stage."""
    found: dict[str, list[Finding]] = {}
    for stage, finding in report.findings():
        found.setdefault(stage, []).append(finding)
    return found


def _out_of_scope(stage: Stage, car: CAR) -> str | None:
    excluded = next(entry for entry in car.out_of_scope if entry.stage == stage)
    if excluded.reason == NOT_SUPPORTED:
        return None
    reason = words(OUT_OF_SCOPE_REASONS, excluded.reason)
    declared = "" if excluded.declared_in is None else f" The project declares it in {excluded.declared_in.path}."
    return (
        f"The {stage_name(stage).lower()} stage is not in scope: {reason}.{declared} Its earlier alerts close "
        "because the stage is not checked, not because they were fixed."
    )


def _stage_properties(stage: Stage, car: CAR) -> dict[str, Any]:
    """What a person reading the file may want to know about the stage and the record. A service ignores these."""
    properties: dict[str, Any] = {
        "stage": stage_name(stage),
        "all_expected_stages_reported": car.all_expected_stages_reported,
        "evidence_status": car.evidence_status.value,
        # Every reason the record's evidence has gaps, the leading one first, so a verdict is never read alone.
        "evidence_gap_reasons": [gap.reason for gap in car.evidence_status.reasons],
        "record_verdict": car.verdict.value,
        "record_verdict_reason": car.verdict.reason,
    }
    entry = car.stages.get(stage)
    if entry is not None:
        expected = entry.coverage.assertions_required
        properties |= {
            "stage_verdict": entry.verdict.value,
            "stage_verdict_reason": entry.verdict.reason,
            "enforcement_mode": entry.enforcement_mode,
            # Which checks counted, so a reader can see when the set changes from one record to the next.
            "required_assertion_digest": expected.required_assertion_digest,
            "assertions_origin": expected.origin,
        }
    return properties


def _stage_run(stage: Stage, findings: list[Finding], gaps: list[NotRechecked], target: _Target) -> dict[str, Any]:
    car, location = target.car, target.location
    statements = [(gap.rule_id, gap.stage, gap.message, FAILED_LEVEL, TITLES[gap.rule_id]) for gap in gaps]
    excluded = None if stage in car.stages else _out_of_scope(stage, car)
    if excluded is not None:
        statements.append((OUT_OF_SCOPE, stage, excluded, OUT_OF_SCOPE_LEVEL, "The stage is not in scope"))
    partial = partial_list_sentence(car) if stage is Stage.RUNTIME else None
    if partial is not None:
        statements.append((PARTIAL_LIST, stage, partial, PARTIAL_LIST_LEVEL, "The record lists only some evaluations"))
    rules = _rules(findings) + [
        _gap_rule(rule_id, title, level)
        for rule_id, _, _, level, title in {statement[0]: statement for statement in statements}.values()
    ]
    index = {rule["id"]: position for position, rule in enumerate(rules)}
    seen: Counter[tuple[str, str]] = Counter()
    results = []
    for finding in findings:
        key = (finding.assertion_id, finding.subject)
        results.append(_result(stage, finding, target, index[finding.assertion_id], seen[key]))
        seen[key] += 1
    results.extend(
        _gap_result(rule_id, about, message, level, target, index[rule_id])
        for rule_id, about, message, level, _ in statements
    )
    # A service keeps findings apart by this category: the id up to its last slash. The unit's folder tells projects
    # apart, the unit's name the units of one project, the environment the targets of one unit, and the stage the
    # stages of one record.
    unit = quote(location.unit, safe="")
    category = f"{TOOL_NAME}/{location.uri}/{unit}/{quote(target.environment, safe='')}/{stage.value}/"
    return {
        "tool": {"driver": {"name": TOOL_NAME, "version": __version__, "rules": rules}},
        "automationDetails": {"id": category},
        "results": results,
        "properties": _stage_properties(stage, car),
    }


def render_sarif(report: Report, car: CAR, location: UnitLocation, lines: Mapping[str, CodeLine]) -> str:
    """The report's findings as one SARIF document, with one run for each stage.

    Each finding points at the line in ``lines`` that declares its resource, or else at the unit's folder.

    A stage that ran gets a run with its findings and each reason it did not re-check everything. A stage out of
    scope gets a run with one note that says so, and the service closes its earlier alerts. A stage that has not
    run gets no run, so its earlier alerts stay open. A record that failed verification raises ``IntegrityError``.
    """
    if not report.verified:
        refusal = NOT_DECIDED if report.undecided else UNVERIFIED
        raise IntegrityError(refusal if report.revoked_keys is None else f"{refusal} {report.revoked_keys}")
    findings = _findings(report)
    gaps = not_rechecked(car)
    out_of_scope = {excluded.stage for excluded in car.out_of_scope}
    notes = {key: tuple(line.text() for line in found) for key, found in report.finding_lines().items()}
    target = _Target(car, location, lines, notes)
    runs = []
    for stage in Stage:
        stage_gaps = [gap for gap in gaps if gap.listed_at == stage]
        if stage in car.stages:
            runs.append(_stage_run(stage, findings.pop(stage_name(stage), []), stage_gaps, target))
        elif stage in out_of_scope:
            runs.append(_stage_run(stage, [], [], target))
    if findings:
        raise ValueError(f"the report lists findings of a stage the record does not hold: {sorted(findings)}")
    for run in runs:
        run["properties"] |= report.sarif_properties
    document = {"$schema": SARIF_SCHEMA, "version": SARIF_VERSION, "runs": runs}
    return json.dumps(document, ensure_ascii=False, indent=2) + "\n"
